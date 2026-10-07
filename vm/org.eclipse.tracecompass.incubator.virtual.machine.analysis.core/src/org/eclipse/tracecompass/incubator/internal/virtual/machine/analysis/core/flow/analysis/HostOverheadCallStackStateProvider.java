/*******************************************************************************
 * Copyright (c) 2026 École Polytechnique de Montréal
 *
 * All rights reserved. This program and the accompanying materials are
 * made available under the terms of the Eclipse Public License 2.0 which
 * accompanies this distribution, and is available at
 * https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *******************************************************************************/
package org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.flow.analysis;

import static org.eclipse.tracecompass.common.core.NonNullUtils.checkNotNull;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNull;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.analysis.profiling.core.callstack.CallStackAnalysis;
import org.eclipse.tracecompass.analysis.profiling.core.callstack.CallStackStateProvider;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystemBuilder;
import org.eclipse.tracecompass.statesystem.core.statevalue.ITmfStateValue;
import org.eclipse.tracecompass.statesystem.core.statevalue.TmfStateValue;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;
import org.eclipse.tracecompass.tmf.core.event.ITmfEventField;
import org.eclipse.tracecompass.tmf.core.trace.ITmfTrace;

/**
 * State provider for host-side overhead analysis, running on a fused
 * host+guest experiment and enriching the "guest" frame with the actual
 * guest-side call stack (active thread, syscalls, irqs).
 *
 * <h2>What is attributed to an exit</h2>
 *
 * The analysis answers: <em>while a given vCPU was outside the guest, what was
 * the host doing?</em> Everything charged to an exit is work performed
 * <em>on the vCPU thread itself</em>, which is what makes the call stack a
 * sound representation: a single thread executes one thing at a time, so its
 * activity genuinely nests.
 *
 * <p>
 * Three kinds of host-side time are now visible inside an exit frame:
 * <ol>
 *   <li>KVM in-kernel handling, via the punctual {@code kvm_*} tracepoints;</li>
 *   <li>userspace handling performed synchronously on the vCPU thread (the
 *       {@code KVM_RUN} ioctl returns to QEMU, QEMU emulates, then re-enters),
 *       visible as host syscalls;</li>
 *   <li><b>time during which the vCPU thread was not running at all</b> —
 *       either preempted by the host scheduler or blocked — which is added by
 *       this version.</li>
 * </ol>
 *
 * <p>
 * The third case matters because it is pure cost with no work attached: the
 * guest is stopped, and the host is not even servicing it. It is invisible
 * from inside the guest and invisible in the KVM tracepoints alone; only the
 * host scheduler events reveal it.
 *
 * <p>
 * Note what is deliberately <em>not</em> attributed: work done by other
 * threads of the hypervisor process (iothreads, thread-pool workers). Those
 * run concurrently with the guest rather than while it is stopped, so charging
 * their time to an exit would misrepresent the cost of virtualisation.
 *
 * <p>
 * Structure built for each vCPU:
 *
 * <pre>
 * Processes
 *   +- vCPU-N
 *        +- vCPU-N-[tid]
 *             +- CallStack
 *                  +- kvm_exit (EXIT_REASON_xxx)   &lt;- outer frame
 *                  |    +- syscall_entry_xxx        &lt;- inner frames (host)
 *                  |    +- PREEMPTED / BLOCKED      &lt;- vCPU thread off-CPU
 *                  +- guest                          &lt;- time in the VM
 *                       +- &lt;guest thread&gt;             &lt;- via guest sched_switch
 *                            +- &lt;guest syscall/irq&gt;    &lt;- nested guest activity
 * </pre>
 *
 * @author Francois Belias
 */
public class HostOverheadCallStackStateProvider extends CallStackStateProvider {

    /**
     * Version 4: off-CPU time of the vCPU thread during an exit is now tracked
     * from the host scheduler events. Bumping this invalidates state systems
     * built by earlier versions.
     *
     * Version 5: the other threads of the hypervisor process (iothreads, main
     * loop, workers) get their own call stacks (syscalls, PREEMPTED/BLOCKED),
     * recorded next to the vCPUs and never charged to an exit.
     */
    private static final int VERSION = 5;

    private static final String KVM_EVENT_PREFIX = "kvm_"; //$NON-NLS-1$
    private static final String GUEST_FRAME_NAME = "guest"; //$NON-NLS-1$

    /** Frame pushed when the vCPU thread is taken off-CPU while still runnable. */
    private static final String PREEMPTED_FRAME_NAME = "PREEMPTED"; //$NON-NLS-1$
    /** Frame pushed when the vCPU thread goes off-CPU because it blocked. */
    private static final String BLOCKED_FRAME_NAME = "BLOCKED"; //$NON-NLS-1$

    /*
     * Scheduler event and field names. These are plain constants rather than
     * layout accessors because VMNativeEventLayout does not necessarily expose
     * them; adjust here if the layout of the traces differs (for instance on a
     * non-LTTng kernel trace).
     */
    private static final String SCHED_SWITCH_EVENT = "sched_switch"; //$NON-NLS-1$
    private static final String FIELD_PREV_TID = "prev_tid"; //$NON-NLS-1$
    private static final String FIELD_NEXT_TID = "next_tid"; //$NON-NLS-1$
    private static final String FIELD_PREV_STATE = "prev_state"; //$NON-NLS-1$

    /**
     * Value of {@code prev_state} meaning the task was still runnable when it
     * left the CPU, i.e. it was preempted rather than blocked.
     */
    private static final long TASK_RUNNING = 0;

    private static final VMNativeEventLayout fLayout = VMNativeEventLayout.getInstance();

    /**
     * Name of the pid context field, derived from the tid one (vtid -> vpid).
     * Adjust here if the layout names it differently.
     */
    private static final String CONTEXT_VPID = fLayout.contextVTid().replace("tid", "pid"); //$NON-NLS-1$ //$NON-NLS-2$

    private final Map<Integer, VcpuState> fVcpuStates = new HashMap<>();
    private final TraceRoleResolver fTraceRoles = new TraceRoleResolver(fLayout);
    private final GuestCallStackTracker fGuestTracker = new GuestCallStackTracker(fLayout);

    /**
     * vCPUs that currently have an off-CPU frame open on their call stack.
     * Used so the frame is popped exactly once, whether it ends because the
     * thread was scheduled back in or because the exit ended.
     */
    private final Set<Integer> fOffCpuVcpus = new HashSet<>();

    /** Process ids of the hypervisor (learned from the vCPU threads' exits). */
    private final Set<Long> fVmPids = new HashSet<>();

    /**
     * Threads of the hypervisor process other than vCPUs (iothreads, main loop,
     * workers...), by tid, with the name they were first seen under.
     */
    private final Map<Long, String> fHelperThreads = new HashMap<>();

    /** Helper threads that currently have an off-CPU frame open. */
    private final Set<Long> fHelperOffCpu = new HashSet<>();

    /**
     * @param trace
     */
    public HostOverheadCallStackStateProvider(@NonNull ITmfTrace trace) {
        super(trace);
    }

    @Override
    public int getVersion() {
        return VERSION;
    }

    @Override
    public HostOverheadCallStackStateProvider getNewInstance() {
        return new HostOverheadCallStackStateProvider(getTrace());
    }

    @Override
    protected boolean considerEvent(@NonNull ITmfEvent event) {
        String eventName = event.getName();

        if (TraceRoleResolver.isRoleEvidence(eventName)) {
            return true; // only used to learn host/guest roles, no frame pushed
        }

        if (isVMExit(eventName) || isVMEntry(eventName)) {
            return true;
        }

        if (isOtherKvmEvent(eventName)) {
            return resolveVcpu(event) != null;
        }

        if (isHostSchedSwitch(event)) {
            // Kept whenever it moves a vCPU thread on or off the CPU; the
            // decision of whether anything is pushed is made in eventHandle().
            return true;
        }

        if (isSyscallEntry(eventName) || isSyscallExit(eventName)) {
            Integer vcpu = extractVcpuFromProcName(event);
            if (vcpu != null) {
                VcpuState state = fVcpuStates.get(vcpu);
                return state != null && state.isInExit();
            }
            // Other threads of the hypervisor process: always recorded, on
            // their own call stack (they run concurrently with the guest).
            return isHypervisorHelperThread(event);
        }

        if (fTraceRoles.isGuestTrace(event.getTrace()) && fGuestTracker.isRelevantGuestEvent(eventName)) {
            Integer cpuField = getIntField(event, fLayout.contextCpuid());
            if (cpuField == null) {
                return false;
            }
            Integer vcpu = VcpuGuestCpuMapper.guestCpuToVcpu(cpuField);
            VcpuState state = vcpu != null ? fVcpuStates.get(vcpu) : null;
            return state != null && state.isInGuest();
        }

        return false;
    }

    @Override
    protected @Nullable ITmfStateValue functionEntry(@NonNull ITmfEvent event) {
        String eventName = event.getName();
        if (isSyscallEntry(eventName)) {
            return TmfStateValue.newValueString(extractSyscallName(eventName));
        }
        return null;
    }

    @Override
    protected @Nullable ITmfStateValue functionExit(@NonNull ITmfEvent event) {
        String eventName = event.getName();
        if (isSyscallExit(eventName)) {
            return TmfStateValue.nullValue();
        }
        return null;
    }

    @Override
    public void eventHandle(@NonNull ITmfEvent event) {
        fTraceRoles.observe(event);

        String eventName = event.getName();

        if (TraceRoleResolver.isRoleEvidence(eventName)) {
            return; // role learning only
        }

        if (isVMExit(eventName) || isVMEntry(eventName)) {
            handleKvmEvent(event);
            return;
        }

        if (isOtherKvmEvent(eventName)) {
            handleOtherKvmEvent(event);
            return;
        }

        if (isHostSchedSwitch(event)) {
            handleHostSchedSwitch(event);
            return;
        }

        if (fTraceRoles.isGuestTrace(event.getTrace()) && fGuestTracker.isRelevantGuestEvent(eventName)) {
            handleGuestActivity(event);
            return;
        }

        // Host syscall: close a pending punctual kvm_ frame on this vCPU, if any
        Integer vcpu = extractVcpuFromProcName(event);
        if (vcpu != null) {
            ITmfStateSystemBuilder ss = checkNotNull(getStateSystemBuilder());
            long tid = getThreadId(event);
            closePendingOtherEvent(ss, vcpu, tid, event.getTimestamp().toNanos());
        } else if (isHypervisorHelperThread(event)) {
            fHelperThreads.putIfAbsent(getThreadId(event), getProcessNameFromEvent(event));
        }

        super.eventHandle(event);
    }

    // -------------------------------------------------------------------------
    // Off-CPU time of the vCPU thread during an exit
    // -------------------------------------------------------------------------

    /**
     * Handles a host {@code sched_switch}. Two cases matter:
     * <ul>
     *   <li>{@code prev_tid} is a vCPU thread currently in exit: it is leaving
     *       the CPU, so an off-CPU frame is opened. The frame is named
     *       according to {@code prev_state}: still runnable means the host
     *       scheduler preempted it, anything else means it blocked.</li>
     *   <li>{@code next_tid} is a vCPU thread with an open off-CPU frame: it is
     *       running again, so the frame is closed.</li>
     * </ul>
     *
     * <p>
     * Because both the frame and everything it may interrupt belong to the same
     * thread, nesting is well defined: a syscall interrupted by preemption
     * resumes after it, so the stack stays consistent.
     */
    private void handleHostSchedSwitch(@NonNull ITmfEvent event) {
        long timestamp = event.getTimestamp().toNanos();
        ITmfStateSystemBuilder ss = checkNotNull(getStateSystemBuilder());

        Long prevTid = getLongField(event, FIELD_PREV_TID);
        Long nextTid = getLongField(event, FIELD_NEXT_TID);

        // A vCPU thread is being scheduled out.
        if (prevTid != null) {
            Integer vcpu = findVcpuByHostTid(prevTid.longValue());
            if (vcpu != null) {
                VcpuState state = fVcpuStates.get(vcpu);
                if (state != null && state.isInExit() && !fOffCpuVcpus.contains(vcpu)) {
                    Long prevState = getLongField(event, FIELD_PREV_STATE);
                    String frameName = (prevState != null && prevState.longValue() == TASK_RUNNING)
                            ? PREEMPTED_FRAME_NAME
                            : BLOCKED_FRAME_NAME;
                    int callStackQuark = getOrCreateCallStackQuark(ss, vcpu.intValue(), state.getHostTid());
                    ss.pushAttribute(timestamp, frameName, callStackQuark);
                    fOffCpuVcpus.add(vcpu);
                }
            }
        }

        // A vCPU thread is being scheduled back in.
        if (nextTid != null) {
            Integer vcpu = findVcpuByHostTid(nextTid.longValue());
            if (vcpu != null) {
                closeOffCpuFrame(ss, vcpu, timestamp);
            }
        }

        // Same off-CPU tracking for the other threads of the hypervisor process
        // (only those already seen in a syscall are known). Not tied to any
        // exit: these threads run concurrently with the guest.
        if (prevTid != null) {
            String name = fHelperThreads.get(prevTid);
            if (name != null && fHelperOffCpu.add(prevTid)) {
                Long prevState = getLongField(event, FIELD_PREV_STATE);
                String frameName = (prevState != null && prevState.longValue() == TASK_RUNNING)
                        ? PREEMPTED_FRAME_NAME
                        : BLOCKED_FRAME_NAME;
                ss.pushAttribute(timestamp, frameName,
                        getHelperThreadCallStackQuark(ss, prevTid.longValue(), name));
            }
        }
        if (nextTid != null && fHelperOffCpu.remove(nextTid)) {
            String name = fHelperThreads.get(nextTid);
            if (name != null) {
                ss.popAttribute(timestamp,
                        getHelperThreadCallStackQuark(ss, nextTid.longValue(), name));
            }
        }
    }

    /**
     * Closes the off-CPU frame of a vCPU, if one is open. Safe to call when
     * none is.
     */
    private void closeOffCpuFrame(ITmfStateSystemBuilder ss, Integer vcpu, long timestamp) {
        if (!fOffCpuVcpus.remove(vcpu)) {
            return;
        }
        VcpuState state = fVcpuStates.get(vcpu);
        if (state != null) {
            int callStackQuark = getOrCreateCallStackQuark(ss, vcpu.intValue(), state.getHostTid());
            ss.popAttribute(timestamp, callStackQuark);
        }
    }

    /**
     * @return the vCPU whose host thread has the given tid, or {@code null} if
     *         the tid does not belong to a known vCPU thread.
     */
    private @Nullable Integer findVcpuByHostTid(long tid) {
        for (Map.Entry<Integer, VcpuState> entry : fVcpuStates.entrySet()) {
            if (entry.getValue().getHostTid() == tid) {
                return entry.getKey();
            }
        }
        return null;
    }

    /**
     * @return whether the event is a scheduler switch coming from the host
     *         trace. Guest scheduler events carry the same name and are handled
     *         by {@link GuestCallStackTracker} instead.
     */
    private boolean isHostSchedSwitch(@NonNull ITmfEvent event) {
        return SCHED_SWITCH_EVENT.equals(event.getName())
                && !fTraceRoles.isGuestTrace(event.getTrace());
    }

    /**
     * @return whether the event comes from a thread of the hypervisor process
     *         that is not a vCPU thread (iothread, main loop, worker...). It is
     *         identified from the process id, never from the thread name, so
     *         it does not depend on the hypervisor, the VM configuration or the
     *         workload.
     */
    private boolean isHypervisorHelperThread(@NonNull ITmfEvent event) {
        if (extractVcpuFromProcName(event) != null) {
            return false;
        }
        Integer vpid = getIntField(event, CONTEXT_VPID);
        return vpid != null && fVmPids.contains(Long.valueOf(vpid.longValue()));
    }

    /** Same layout as the base class: Processes / name / name-tid / CallStack. */
    private static int getHelperThreadCallStackQuark(ITmfStateSystemBuilder ss, long tid, String name) {
        int processQuark = ss.getQuarkAbsoluteAndAdd(PROCESSES, name);
        int threadQuark = ss.getQuarkRelativeAndAdd(processQuark, name + "-" + tid); //$NON-NLS-1$
        return ss.getQuarkRelativeAndAdd(threadQuark, CallStackAnalysis.CALL_STACK);
    }

    // -------------------------------------------------------------------------
    // KVM events
    // -------------------------------------------------------------------------

    /**
     * Handles a kvm_exit or kvm_entry event: push/pop the exit-reason /
     * guest frame, and make sure any guest-side activity still open is
     * closed first so the stack never desyncs.
     */
    private void handleKvmEvent(@NonNull ITmfEvent event) {
        String eventName = event.getName();
        long timestamp = event.getTimestamp().toNanos();
        ITmfStateSystemBuilder ss = checkNotNull(getStateSystemBuilder());

        if (isVMExit(eventName)) {
            Integer vcpu = getIntField(event, fLayout.contextVcpuid());
            if (vcpu == null) {
                return;
            }
            long tid = getThreadId(event);
            closePendingOtherEvent(ss, vcpu, tid, timestamp);

            int callStackQuark = getOrCreateCallStackQuark(ss, vcpu.intValue(), tid);
            VcpuState state = fVcpuStates.computeIfAbsent(vcpu, VcpuState::new);
            state.setHostTid(tid);

            if (state.isFrameOpen()) {
                // Close any guest activity still nested under "guest" before
                // popping the "guest" (or previous exit_reason) frame itself.
                GuestCallStackTracker.closeAll(ss, callStackQuark, state, timestamp);
                ss.popAttribute(timestamp, callStackQuark);
            }

            Integer exitReasonInt = getIntField(event, fLayout.contextExitReason());
            String exitReasonStr = exitReasonInt != null
                    ? ExitReasonMap.getExitReasonName(exitReasonInt)
                    : "UNKNOWN_EXIT"; //$NON-NLS-1$

            // A vCPU thread tells us which process is the hypervisor.
            Integer vpid = getIntField(event, CONTEXT_VPID);
            if (vpid != null) {
                fVmPids.add(Long.valueOf(vpid.longValue()));
            }

            state.enterExit(exitReasonStr, timestamp);
            ss.pushAttribute(timestamp, exitReasonStr, callStackQuark);
            state.setFrameOpen(true);

        } else if (isVMEntry(eventName)) {
            Integer vcpu = extractVcpuFromProcName(event);
            if (vcpu == null) {
                return;
            }
            long tid = getThreadId(event);
            closePendingOtherEvent(ss, vcpu, tid, timestamp);

            // Defensive: a vCPU cannot re-enter the guest while off-CPU, but if
            // the trace lost the sched_switch that put it back on, close the
            // frame here rather than let it leak past the exit.
            closeOffCpuFrame(ss, vcpu, timestamp);

            int callStackQuark = getOrCreateCallStackQuark(ss, vcpu.intValue(), tid);
            VcpuState state = fVcpuStates.computeIfAbsent(vcpu, VcpuState::new);
            state.setHostTid(tid);

            if (state.isFrameOpen()) {
                ss.popAttribute(timestamp, callStackQuark);
            }
            state.enterGuest();

            ss.pushAttribute(timestamp, GUEST_FRAME_NAME, callStackQuark);
            state.setFrameOpen(true);
        }
    }

    private void handleOtherKvmEvent(@NonNull ITmfEvent event) {
        String eventName = event.getName();
        long timestamp = event.getTimestamp().toNanos();
        ITmfStateSystemBuilder ss = checkNotNull(getStateSystemBuilder());

        Integer vcpu = resolveVcpu(event);
        if (vcpu == null) {
            return;
        }
        long tid = getThreadId(event);
        closePendingOtherEvent(ss, vcpu, tid, timestamp);

        int callStackQuark = getOrCreateCallStackQuark(ss, vcpu.intValue(), tid);
        ss.pushAttribute(timestamp, eventName, callStackQuark);
        fVcpuStates.computeIfAbsent(vcpu, VcpuState::new).setPendingOtherEvent(eventName);
    }

    /**
     * Handles a guest-side event (sched_switch, syscall entry/exit, irq
     * entry/exit) belonging to the currently open "guest" window of a
     * vCPU. Delegates the actual push/pop bookkeeping to
     * {@link GuestCallStackTracker}.
     */
    private void handleGuestActivity(@NonNull ITmfEvent event) {
        Integer cpuField = getIntField(event, fLayout.contextCpuid());
        if (cpuField == null) {
            return;
        }
        Integer vcpu = VcpuGuestCpuMapper.guestCpuToVcpu(cpuField);
        if (vcpu == null) {
            return;
        }

        VcpuState state = fVcpuStates.get(vcpu);
        if (state == null || !state.isInGuest()) {
            return;
        }

        ITmfStateSystemBuilder ss = checkNotNull(getStateSystemBuilder());
        int callStackQuark = getOrCreateCallStackQuark(ss, vcpu.intValue(), state.getHostTid());
        fGuestTracker.handleEvent(ss, callStackQuark, state, event);
    }

    private void closePendingOtherEvent(ITmfStateSystemBuilder ss, Integer vcpu, long tid, long timestamp) {
        VcpuState state = fVcpuStates.get(vcpu);
        if (state != null && state.getPendingOtherEvent() != null) {
            int callStackQuark = getOrCreateCallStackQuark(ss, vcpu.intValue(), tid);
            ss.popAttribute(timestamp, callStackQuark);
            state.setPendingOtherEvent(null);
        }
    }

    private static int getOrCreateCallStackQuark(ITmfStateSystemBuilder ss, int vcpu, long tid) {
        String processName = "vCPU-" + vcpu; //$NON-NLS-1$
        String threadName = processName + "-" + tid; //$NON-NLS-1$

        int processQuark = ss.getQuarkAbsoluteAndAdd(PROCESSES, processName);
        int threadQuark = ss.getQuarkRelativeAndAdd(processQuark, threadName);
        return ss.getQuarkRelativeAndAdd(threadQuark, CallStackAnalysis.CALL_STACK);
    }

    // -------------------------------------------------------------------------
    // Process / thread identification
    // -------------------------------------------------------------------------

    @Override
    protected int getProcessId(@NonNull ITmfEvent event) {
        Integer vcpu = getVcpuForEvent(event);
        return vcpu != null ? vcpu.intValue() : UNKNOWN_PID;
    }

    @Override
    protected long getThreadId(@NonNull ITmfEvent event) {
        Integer tid = getIntField(event, fLayout.contextVTid());
        return tid != null ? tid.longValue() : UNKNOWN_PID;
    }

    @Override
    public @Nullable String getProcessName(@NonNull ITmfEvent event) {
        Integer vcpu = getVcpuForEvent(event);
        if (vcpu != null) {
            return "vCPU-" + vcpu; //$NON-NLS-1$
        }
        // A thread can rename itself (prctl PR_SET_NAME): keep the name it was
        // first seen under so its call stack is never split in two.
        String helper = fHelperThreads.get(Long.valueOf(getThreadId(event)));
        return helper != null ? helper : getProcessNameFromEvent(event);
    }

    @Override
    public @Nullable String getThreadName(@NonNull ITmfEvent event) {
        Integer vcpu = getVcpuForEvent(event);
        long tid = getThreadId(event);
        if (vcpu != null) {
            return "vCPU-" + vcpu + "-" + tid; //$NON-NLS-1$ //$NON-NLS-2$
        }
        String helper = fHelperThreads.get(Long.valueOf(tid));
        return (helper != null ? helper : getProcessNameFromEvent(event)) + "-" + tid; //$NON-NLS-1$
    }

    private static @Nullable Integer getVcpuForEvent(@NonNull ITmfEvent event) {
        String eventName = event.getName();
        if (isVMExit(eventName)) {
            return getIntField(event, fLayout.contextVcpuid());
        }
        return extractVcpuFromProcName(event);
    }

    private static @Nullable Integer resolveVcpu(@NonNull ITmfEvent event) {
        Integer vcpu = getIntField(event, fLayout.contextVcpuid());
        if (vcpu != null) {
            return vcpu;
        }
        return extractVcpuFromProcName(event);
    }

    private static final Pattern VCPU_NAME_PATTERN = Pattern.compile("CPU (\\d+)/KVM"); //$NON-NLS-1$

    private static @Nullable Integer extractVcpuFromProcName(@NonNull ITmfEvent event) {
        String procName = getProcessNameFromEvent(event).trim().replaceAll("\"", ""); //$NON-NLS-1$ //$NON-NLS-2$
        Matcher m = VCPU_NAME_PATTERN.matcher(procName);
        if (m.find()) {
            return Integer.valueOf(m.group(1));
        }
        return null;
    }

    // -------------------------------------------------------------------------
    // Helpers - event classification (host side)
    // -------------------------------------------------------------------------

    private static boolean isVMExit(String eventName) {
        return eventName.contains(fLayout.eventsKVMExit().iterator().next());
    }

    private static boolean isVMEntry(String eventName) {
        return eventName.contains(fLayout.eventsKVMEntry().iterator().next());
    }

    private static boolean isSyscallEntry(String eventName) {
        return eventName.startsWith(fLayout.eventSyscallEntryPrefix());
    }

    private static boolean isSyscallExit(String eventName) {
        return eventName.startsWith(fLayout.eventSyscallExitPrefix());
    }

    private static boolean isOtherKvmEvent(String eventName) {
        return eventName.startsWith(KVM_EVENT_PREFIX)
                && !isVMExit(eventName)
                && !isVMEntry(eventName);
    }

    private static String extractSyscallName(String eventName) {
        if (eventName.startsWith(fLayout.eventSyscallEntryPrefix())) {
            return eventName.substring(fLayout.eventSyscallEntryPrefix().length());
        }
        return eventName;
    }

    // -------------------------------------------------------------------------
    // Helpers - field extraction
    // -------------------------------------------------------------------------

    private static @Nullable Integer getIntField(@NonNull ITmfEvent event, @NonNull String fieldName) {
        ITmfEventField content = event.getContent();
        return content.getFieldValue(Integer.class, fieldName);
    }

    /**
     * Scheduler tid and state fields may be exposed as Integer or Long
     * depending on the trace; this reads either.
     */
    private static @Nullable Long getLongField(@NonNull ITmfEvent event, @NonNull String fieldName) {
        ITmfEventField content = event.getContent();
        Long asLong = content.getFieldValue(Long.class, fieldName);
        if (asLong != null) {
            return asLong;
        }
        Integer asInt = content.getFieldValue(Integer.class, fieldName);
        return asInt != null ? Long.valueOf(asInt.longValue()) : null;
    }

    private static String getProcessNameFromEvent(@NonNull ITmfEvent event) {
        ITmfEventField content = event.getContent();
        String value = content.getFieldValue(String.class, fLayout.contextProcessName());
        return value == null ? "unknown" : value; //$NON-NLS-1$
    }
}