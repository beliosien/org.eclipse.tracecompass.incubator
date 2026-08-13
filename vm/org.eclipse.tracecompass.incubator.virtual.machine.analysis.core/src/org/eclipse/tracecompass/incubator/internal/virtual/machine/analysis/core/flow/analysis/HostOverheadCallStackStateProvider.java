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
import java.util.Map;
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
 * State provider for host-side overhead analysis, now able to run on a
 * fused host+guest experiment and enrich the "guest" frame with the actual
 * guest-side call stack (active thread, syscalls, irqs).
 *
 * <p>
 * Responsibilities are split across dedicated helper classes so this class
 * stays focused on event dispatch:
 * <ul>
 *   <li>{@link TraceRoleResolver} — lazily learns which constituent trace of
 *       the experiment is the host and which is the guest, based on event
 *       semantics (kvm_*, vmsync_*_host/guest), never on trace names.</li>
 *   <li>{@link VcpuGuestCpuMapper} — maps a host vcpu_id to the guest's own
 *       logical CPU number (and back).</li>
 *   <li>{@link GuestCallStackTracker} — maintains the nested guest call
 *       stack (thread / syscall / irq) inside the "guest" frame.</li>
 *   <li>{@link VcpuState} — per-vCPU execution state.</li>
 * </ul>
 *
 * <p>
 * Structure built for each vCPU:
 *
 * <pre>
 * Processes
 *   └─ vCPU-N
 *        └─ vCPU-N-[tid]
 *             └─ CallStack
 *                  └─ kvm_exit (EXIT_REASON_xxx)   ← outer frame
 *                  │    └─ syscall_entry_xxx        ← inner frames (host)
 *                  └─ guest                          ← time in the VM
 *                       └─ <guest thread>             ← via guest sched_switch
 *                            └─ <guest syscall/irq>    ← nested guest activity
 * </pre>
 *
 * @author Francois Belias
 */
public class HostOverheadCallStackStateProvider extends CallStackStateProvider {

    private static final int VERSION = 3;

    private static final String KVM_EVENT_PREFIX = "kvm_"; //$NON-NLS-1$
    private static final String GUEST_FRAME_NAME = "guest"; //$NON-NLS-1$

    private static final VMNativeEventLayout fLayout = VMNativeEventLayout.getInstance();

    private final Map<Integer, VcpuState> fVcpuStates = new HashMap<>();
    private final TraceRoleResolver fTraceRoles = new TraceRoleResolver(fLayout);
    private final GuestCallStackTracker fGuestTracker = new GuestCallStackTracker(fLayout);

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

        if (isSyscallEntry(eventName) || isSyscallExit(eventName)) {
            Integer vcpu = extractVcpuFromProcName(event);
            if (vcpu != null) {
                VcpuState state = fVcpuStates.get(vcpu);
                return state != null && state.isInExit();
            }
            return false;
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
        }

        super.eventHandle(event);
    }

    @Override
    protected int getProcessId(@NonNull ITmfEvent event) {
        Integer vcpu = getVcpuForEvent(event);
        return vcpu != null ? vcpu : UNKNOWN_PID;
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
        return getProcessNameFromEvent(event);
    }

    @Override
    public @Nullable String getThreadName(@NonNull ITmfEvent event) {
        Integer vcpu = getVcpuForEvent(event);
        long tid = getThreadId(event);
        if (vcpu != null) {
            return "vCPU-" + vcpu + "-" + tid; //$NON-NLS-1$ //$NON-NLS-2$
        }
        return getProcessNameFromEvent(event) + "-" + tid; //$NON-NLS-1$
    }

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

            int callStackQuark = getOrCreateCallStackQuark(ss, vcpu, tid);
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

            int callStackQuark = getOrCreateCallStackQuark(ss, vcpu, tid);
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

        int callStackQuark = getOrCreateCallStackQuark(ss, vcpu, tid);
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
        int callStackQuark = getOrCreateCallStackQuark(ss, vcpu, state.getHostTid());
        fGuestTracker.handleEvent(ss, callStackQuark, state, event);
    }

    private void closePendingOtherEvent(ITmfStateSystemBuilder ss, int vcpu, long tid, long timestamp) {
        VcpuState state = fVcpuStates.get(vcpu);
        if (state != null && state.getPendingOtherEvent() != null) {
            int callStackQuark = getOrCreateCallStackQuark(ss, vcpu, tid);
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

    private static @Nullable Integer extractVcpuFromProcName(@NonNull ITmfEvent event) {
        String procName = getProcessNameFromEvent(event).trim().replaceAll("\"", ""); //$NON-NLS-1$ //$NON-NLS-2$
        Pattern p = Pattern.compile("CPU (\\d+)/KVM"); //$NON-NLS-1$
        Matcher m = p.matcher(procName);
        if (m.find()) {
            return Integer.parseInt(m.group(1));
        }
        return null;
    }

    // -------------------------------------------------------------------------
    // Helpers — event classification (host side)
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
    // Helpers — field extraction
    // -------------------------------------------------------------------------

    private static @Nullable Integer getIntField(@NonNull ITmfEvent event, @NonNull String fieldName) {
        ITmfEventField content = event.getContent();
        return content.getFieldValue(Integer.class, fieldName);
    }

    private static String getProcessNameFromEvent(@NonNull ITmfEvent event) {
        ITmfEventField content = event.getContent();
        String value = content.getFieldValue(String.class, fLayout.contextProcessName());
        return value == null ? "unknown" : value; //$NON-NLS-1$
    }
}