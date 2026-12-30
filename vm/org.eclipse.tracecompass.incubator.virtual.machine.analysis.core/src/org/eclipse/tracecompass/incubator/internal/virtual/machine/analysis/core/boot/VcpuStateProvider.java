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
package org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.boot;

import java.util.HashMap;
import java.util.Map;

import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystemBuilder;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;
import org.eclipse.tracecompass.tmf.core.statesystem.AbstractTmfStateProvider;
import org.eclipse.tracecompass.tmf.core.statesystem.ITmfStateProvider;
import org.eclipse.tracecompass.tmf.core.trace.ITmfTrace;

/**
 * State of each vCPU over time, from the host trace only.
 *
 * Attribute {@code VCPUs/<n>/state}, an integer:
 * <ul>
 * <li>{@link #GUEST} (-1): the vCPU runs guest code</li>
 * <li>{@link #PREEMPTED} (-2): the vCPU is out of the guest and its host thread
 * was taken off the CPU while still runnable</li>
 * <li>0 or more: the vCPU is out of the guest, the value is the exit reason
 * (12 = HLT, 30 = IO_INSTRUCTION, 49 = EPT_MISCONFIG, ...)</li>
 * </ul>
 *
 * The vCPU of an event is found from the host thread ({@code context._tid}):
 * the {@code vcpu_id} of {@code kvm_x86_entry} is wrong on our LTTng, so only
 * {@code kvm_x86_exit} tells which thread is which vCPU.
 *
 * If the guest sends the initcall hypercalls (302, 303, 305, 306), each
 * initcall is also kept under the vCPU that started it (the one that sent the
 * 302): {@code VCPUs/<n>/initcalls/<guest pid>} = its name, from the 302 to the
 * 303. If the 303 comes from another vCPU, the name says so:
 * {@code "acpi_init (-> vCPU 2)"}. The host does not see when the guest moved
 * it, only that it ended elsewhere.
 *
 * The boot phases (attribute {@code Boot}) are built on the same events by
 * {@link BootChainTracker}.
 *
 * Needs the events kvm_x86_exit, kvm_x86_entry, sched_switch and the tid
 * context ({@code lttng add-context -k -t tid}).
 *
 * @author Francois Belias
 */
public class VcpuStateProvider extends AbstractTmfStateProvider {

    /** The vCPU runs guest code */
    public static final int GUEST = -1;
    /** The vCPU is out of the guest and its thread was preempted on the host */
    public static final int PREEMPTED = -2;

    private static final String ID = "org.eclipse.tracecompass.incubator.virtual.machine.analysis.core.boot.vcpu.state"; //$NON-NLS-1$

    private static final String KVM_EXIT = "kvm_x86_exit"; //$NON-NLS-1$
    private static final String KVM_ENTRY = "kvm_x86_entry"; //$NON-NLS-1$
    private static final String SCHED_SWITCH = "sched_switch"; //$NON-NLS-1$
    private static final String HYPERCALL = "kvm_x86_hypercall"; //$NON-NLS-1$
    private static final String TID = "context._tid"; //$NON-NLS-1$

    private static final long HC_START = 302;
    private static final long HC_FINISH = 303;
    private static final long HC_NAME = 305;
    private static final long HC_NAME2 = 306;

    /** {@code prev_state} of a task that left the CPU while still runnable */
    private static final long TASK_RUNNING = 0;

    /** Initcall address -> function name, filled by 305 and 306 */
    private final Map<Long, String> fNames = new HashMap<>();

    /** An initcall seen at its 302, written when its 303 arrives */
    private static final class Started {
        final long fStart;
        final String fName;
        final int fVcpu;

        Started(long start, String name, int vcpu) {
            fStart = start;
            fName = name;
            fVcpu = vcpu;
        }
    }

    /** Guest pid -> its initcall in progress */
    private final Map<Long, Started> fRunning = new HashMap<>();

    /** Host thread id -> vCPU number, learned from kvm_x86_exit */
    private final Map<Long, Integer> fVcpuOfTid = new HashMap<>();

    /** vCPU number -> reason of its current exit, to restore after a preemption */
    private final Map<Integer, Integer> fReason = new HashMap<>();

    /** The boot phases (attribute "Boot"), on the same events */
    private final BootChainTracker fBootChain = new BootChainTracker();

    /** The long QEMU ioctls (attribute "QEMU ioctl/<tid>") */
    private final QemuIoctlTracker fQemuIoctl = new QemuIoctlTracker();

    /** The QMP dialogue between libvirt and QEMU (attribute "QMP") */
    private final QmpTracker fQmp = new QmpTracker();

    /**
     * Constructor
     *
     * @param trace
     *            the host trace
     */
    public VcpuStateProvider(ITmfTrace trace) {
        super(trace, ID);
    }

    @Override
    public int getVersion() {
        // 2: initcalls added, 3: initcalls under the vCPU that started them,
        // 4: boot phases, 5: QEMU ioctls, 6: every VFIO ioctl,
        // 7: all VFIO names, 8: QMP
        return 8;
    }

    @Override
    public ITmfStateProvider getNewInstance() {
        return new VcpuStateProvider(getTrace());
    }

    /**
     * Read one field as a long, or null if it is missing (LTTng gives some
     * fields as Integer, others as Long).
     */
    private static @Nullable Long field(ITmfEvent event, String name) {
        Long asLong = event.getContent().getFieldValue(Long.class, name);
        if (asLong != null) {
            return asLong;
        }
        Integer asInt = event.getContent().getFieldValue(Integer.class, name);
        return asInt == null ? null : asInt.longValue();
    }

    @Override
    protected void eventHandle(ITmfEvent event) {
        ITmfStateSystemBuilder ss = getStateSystemBuilder();
        if (ss == null) {
            return;
        }
        long ts = event.getTimestamp().toNanos();
        String name = event.getName();

        // The boot phases look at every event (exec, MSR, hypercalls...)
        fBootChain.handle(ss, event);
        fQemuIoctl.handle(ss, event);
        fQmp.handle(ss, event);

        if (name.equals(KVM_EXIT)) {
            Long vcpuId = field(event, "vcpu_id"); //$NON-NLS-1$
            Long reason = field(event, "exit_reason"); //$NON-NLS-1$
            Long tid = field(event, TID);
            if (vcpuId == null || reason == null || tid == null) {
                return;
            }
            int vcpu = vcpuId.intValue();
            fVcpuOfTid.put(tid, vcpu);
            fReason.put(vcpu, reason.intValue());
            setState(ss, ts, vcpu, reason.intValue());

        } else if (name.equals(KVM_ENTRY)) {
            Integer vcpu = vcpuOfTid(field(event, TID));
            if (vcpu == null) {
                return;
            }
            fReason.remove(vcpu);
            setState(ss, ts, vcpu, GUEST);

        } else if (name.equals(SCHED_SWITCH)) {
            /*
             * A vCPU thread can only leave the host CPU while it is out of the
             * guest, so there is no need to check that it is out.
             */
            Integer prev = vcpuOfTid(field(event, "prev_tid")); //$NON-NLS-1$
            Long prevState = field(event, "prev_state"); //$NON-NLS-1$
            if (prev != null && prevState != null && prevState == TASK_RUNNING) {
                // Still runnable but taken off the CPU: preempted by the host
                setState(ss, ts, prev, PREEMPTED);
            }
            // Other prev_state: it sleeps by itself (HLT, waiting for QEMU),
            // the exit reason stays

            Integer next = vcpuOfTid(field(event, "next_tid")); //$NON-NLS-1$
            if (next != null) {
                Integer reason = fReason.get(next);
                if (reason != null) {
                    // Back on a CPU, still out of the guest: back to its reason
                    setState(ss, ts, next, reason);
                }
            }

        } else if (name.equals(HYPERCALL)) {
            handleInitcall(ss, ts, event);
        }
    }

    @Override
    public void done() {
        ITmfStateSystemBuilder ss = getStateSystemBuilder();
        if (ss != null) {
            // Close the last boot phase
            fBootChain.done(ss);
        }
    }

    /**
     * Initcall hypercalls: 305/306 give the name of an address, 302 starts the
     * initcall of a guest pid, 303 ends it.
     */
    private void handleInitcall(ITmfStateSystemBuilder ss, long ts, ITmfEvent event) {
        Long nr = field(event, "nr"); //$NON-NLS-1$
        Long addr = field(event, "a0"); //$NON-NLS-1$
        if (nr == null || addr == null) {
            return;
        }
        if (nr == HC_NAME || nr == HC_NAME2) {
            Long a1 = field(event, "a1"); //$NON-NLS-1$
            Long a2 = field(event, "a2"); //$NON-NLS-1$
            Long a3 = field(event, "a3"); //$NON-NLS-1$
            if (a1 == null || a2 == null || a3 == null) {
                return;
            }
            String part = HypercallText.decode(a1, a2, a3);
            if (nr == HC_NAME) {
                fNames.put(addr, part);
            } else {
                fNames.merge(addr, part, String::concat);
            }
        } else if (nr == HC_START) {
            // The hypercall comes right after its VMCALL exit, which told us
            // which vCPU this thread is
            Long pid = field(event, "a1"); //$NON-NLS-1$
            Integer vcpu = vcpuOfTid(field(event, TID));
            if (pid == null || vcpu == null) {
                return;
            }
            String initcall = fNames.getOrDefault(addr, String.format("0x%x", addr)); //$NON-NLS-1$
            // Not written yet: the label depends on the vCPU of the 303
            fRunning.put(pid, new Started(ts, initcall, vcpu));
        } else if (nr == HC_FINISH) {
            Long pid = field(event, "a2"); //$NON-NLS-1$
            Started started = pid == null ? null : fRunning.remove(pid);
            if (started == null) {
                return;
            }
            Integer endVcpu = vcpuOfTid(field(event, TID));
            String label = started.fName;
            if (endVcpu != null && endVcpu != started.fVcpu) {
                label += " (-> vCPU " + endVcpu + ')'; //$NON-NLS-1$
            }
            /*
             * Written now, from its start: allowed because nothing else wrote
             * this attribute since the end of the previous initcall of this pid
             */
            int quark = ss.getQuarkAbsoluteAndAdd("VCPUs", String.valueOf(started.fVcpu), "initcalls", String.valueOf(pid)); //$NON-NLS-1$ //$NON-NLS-2$
            ss.modifyAttribute(started.fStart, label, quark);
            ss.modifyAttribute(ts, (Object) null, quark);
        }
    }

    /**
     * vCPU run by this host thread, or null if the thread is not a known vCPU
     * thread (or the tid is missing).
     */
    private @Nullable Integer vcpuOfTid(@Nullable Long tid) {
        return tid == null ? null : fVcpuOfTid.get(tid);
    }

    /**
     * Set VCPUs/vcpu/state to this value from this time on.
     */
    private static void setState(ITmfStateSystemBuilder ss, long ts, int vcpu, int value) {
        int quark = ss.getQuarkAbsoluteAndAdd("VCPUs", String.valueOf(vcpu), "state"); //$NON-NLS-1$ //$NON-NLS-2$
        ss.modifyAttribute(ts, value, quark);
    }
}
