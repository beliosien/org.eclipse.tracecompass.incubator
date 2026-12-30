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
    private static final String TID = "context._tid"; //$NON-NLS-1$

    /** {@code prev_state} of a task that left the CPU while still runnable */
    private static final long TASK_RUNNING = 0;

    /** Host thread id -> vCPU number, learned from kvm_x86_exit */
    private final Map<Long, Integer> fVcpuOfTid = new HashMap<>();

    /** vCPU number -> reason of its current exit, to restore after a preemption */
    private final Map<Integer, Integer> fReason = new HashMap<>();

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
        return 1;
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
