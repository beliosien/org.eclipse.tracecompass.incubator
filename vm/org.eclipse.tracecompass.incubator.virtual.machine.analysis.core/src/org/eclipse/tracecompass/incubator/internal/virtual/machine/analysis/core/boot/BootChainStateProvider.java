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

import java.util.ArrayList;
import java.util.List;

import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystemBuilder;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;
import org.eclipse.tracecompass.tmf.core.statesystem.AbstractTmfStateProvider;
import org.eclipse.tracecompass.tmf.core.statesystem.ITmfStateProvider;
import org.eclipse.tracecompass.tmf.core.trace.ITmfTrace;

/**
 * The boot chain of a VM, from {@code virsh start} to the end of the guest
 * boot, cut into phases by milestones seen in the host trace.
 *
 * Attribute {@code Boot}: the name of the current phase. A phase goes from one
 * milestone found to the next one found. If a milestone is missing, the phase
 * is named after everything it covers ("firmware + GRUB + kernel (early)"):
 * nothing is guessed.
 *
 * @author Francois Belias
 */
public class BootChainStateProvider extends AbstractTmfStateProvider {

    private static final String ID = "org.eclipse.tracecompass.incubator.virtual.machine.analysis.core.boot.chain"; //$NON-NLS-1$

    /* Milestones, in boot order (their index is their order) */
    static final int J0_VIRSH = 0;
    static final int J1_QEMU = 1;
    static final int J2_RESET = 2;
    static final int J3_LINUX = 3;
    static final int J4_TRACER = 4;
    static final int J5_INITRAMFS = 5;
    static final int J6_SYSTEMD = 6;
    static final int END = 7;
    static final int NONE = -1;

    /** PHASES[i]: the phase that goes from milestone i to milestone i + 1 */
    static final String[] PHASES = {
            "libvirt", //$NON-NLS-1$
            "QEMU", //$NON-NLS-1$
            "firmware + GRUB", //$NON-NLS-1$
            "kernel (early)", //$NON-NLS-1$
            "kernel (initcalls)", //$NON-NLS-1$
            "initramfs", //$NON-NLS-1$
            "systemd", //$NON-NLS-1$
    };

    /** The last milestone found, and when */
    private int fLast = NONE;
    private long fLastTime;

    /**
     * The end of the boot is the LAST systemd-update-utmp: only known at the
     * end of the trace
     */
    private long fEndTime = -1;

    /** Time of the last event, to close a boot whose end was not seen */
    private long fLastEventTime;

    /**
     * Constructor
     *
     * @param trace
     *            the host trace
     */
    public BootChainStateProvider(ITmfTrace trace) {
        super(trace, ID);
    }

    @Override
    public int getVersion() {
        return 1;
    }

    @Override
    public ITmfStateProvider getNewInstance() {
        return new BootChainStateProvider(getTrace());
    }

    // ------------------------------------------------------------------------
    // Your part: recognise the milestones
    // ------------------------------------------------------------------------

    /**
     * Which milestone (J0 to J6) this event is, or NONE.
     *
     * Each one only counts the first time: {@link #eventHandle} takes care of
     * that, this method only says "this event looks like milestone n".
     */
    private static int milestoneOf(ITmfEvent event) {
        String name = event.getName();

        if (name.equals("sched_process_exec")) { //$NON-NLS-1$
            String filename = stringField(event, "filename"); //$NON-NLS-1$
            if (filename == null) {
                return NONE;
            }
            if (filename.equals("/usr/bin/virsh")) { //$NON-NLS-1$
                return J0_VIRSH;
            }
            if (filename.endsWith("qemu-system-x86_64")) { //$NON-NLS-1$
                return J1_QEMU;
            }

        } else if (name.equals("kvm_x86_exit")) { //$NON-NLS-1$
            Long vcpuId = field(event, "vcpu_id"); //$NON-NLS-1$
            Long guestRip = field(event, "guest_rip"); //$NON-NLS-1$
            if (vcpuId != null && guestRip != null && vcpuId == 0 && guestRip == 0xfff0) {
                return J2_RESET;
            }

        } else if (name.equals("kvm_x86_msr")) { //$NON-NLS-1$
            Long write = field(event, "write"); //$NON-NLS-1$
            Long ecx = field(event, "ecx"); //$NON-NLS-1$
            Long data = field(event, "data"); //$NON-NLS-1$
            if (write != null && ecx != null && data != null
                    && write == 1 && ecx == 0x4b564d01 && data >= 0x100000) {
                return J3_LINUX;
            }

        } else if (name.equals("kvm_x86_hypercall")) { //$NON-NLS-1$
            Long nr = field(event, "nr"); //$NON-NLS-1$
            if (nr != null && nr == 300) {
                return J4_TRACER;
            }
            String path = path304(event);
            Long pid = field(event, "a0"); //$NON-NLS-1$
            if (path != null && pid != null && pid == 1) {
                if (path.equals("/init")) { //$NON-NLS-1$
                    return J5_INITRAMFS;
                }
                if (path.equals("/sbin/init")) { //$NON-NLS-1$
                    return J6_SYSTEMD;
                }
            }
        }
        return NONE;
    }

    /**
     * Is this event a systemd-update-utmp exec (hypercall 304 whose path ends
     * with "systemd-update-utmp")? The last one is the end of the boot.
     */
    private static boolean isUtmp(ITmfEvent event) {
        if (!event.getName().equals("kvm_x86_hypercall")) { //$NON-NLS-1$
            return false;
        }
        String path = path304(event);
        return path != null && path.endsWith("systemd-update-utmp"); //$NON-NLS-1$
    }

    /**
     * Path of a 304 hypercall (last 24 characters of the exec'd file), or null
     * if this hypercall is not a 304.
     */
    private static @Nullable String path304(ITmfEvent event) {
        Long nr = field(event, "nr"); //$NON-NLS-1$
        Long a1 = field(event, "a1"); //$NON-NLS-1$
        Long a2 = field(event, "a2"); //$NON-NLS-1$
        Long a3 = field(event, "a3"); //$NON-NLS-1$
        if (nr == null || nr != 304 || a1 == null || a2 == null || a3 == null) {
            return null;
        }
        return HypercallText.decode(a1, a2, a3);
    }


    // ------------------------------------------------------------------------
    // Field helpers
    // ------------------------------------------------------------------------

    private static @Nullable Long field(ITmfEvent event, String name) {
        Long asLong = event.getContent().getFieldValue(Long.class, name);
        if (asLong != null) {
            return asLong;
        }
        Integer asInt = event.getContent().getFieldValue(Integer.class, name);
        return asInt == null ? null : asInt.longValue();
    }

    private static @Nullable String stringField(ITmfEvent event, String name) {
        return event.getContent().getFieldValue(String.class, name);
    }

    // ------------------------------------------------------------------------
    // Building the phases (done)
    // ------------------------------------------------------------------------

    @Override
    protected void eventHandle(ITmfEvent event) {
        ITmfStateSystemBuilder ss = getStateSystemBuilder();
        if (ss == null) {
            return;
        }
        long ts = event.getTimestamp().toNanos();
        fLastEventTime = ts;

        if (isUtmp(event)) {
            fEndTime = ts;
            return;
        }
        int milestone = milestoneOf(event);
        // Only the first time, and only forward: once J4 is found, a late J2 is ignored
        if (milestone == NONE || milestone <= fLast) {
            return;
        }
        if (fLast != NONE) {
            writePhase(ss, fLast, milestone);
        }
        fLast = milestone;
        fLastTime = ts;
    }

    /**
     * The phase from the last milestone found to this one, written from the
     * last milestone's time (the next write closes it).
     */
    private void writePhase(ITmfStateSystemBuilder ss, int from, int to) {
        int quark = ss.getQuarkAbsoluteAndAdd("Boot"); //$NON-NLS-1$
        ss.modifyAttribute(fLastTime, phaseName(from, to), quark);
    }

    /**
     * "firmware + GRUB" from J2 to J3; "firmware + GRUB + kernel (early)" from
     * J2 to J4 when J3 is missing.
     */
    static String phaseName(int from, int to) {
        List<String> parts = new ArrayList<>();
        for (int i = from; i < to; i++) {
            parts.add(PHASES[i]);
        }
        return String.join(" + ", parts); //$NON-NLS-1$
    }

    @Override
    public void done() {
        ITmfStateSystemBuilder ss = getStateSystemBuilder();
        if (ss == null || fLast == NONE) {
            return;
        }
        int quark = ss.getQuarkAbsoluteAndAdd("Boot"); //$NON-NLS-1$
        if (fEndTime > fLastTime) {
            // The last phase ends at the last systemd-update-utmp
            ss.modifyAttribute(fLastTime, phaseName(fLast, END), quark);
            ss.modifyAttribute(fEndTime, (Object) null, quark);
        } else if (fLast < END) {
            // End not seen: say so rather than invent it
            String name = phaseName(fLast, Math.min(fLast + 1, END)) + " (end not seen)"; //$NON-NLS-1$
            ss.modifyAttribute(fLastTime, name, quark);
            ss.modifyAttribute(fLastEventTime, (Object) null, quark);
        }
    }
}
