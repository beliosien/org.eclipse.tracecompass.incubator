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
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystemBuilder;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;

import com.google.common.collect.ImmutableMap;

/**
 * The long ioctls of QEMU (KVM and VFIO), with their decoded name. Used by
 * {@link VcpuStateProvider}, like {@link BootChainTracker}.
 *
 * Attribute {@code QEMU ioctl/<tid>}: the name of the ioctl the QEMU thread is
 * in, from its entry to its exit. Every VFIO ioctl is kept (a few hundred);
 * the other ones only if they last at least {@link #MIN_NS}: QEMU makes
 * thousands of short KVM ioctls. KVM_RUN is never kept: it is
 * the vCPU running the guest, the vCPU rows already show it.
 *
 * VFIO numbers 15216 to 15218 mean two things (vfio.h): on a device fd they
 * are device ioctls (15217 = DEVICE_PCI_HOT_RESET), on the container fd they
 * are IOMMU ioctls (15217 = IOMMU_MAP_DMA). The device fds are the return
 * values of VFIO_GROUP_GET_DEVICE_FD (15210).
 *
 * Needs {@code lttng enable-event -k --syscall ioctl} and the procname and tid
 * contexts.
 *
 * @author Francois Belias
 */
public class QemuIoctlTracker {

    /** Parent attribute of the QEMU threads */
    public static final String ATTRIBUTE = "QEMU ioctl"; //$NON-NLS-1$

    /** Shortest ioctl kept: 1 ms */
    static final long MIN_NS = 1_000_000;

    private static final String ENTRY = "syscall_entry_ioctl"; //$NON-NLS-1$
    private static final String EXIT = "syscall_exit_ioctl"; //$NON-NLS-1$
    private static final String PROCNAME = "context._procname"; //$NON-NLS-1$
    private static final String TID = "context._tid"; //$NON-NLS-1$

    /** procname of QEMU (the kernel cuts it to 15 characters) */
    private static final String QEMU = "qemu-system-x86"; //$NON-NLS-1$

    private static final long KVM_RUN = 44672;
    private static final long VFIO_GROUP_GET_DEVICE_FD = 15210;

    /** Names that do not depend on the fd. Numbers checked on T (vfio.h) */
    private static final Map<Long, String> NAMES = ImmutableMap.<Long, String> builder()
            .put(44545L, "KVM_CREATE_VM") //$NON-NLS-1$
            .put(44547L, "KVM_CHECK_EXTENSION") //$NON-NLS-1$
            .put(1075883590L, "KVM_SET_USER_MEMORY_REGION") //$NON-NLS-1$
            .put(1074835010L, "KVM_GET_DIRTY_LOG") //$NON-NLS-1$
            .put(3222843072L, "KVM_CLEAR_DIRTY_LOG") //$NON-NLS-1$
            .put(3221794440L, "KVM_GET_MSRS") //$NON-NLS-1$
            .put(1075883638L, "KVM_IRQFD") //$NON-NLS-1$
            .put(1077980793L, "KVM_IOEVENTFD") //$NON-NLS-1$
            // VFIO = 15204 + n (VFIO_BASE + n in vfio.h)
            .put(15204L, "VFIO_GET_API_VERSION") //$NON-NLS-1$
            .put(15205L, "VFIO_CHECK_EXTENSION") //$NON-NLS-1$
            .put(15206L, "VFIO_SET_IOMMU") //$NON-NLS-1$
            .put(15207L, "VFIO_GROUP_GET_STATUS") //$NON-NLS-1$
            .put(15208L, "VFIO_GROUP_SET_CONTAINER") //$NON-NLS-1$
            .put(15209L, "VFIO_GROUP_UNSET_CONTAINER") //$NON-NLS-1$
            .put(15210L, "VFIO_GROUP_GET_DEVICE_FD") //$NON-NLS-1$
            .put(15211L, "VFIO_DEVICE_GET_INFO") //$NON-NLS-1$
            .put(15212L, "VFIO_DEVICE_GET_REGION_INFO") //$NON-NLS-1$
            .put(15213L, "VFIO_DEVICE_GET_IRQ_INFO") //$NON-NLS-1$
            .put(15214L, "VFIO_DEVICE_SET_IRQS") //$NON-NLS-1$
            .put(15215L, "VFIO_DEVICE_RESET") //$NON-NLS-1$
            .build();

    /** 15216 to 15221 on a device fd */
    private static final Map<Long, String> DEVICE_NAMES = ImmutableMap.<Long, String> builder()
            .put(15216L, "VFIO_DEVICE_GET_PCI_HOT_RESET_INFO") //$NON-NLS-1$
            .put(15217L, "VFIO_DEVICE_PCI_HOT_RESET") //$NON-NLS-1$
            .put(15218L, "VFIO_DEVICE_QUERY_GFX_PLANE") //$NON-NLS-1$
            .put(15219L, "VFIO_DEVICE_GET_GFX_DMABUF") //$NON-NLS-1$
            .put(15220L, "VFIO_DEVICE_IOEVENTFD") //$NON-NLS-1$
            .put(15221L, "VFIO_DEVICE_FEATURE") //$NON-NLS-1$
            .build();

    /** 15216 to 15221 on the container fd */
    private static final Map<Long, String> IOMMU_NAMES = ImmutableMap.<Long, String> builder()
            .put(15216L, "VFIO_IOMMU_GET_INFO") //$NON-NLS-1$
            .put(15217L, "VFIO_IOMMU_MAP_DMA") //$NON-NLS-1$
            .put(15218L, "VFIO_IOMMU_UNMAP_DMA") //$NON-NLS-1$
            .put(15219L, "VFIO_IOMMU_ENABLE") //$NON-NLS-1$
            .put(15220L, "VFIO_IOMMU_DISABLE") //$NON-NLS-1$
            .put(15221L, "VFIO_IOMMU_DIRTY_PAGES") //$NON-NLS-1$
            .build();

    /** An ioctl seen at its entry, written at its exit if it was long */
    private static final class Pending {
        final long fStart;
        final long fCmd;
        final long fFd;

        Pending(long start, long cmd, long fd) {
            fStart = start;
            fCmd = cmd;
            fFd = fd;
        }
    }

    /** QEMU thread id -> its ioctl in progress */
    private final Map<Long, Pending> fPending = new HashMap<>();

    /** The fds of VFIO devices (returned by VFIO_GROUP_GET_DEVICE_FD) */
    private final Set<Long> fDeviceFds = new HashSet<>();

    /**
     * Look at one event of the trace.
     *
     * @param ss
     *            the state system being built
     * @param event
     *            the event
     */
    public void handle(ITmfStateSystemBuilder ss, ITmfEvent event) {
        String name = event.getName();
        if (!name.equals(ENTRY) && !name.equals(EXIT)) {
            return;
        }
        long ts = event.getTimestamp().toNanos();
        Long tid = field(event, TID);
        if (tid == null) {
            return;
        }

        if (name.equals(ENTRY)) {
            // Only QEMU (procname is a String: compare it with equals)
            String procname = stringField(event, PROCNAME);
            if (procname == null || !procname.equals(QEMU)) {
                return;
            }
            // cmd and fd are numbers: field(), not stringField()
            Long cmd = field(event, "cmd"); //$NON-NLS-1$
            Long fd = field(event, "fd"); //$NON-NLS-1$
            if (cmd == null || fd == null || cmd == KVM_RUN) {
                return;
            }
            fPending.put(tid, new Pending(ts, cmd, fd));

        } else {
            Pending pending = fPending.remove(tid);
            if (pending == null) {
                return;
            }
            Long ret = field(event, "ret"); //$NON-NLS-1$
            if (pending.fCmd == VFIO_GROUP_GET_DEVICE_FD && ret != null && ret >= 0) {
                // The return value is the fd of a VFIO device
                fDeviceFds.add(ret);
            }
            if (isVfio(pending.fCmd) || ts - pending.fStart >= MIN_NS) {
                // Written now, from its entry time (like the initcalls)
                int quark = ss.getQuarkAbsoluteAndAdd(ATTRIBUTE, String.valueOf(tid));
                ss.modifyAttribute(pending.fStart, nameOf(pending.fCmd, pending.fFd), quark);
                ss.modifyAttribute(ts, (Object) null, quark);
            }
        }
    }

    /**
     * Is this a VFIO ioctl? They are all _IO(VFIO_TYPE, n) with VFIO_TYPE =
     * ';' (0x3B): 0x3B00 to 0x3BFF, no size bits.
     */
    private static boolean isVfio(long cmd) {
        return (cmd & ~0xFFL) == 0x3B00;
    }

    /**
     * The name of an ioctl.
     *
     * @return the name, or the number as text if we do not know it
     */
    private String nameOf(long cmd, long fd) {
        // 15216 to 15218: the meaning depends on the fd
        Map<Long, String> shared = fDeviceFds.contains(fd) ? DEVICE_NAMES : IOMMU_NAMES;
        String name = shared.get(cmd);
        if (name == null) {
            name = NAMES.get(cmd);
        }
        return name != null ? name : String.valueOf(cmd);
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
}
