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

import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystemBuilder;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;

/**
 * The QMP dialogue between libvirt and QEMU, from the syscalls on the QMP
 * socket. Used by {@link VcpuStateProvider}, like {@link BootChainTracker}.
 *
 * libvirt sends one command at a time and waits for the reply:
 *
 * <pre>
 * libvirt write          the command (more than 8 bytes: not an eventfd)
 * QEMU recvmsg x N       QEMU reads it, one byte per recvmsg
 * QEMU sendmsg           the reply
 * libvirt read           libvirt reads the reply
 * </pre>
 *
 * Attributes, written when libvirt reads the reply:
 * <ul>
 * <li>{@code QMP/libvirt}: "waiting for QEMU" from the command to the reply
 * read. The gaps are libvirt working between two commands.</li>
 * <li>{@code QMP/QEMU monitor}: "reading N bytes" from the first byte to the
 * last, then "executing" until the reply.</li>
 * </ul>
 *
 * The threads are found by name patterns that come from libvirt and QEMU, not
 * from the VM: libvirt's thread for a VM is {@code vm-<VM name>}, QEMU's
 * monitor thread is {@code IO mon_iothread}. The fds are learned: the QEMU fd
 * is the one the monitor thread does recvmsg on, the libvirt fd is the one of
 * the libvirt write just before the first byte QEMU reads.
 *
 * @author Francois Belias
 */
public class QmpTracker {

    /** Parent attribute */
    public static final String ATTRIBUTE = "QMP"; //$NON-NLS-1$
    /** Row of libvirt */
    public static final String LIBVIRT = "libvirt"; //$NON-NLS-1$
    /** Row of the QEMU monitor */
    public static final String QEMU = "QEMU monitor"; //$NON-NLS-1$

    /** Value of the libvirt row */
    public static final String WAITING = "waiting for QEMU"; //$NON-NLS-1$
    /** Start of the value of the QEMU row while it reads */
    public static final String READING = "reading"; //$NON-NLS-1$
    /** Value of the QEMU row while it executes */
    public static final String EXECUTING = "executing"; //$NON-NLS-1$

    private static final String WRITE = "syscall_entry_write"; //$NON-NLS-1$
    private static final String READ = "syscall_entry_read"; //$NON-NLS-1$
    private static final String RECVMSG = "syscall_entry_recvmsg"; //$NON-NLS-1$
    private static final String SENDMSG = "syscall_entry_sendmsg"; //$NON-NLS-1$
    private static final String PROCNAME = "context._procname"; //$NON-NLS-1$

    private static final String LIBVIRT_PREFIX = "vm-"; //$NON-NLS-1$
    private static final String QEMU_MONITOR = "IO mon_iothread"; //$NON-NLS-1$
    private static final String QEMU_PREFIX = "qemu-system-"; //$NON-NLS-1$

    /** An eventfd write is 8 bytes: a QMP command is longer */
    private static final long EVENTFD_SIZE = 8;

    private static final long UNKNOWN = -1;

    /** The QMP fds, learned from the trace */
    private long fQemuFd = UNKNOWN;
    private long fLibvirtFd = UNKNOWN;

    /** Last libvirt write longer than an eventfd: maybe a command */
    private long fLastWriteTime = UNKNOWN;
    private long fLastWriteFd = UNKNOWN;

    /** The command in progress (UNKNOWN: not reached yet) */
    private long fSend = UNKNOWN;
    private long fFirstByte = UNKNOWN;
    private long fLastByte = UNKNOWN;
    private long fReply = UNKNOWN;
    private int fBytes;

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
        if (!name.equals(WRITE) && !name.equals(READ) && !name.equals(RECVMSG) && !name.equals(SENDMSG)) {
            return;
        }
        String procname = event.getContent().getFieldValue(String.class, PROCNAME);
        Long fd = field(event, "fd"); //$NON-NLS-1$
        if (procname == null || fd == null) {
            return;
        }
        long ts = event.getTimestamp().toNanos();

        if (procname.startsWith(LIBVIRT_PREFIX)) {
            if (name.equals(WRITE)) {
                Long count = field(event, "count"); //$NON-NLS-1$
                if (count == null || count <= EVENTFD_SIZE) {
                    return;
                }
                fLastWriteTime = ts;
                fLastWriteFd = fd;
                if (fd == fLibvirtFd && fSend == UNKNOWN) {
                    // A new command
                    fSend = ts;
                }
            } else if (name.equals(READ) && fd == fLibvirtFd && fReply != UNKNOWN) {
                // libvirt reads the reply: the round trip is complete
                write(ss, ts);
            }

        } else if (procname.equals(QEMU_MONITOR) && name.equals(RECVMSG)) {
            if (fQemuFd == UNKNOWN) {
                // The first byte QEMU reads: learn both fds
                fQemuFd = fd;
                fLibvirtFd = fLastWriteFd;
                fSend = fLastWriteTime;
            }
            if (fd == fQemuFd && fSend != UNKNOWN && fReply == UNKNOWN) {
                if (fFirstByte == UNKNOWN) {
                    fFirstByte = ts;
                }
                fLastByte = ts;
                fBytes++;
            }

        } else if (procname.startsWith(QEMU_PREFIX) && name.equals(SENDMSG)) {
            // A reply only if QEMU has read a command; otherwise it is the
            // greeting or an event QEMU sends by itself
            if (fd == fQemuFd && fLastByte != UNKNOWN && fReply == UNKNOWN) {
                fReply = ts;
            }
        }
    }

    /**
     * Write the round trip that libvirt just closed, from its past times (no
     * other write was made on these attributes since).
     */
    private void write(ITmfStateSystemBuilder ss, long recv) {
        int libvirt = ss.getQuarkAbsoluteAndAdd(ATTRIBUTE, LIBVIRT);
        int qemu = ss.getQuarkAbsoluteAndAdd(ATTRIBUTE, QEMU);
        if (fSend != UNKNOWN && fFirstByte != UNKNOWN) {
            ss.modifyAttribute(fSend, WAITING, libvirt);
            ss.modifyAttribute(recv, (Object) null, libvirt);
            ss.modifyAttribute(fFirstByte, READING + ' ' + fBytes + " bytes", qemu); //$NON-NLS-1$
            ss.modifyAttribute(fLastByte, EXECUTING, qemu);
            ss.modifyAttribute(fReply, (Object) null, qemu);
        }
        fSend = UNKNOWN;
        fFirstByte = UNKNOWN;
        fLastByte = UNKNOWN;
        fReply = UNKNOWN;
        fBytes = 0;
    }

    private static @Nullable Long field(ITmfEvent event, String name) {
        Long asLong = event.getContent().getFieldValue(Long.class, name);
        if (asLong != null) {
            return asLong;
        }
        Integer asInt = event.getContent().getFieldValue(Integer.class, name);
        return asInt == null ? null : asInt.longValue();
    }
}
