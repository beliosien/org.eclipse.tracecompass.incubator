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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

import org.eclipse.jdt.annotation.Nullable;

/**
 * Tracks per-vCPU execution state used by
 * {@link HostOverheadCallStackStateProvider}:
 * <ul>
 *   <li>whether the vCPU is currently inside a VM-exit overhead window or
 *       executing guest code ({@link #isInExit()} / {@link #isInGuest()}),</li>
 *   <li>whether an exit-reason or "guest" frame is currently open on the
 *       call stack ({@link #isFrameOpen()}),</li>
 *   <li>whether a punctual (non entry/exit) host-side {@code kvm_} event
 *       frame is currently pending,</li>
 *   <li>the host TID of the {@code CPU N/KVM} thread carrying this vCPU,
 *       needed to locate the right CallStack quark when processing
 *       guest-side events (which carry no host TID of their own),</li>
 *   <li>the stack of guest-side frames (thread / syscall / irq) currently
 *       nested under the "guest" frame, maintained by
 *       {@link GuestCallStackTracker}.</li>
 * </ul>
 *
 * @author Francois Belias
 */
public final class VcpuState {

    private final int fVcpuId;
    private boolean fInExit;
    private @Nullable String fCurrentExitReason;
    private long fExitTimestamp = -1L;
    private @Nullable String fPendingOtherEvent;

    // Indicates whether an exit_reason/guest frame is currently open on the
    // stack for this vCPU. Kept explicit (rather than derived from
    // isInExit()) to avoid a bug on a vCPU's very first event, where no
    // frame has been pushed yet.
    private boolean fFrameOpen;

    // Host TID of the "CPU N/KVM" thread for this vCPU, captured on
    // kvm_exit/kvm_entry. Needed to resolve the CallStack quark when
    // handling guest-side events, which have no host TID of their own.
    private long fHostTid = -1L;

    // Stack of guest-side frame names (thread, syscall, irq) currently
    // nested under "guest" for this vCPU.
    private final Deque<String> fGuestStack = new ArrayDeque<>();

    // Guest thread currently running on this vCPU (from the guest sched_switch,
    // or from the event context when no sched_switch was seen yet), and whether
    // it is in user mode (as opposed to inside a syscall). These survive VM
    // exits: the guest context does not change because the vCPU left the guest.
    private long fGuestTid = -1L;
    private String fGuestComm = "unknown"; //$NON-NLS-1$
    private boolean fGuestUserMode;
    // Number of interrupt frames currently open above the thread's syscall/user frame.
    private int fGuestIrqDepth;

    // Guest frames (bottom to top) that were open when the last VM exit
    // happened, so the guest context can be re-opened on the next VM entry.
    private List<String> fSavedGuestStack = new ArrayList<>();

    @SuppressWarnings("javadoc")
    public VcpuState(int vcpuId) {
        fVcpuId = vcpuId;
    }

    @SuppressWarnings("javadoc")
    public int getVcpuId() {
        return fVcpuId;
    }

    @SuppressWarnings("javadoc")
    public void enterExit(String exitReason, long timestamp) {
        fInExit = true;
        fCurrentExitReason = exitReason;
        fExitTimestamp = timestamp;
    }

    @SuppressWarnings("javadoc")
    public void enterGuest() {
        fInExit = false;
        fCurrentExitReason = null;
        fExitTimestamp = -1L;
    }

    @SuppressWarnings("javadoc")
    public boolean isInExit() {
        return fInExit;
    }

    /**
     * @return {@code true} if this vCPU is currently executing guest code,
     *         i.e. a "guest" frame is open and it is not in an exit window
     */
    public boolean isInGuest() {
        return fFrameOpen && !fInExit;
    }

    @SuppressWarnings("javadoc")
    public void setPendingOtherEvent(@Nullable String name) {
        fPendingOtherEvent = name;
    }

    @SuppressWarnings("javadoc")
    public @Nullable String getPendingOtherEvent() {
        return fPendingOtherEvent;
    }

    @SuppressWarnings("javadoc")
    public boolean isFrameOpen() {
        return fFrameOpen;
    }

    @SuppressWarnings("javadoc")
    public void setFrameOpen(boolean open) {
        fFrameOpen = open;
    }

    @SuppressWarnings("javadoc")
    public void setHostTid(long tid) {
        fHostTid = tid;
    }

    @SuppressWarnings("javadoc")
    public long getHostTid() {
        return fHostTid;
    }

    /**
     * @return the mutable stack of guest-side frame names currently nested
     *         under "guest" for this vCPU. Exposed directly (rather than
     *         copied) so {@link GuestCallStackTracker} can push/pop it
     *         in lockstep with the state system without this class needing
     *         to know anything about call stacks or state systems itself.
     */
    public Deque<String> getGuestStack() {
        return fGuestStack;
    }

    @SuppressWarnings("javadoc")
    public @Nullable String getCurrentExitReason() {
        return fCurrentExitReason;
    }

    @SuppressWarnings("javadoc")
    public long getExitTimestamp() {
        return fExitTimestamp;
    }

    @SuppressWarnings("javadoc")
    public long getGuestTid() {
        return fGuestTid;
    }

    @SuppressWarnings("javadoc")
    public String getGuestComm() {
        return fGuestComm;
    }

    @SuppressWarnings("javadoc")
    public void setGuestThread(long tid, String comm) {
        fGuestTid = tid;
        fGuestComm = comm;
    }

    @SuppressWarnings("javadoc")
    public boolean isGuestUserMode() {
        return fGuestUserMode;
    }

    @SuppressWarnings("javadoc")
    public void setGuestUserMode(boolean userMode) {
        fGuestUserMode = userMode;
    }

    /** Remembers the open guest frames (bottom to top) before they are closed by a VM exit. */
    public void saveGuestStack() {
        List<String> saved = new ArrayList<>(fGuestStack);
        java.util.Collections.reverse(saved); // the deque iterates top first
        fSavedGuestStack = saved;
    }

    @SuppressWarnings("javadoc")
    public void setSavedGuestStack(List<String> frames) {
        fSavedGuestStack = new ArrayList<>(frames);
    }

    /** @return the frames saved at the last VM exit (bottom to top); the saved list is cleared */
    public List<String> takeSavedGuestStack() {
        List<String> saved = fSavedGuestStack;
        fSavedGuestStack = new ArrayList<>();
        return saved;
    }

    @SuppressWarnings("javadoc")
    public int getGuestIrqDepth() {
        return fGuestIrqDepth;
    }

    @SuppressWarnings("javadoc")
    public void setGuestIrqDepth(int depth) {
        fGuestIrqDepth = depth;
    }
}