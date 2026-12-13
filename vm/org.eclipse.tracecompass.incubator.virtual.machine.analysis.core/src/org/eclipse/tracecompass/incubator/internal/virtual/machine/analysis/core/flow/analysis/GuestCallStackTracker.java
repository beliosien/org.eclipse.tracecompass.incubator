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

import java.util.HashMap;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNull;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystemBuilder;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;
import org.eclipse.tracecompass.tmf.core.event.ITmfEventField;

/**
 * Maintains the nested call stack of guest-side activity (active thread,
 * syscalls, hardware interrupts) inside the "guest" frame opened by
 * {@link HostOverheadCallStackStateProvider} for a vCPU between
 * {@code kvm_entry} and the following {@code kvm_exit}.
 *
 * <p>
 * Recognized guest events and how they affect the stack:
 * <ul>
 *   <li>{@code sched_switch} — the guest scheduler changed the running
 *       thread. Everything currently nested (a syscall or irq belonged to
 *       the previous thread's context) is invalidated and popped first,
 *       then a frame for the new thread is pushed.</li>
 *   <li>syscall entry/exit — pushes/pops a frame for the syscall name.</li>
 *   <li>{@code irq_handler_entry}/{@code irq_handler_exit} — pushes/pops a
 *       frame for the interrupt.</li>
 * </ul>
 *
 * <p>
 * Guest user-space execution is a frame too. Under the frame of the running
 * guest thread, the vCPU is either in a syscall frame or in a user frame named
 * after the guest process, so the two alternate:
 *
 * <pre>
 * guest
 *   +- python-3135           &lt;- running guest thread
 *        +- python           &lt;- user space (or: futex, while inside that syscall)
 *             +- irq:...     &lt;- hardware interrupt nested on top
 * </pre>
 *
 * The guest context (thread, syscall or user mode) is not lost when the vCPU
 * exits: the open frames are saved at the VM exit and re-opened by
 * {@link #restore} at the next VM entry. The time between is charged to the
 * exit frame, not to the guest frames, so the user frame measures time the
 * guest really ran in user space.
 *
 * <p>
 * All bookkeeping for "what is currently open for this vCPU" lives in the
 * {@link VcpuState} passed in, not in this class, so a single tracker
 * instance can be shared across all vCPUs.
 *
 * @author Francois Belias
 */
public final class GuestCallStackTracker {

    private static final String SCHED_SWITCH = "sched_switch"; //$NON-NLS-1$
    private static final String IRQ_HANDLER_ENTRY = "irq_handler_entry"; //$NON-NLS-1$
    private static final String IRQ_HANDLER_EXIT = "irq_handler_exit"; //$NON-NLS-1$
    private static final String NEXT_COMM_FIELD = "next_comm"; //$NON-NLS-1$
    private static final String NEXT_TID_FIELD = "next_tid"; //$NON-NLS-1$
    private static final String IRQ_NAME_FIELD = "name"; //$NON-NLS-1$
    private static final String IRQ_FRAME_PREFIX = "irq:"; //$NON-NLS-1$

    private final VMNativeEventLayout fLayout;

    /** Syscall each guest thread is currently inside (by guest tid), to resume it after a switch. */
    private final Map<Long, String> fSyscallByTid = new HashMap<>();

    /**
     * @param layout the VM event layout, used to recognize guest syscall
     *               entry/exit event names with the same prefixes the host
     *               side already uses (guest is traced with the same LTTng
     *               kernel tracer, so the naming convention matches)
     */
    public GuestCallStackTracker(VMNativeEventLayout layout) {
        fLayout = layout;
    }

    /**
     * @param eventName the event name
     * @return {@code true} if this is a guest event this tracker knows how
     *         to fold into the nested guest call stack
     */
    public boolean isRelevantGuestEvent(String eventName) {
        return isSchedSwitch(eventName) || isSyscallEntry(eventName) || isSyscallExit(eventName)
                || isIrqEntry(eventName) || isIrqExit(eventName);
    }

    /**
     * Processes one guest event for the given vCPU, updating the call
     * stack quark and the vCPU's guest-stack bookkeeping accordingly.
     *
     * <p>
     * Caller is responsible for ensuring the vCPU is currently in its
     * guest window ({@code state.isInGuest()}) before calling this.
     *
     * @param ss              the state system builder
     * @param callStackQuark  the CallStack quark for this vCPU's host thread
     * @param state           the vCPU's execution state (holds the guest
     *                        stack bookkeeping)
     * @param event           the guest event being processed
     */
    public void handleEvent(@NonNull ITmfStateSystemBuilder ss, int callStackQuark, @NonNull VcpuState state,
            @NonNull ITmfEvent event) {
        String eventName = event.getName();
        long timestamp = event.getTimestamp().toNanos();
        ITmfEventField content = event.getContent();

        if (isSchedSwitch(eventName)) {
            // Context changed: anything nested below belonged to the
            // previous thread and is no longer valid.
            popAll(ss, callStackQuark, state, timestamp);
            state.setGuestUserMode(false);

            String nextComm = content.getFieldValue(String.class, NEXT_COMM_FIELD);
            Long nextTid = longField(content, NEXT_TID_FIELD);
            openThread(ss, callStackQuark, state, nextComm != null ? nextComm : "unknown", //$NON-NLS-1$
                    nextTid != null ? nextTid.longValue() : -1L, timestamp);
            return;
        }

        // Re-synchronise the running thread with the event context. Events can
        // be missed (a sched_switch or a syscall exit falling in a window where
        // the vCPU is outside the guest), and since the guest context now
        // survives VM exits, a wrong frame would otherwise stay forever.
        Long ctxTid = longField(content, fLayout.contextVTid());
        if (ctxTid != null && (state.getGuestStack().isEmpty() || ctxTid.longValue() != state.getGuestTid())) {
            popAll(ss, callStackQuark, state, timestamp);
            state.setGuestUserMode(false);
            String comm = content.getFieldValue(String.class, fLayout.contextProcessName());
            openThread(ss, callStackQuark, state, comm != null ? comm : "unknown", //$NON-NLS-1$
                    ctxTid.longValue(), timestamp);
        }

        if (isSyscallEntry(eventName)) {
            String syscallName = eventName.substring(fLayout.eventSyscallEntryPrefix().length());
            // A thread cannot be in two syscalls: whatever is still open above
            // the thread frame (user frame, a syscall whose exit was missed,
            // interrupts) is closed first.
            popToThread(ss, callStackQuark, state, timestamp);
            state.setGuestUserMode(false);
            push(ss, callStackQuark, state, syscallName, timestamp);
            fSyscallByTid.put(Long.valueOf(state.getGuestTid()), syscallName);
            return;
        }

        if (isSyscallExit(eventName)) {
            if (hasThreadFrame(state)) {
                if (state.isGuestUserMode() && state.getGuestStack().size() == 2 && state.getGuestIrqDepth() == 0) {
                    return; // exit of a syscall whose entry was not seen: already in user space
                }
                popToThread(ss, callStackQuark, state, timestamp);
                fSyscallByTid.remove(Long.valueOf(state.getGuestTid()));
                enterUserMode(ss, callStackQuark, state, timestamp);
            } else {
                popOne(ss, callStackQuark, state, timestamp);
            }
            return;
        }

        if (isIrqEntry(eventName)) {
            // Hard interrupt handlers do not nest: one still open is stale
            // (its exit was missed), so it is closed first.
            while (state.getGuestIrqDepth() > 0) {
                popOne(ss, callStackQuark, state, timestamp);
                state.setGuestIrqDepth(state.getGuestIrqDepth() - 1);
            }
            String irqName = content.getFieldValue(String.class, IRQ_NAME_FIELD);
            push(ss, callStackQuark, state, IRQ_FRAME_PREFIX + (irqName != null ? irqName : "?"), timestamp); //$NON-NLS-1$
            state.setGuestIrqDepth(state.getGuestIrqDepth() + 1);
            return;
        }

        if (isIrqExit(eventName) && state.getGuestIrqDepth() > 0) {
            popOne(ss, callStackQuark, state, timestamp);
            state.setGuestIrqDepth(state.getGuestIrqDepth() - 1);
        }
    }

    /** @return whether the bottom frame of the guest stack is the running thread's frame. */
    private static boolean hasThreadFrame(VcpuState state) {
        return state.getGuestTid() >= 0 && !state.getGuestStack().isEmpty();
    }

    /** Closes every frame above the thread frame (the thread frame itself stays open). */
    private static void popToThread(ITmfStateSystemBuilder ss, int callStackQuark, VcpuState state, long timestamp) {
        if (!hasThreadFrame(state)) {
            return;
        }
        while (state.getGuestStack().size() > 1) {
            ss.popAttribute(timestamp, callStackQuark);
            state.getGuestStack().pop();
        }
        state.setGuestIrqDepth(0);
        state.setGuestUserMode(false);
    }

    /**
     * Opens the frame of a guest thread and, under it, what that thread is
     * doing: the syscall it was inside when it was last switched out, or user
     * space. The idle task (tid 0) gets no user frame.
     */
    private void openThread(ITmfStateSystemBuilder ss, int callStackQuark, VcpuState state, String comm, long tid,
            long timestamp) {
        state.setGuestThread(tid, comm);
        push(ss, callStackQuark, state, comm + "-" + (tid >= 0 ? Long.toString(tid) : "?"), timestamp); //$NON-NLS-1$ //$NON-NLS-2$
        String syscall = fSyscallByTid.get(Long.valueOf(tid));
        if (syscall != null) {
            push(ss, callStackQuark, state, syscall, timestamp);
            state.setGuestUserMode(false);
        } else {
            enterUserMode(ss, callStackQuark, state, timestamp);
        }
    }

    private static void enterUserMode(ITmfStateSystemBuilder ss, int callStackQuark, VcpuState state, long timestamp) {
        if (state.getGuestTid() > 0) {
            push(ss, callStackQuark, state, state.getGuestComm(), timestamp);
            state.setGuestUserMode(true);
        } else {
            state.setGuestUserMode(false); // idle task or unknown thread: no user frame
        }
    }

    /**
     * Re-opens, right after the "guest" frame is pushed at a VM entry, the
     * frames that were open when the vCPU left the guest (thread, then syscall
     * or user frame, then any interrupt). Does nothing if none were open.
     *
     * @param ss             the state system builder
     * @param callStackQuark the CallStack quark for this vCPU's host thread
     * @param state          the vCPU's execution state
     * @param timestamp      the VM entry timestamp
     */
    public static void restore(@NonNull ITmfStateSystemBuilder ss, int callStackQuark, @NonNull VcpuState state,
            long timestamp) {
        int irqDepth = 0;
        for (String frameName : state.takeSavedGuestStack()) {
            push(ss, callStackQuark, state, frameName, timestamp);
            if (frameName.startsWith(IRQ_FRAME_PREFIX)) {
                irqDepth++;
            }
        }
        state.setGuestIrqDepth(irqDepth);
    }

    private static Long longField(ITmfEventField content, String name) {
        Long asLong = content.getFieldValue(Long.class, name);
        if (asLong != null) {
            return asLong;
        }
        Integer asInt = content.getFieldValue(Integer.class, name);
        return asInt != null ? Long.valueOf(asInt.longValue()) : null;
    }

    /**
     * Closes every frame currently nested under "guest" for this vCPU, in
     * reverse (LIFO) order. Called by the state provider right before
     * popping the "guest" frame itself on {@code kvm_exit}, so the stack
     * never desyncs even if a guest syscall/irq was still open at that
     * moment.
     *
     * @param ss             the state system builder
     * @param callStackQuark the CallStack quark for this vCPU's host thread
     * @param state          the vCPU's execution state
     * @param timestamp      the timestamp to close the frames at
     */
    public static void closeAll(@NonNull ITmfStateSystemBuilder ss, int callStackQuark, @NonNull VcpuState state,
            long timestamp) {
        if (state.isInGuest()) {
            // Re-opened by restore() at the next VM entry. Interrupt frames are
            // not carried over: a hard interrupt handler is short, and an
            // interrupt frame whose exit event is missed would otherwise stay
            // open (and pile up) across every following exit.
            state.saveGuestStack();
            java.util.List<String> keep = new java.util.ArrayList<>();
            for (String frame : state.takeSavedGuestStack()) {
                if (!frame.startsWith(IRQ_FRAME_PREFIX)) {
                    keep.add(frame);
                }
            }
            state.setSavedGuestStack(keep);
        }
        popAll(ss, callStackQuark, state, timestamp);
    }

    private static void push(ITmfStateSystemBuilder ss, int callStackQuark, VcpuState state, String frameName,
            long timestamp) {
        ss.pushAttribute(timestamp, frameName, callStackQuark);
        state.getGuestStack().push(frameName);
    }

    private static void popOne(ITmfStateSystemBuilder ss, int callStackQuark, VcpuState state, long timestamp) {
        if (!state.getGuestStack().isEmpty()) {
            ss.popAttribute(timestamp, callStackQuark);
            state.getGuestStack().pop();
        }
    }

    private static void popAll(ITmfStateSystemBuilder ss, int callStackQuark, VcpuState state, long timestamp) {
        while (!state.getGuestStack().isEmpty()) {
            ss.popAttribute(timestamp, callStackQuark);
            state.getGuestStack().pop();
        }
        state.setGuestIrqDepth(0);
    }

    private static boolean isSchedSwitch(String eventName) {
        return SCHED_SWITCH.equals(eventName);
    }

    private boolean isSyscallEntry(String eventName) {
        return eventName.startsWith(fLayout.eventSyscallEntryPrefix());
    }

    private boolean isSyscallExit(String eventName) {
        return eventName.startsWith(fLayout.eventSyscallExitPrefix());
    }

    private static boolean isIrqEntry(String eventName) {
        return IRQ_HANDLER_ENTRY.equals(eventName);
    }

    private static boolean isIrqExit(String eventName) {
        return IRQ_HANDLER_EXIT.equals(eventName);
    }
}