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

import org.eclipse.jdt.annotation.NonNull;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;
import org.eclipse.tracecompass.tmf.core.trace.ITmfTrace;

/**
 * Lazily learns, one event at a time, which constituent {@link ITmfTrace} of
 * a fused host+guest experiment is the host and which is the guest.
 *
 * <p>
 * Identification is based purely on event semantics — never on trace names
 * or trace ordering, both of which are fragile and outside the analysis's
 * control:
 * <ul>
 *   <li>{@code kvm_entry} / {@code kvm_exit} and {@code vmsync_*_host} only
 *       ever occur on the host.</li>
 *   <li>{@code vmsync_*_guest} only ever occurs on the guest.</li>
 * </ul>
 *
 * <p>
 * The {@code vmsync_*} tracepoints (from the {@code lttng-addons}
 * {@code lttng-vmsync-host}/{@code lttng-vmsync-guest} kernel modules) are
 * emitted periodically throughout the trace and are also used for clock
 * synchronization, so the roles resolve within the first few events and stay
 * fixed for the rest of the analysis. No pre-scan of the trace is performed;
 * {@link #observe(ITmfEvent)} only ever looks at the single event handed to
 * it.
 *
 * @author Francois Belias
 */
public final class TraceRoleResolver {

    private static final String VMSYNC_PREFIX = "vmsync_"; //$NON-NLS-1$
    private static final String VMSYNC_HOST_SUFFIX = "_host"; //$NON-NLS-1$
    private static final String VMSYNC_GUEST_SUFFIX = "_guest"; //$NON-NLS-1$

    private final String fKvmExitMarker;
    private final String fKvmEntryMarker;

    private @Nullable ITmfTrace fHostTrace;
    private @Nullable ITmfTrace fGuestTrace;

    /**
     * @param layout the VM event layout, used to get the actual kvm_exit /
     *               kvm_entry event names for this platform, so this class
     *               never hard-codes them and can't drift from what the
     *               state provider itself considers a kvm_exit/kvm_entry
     */
    public TraceRoleResolver(VMNativeEventLayout layout) {
        fKvmExitMarker = layout.eventsKVMExit().iterator().next();
        fKvmEntryMarker = layout.eventsKVMEntry().iterator().next();
    }

    /**
     * @param eventName the event name
     * @return {@code true} if this event exists purely to establish the
     *         host/guest role of its trace (a {@code vmsync_*} tracepoint)
     *         and carries no other meaning for this analysis
     */
    public static boolean isRoleEvidence(String eventName) {
        return eventName.startsWith(VMSYNC_PREFIX);
    }

    /**
     * Observes a single event and, if it is decisive evidence of a trace's
     * role and that role is not yet known, records it. Once both roles are
     * known this is a no-op check and returns immediately.
     *
     * @param event the event currently being processed
     */
    public void observe(@NonNull ITmfEvent event) {
        if (fHostTrace != null && fGuestTrace != null) {
            return;
        }
        String eventName = event.getName();
        ITmfTrace trace = event.getTrace();

        boolean isHostEvidence = eventName.contains(fKvmExitMarker)
                || eventName.contains(fKvmEntryMarker)
                || (eventName.startsWith(VMSYNC_PREFIX) && eventName.endsWith(VMSYNC_HOST_SUFFIX));
        boolean isGuestEvidence = eventName.startsWith(VMSYNC_PREFIX) && eventName.endsWith(VMSYNC_GUEST_SUFFIX);

        if (isHostEvidence && fHostTrace == null) {
            fHostTrace = trace;
        } else if (isGuestEvidence && fGuestTrace == null) {
            fGuestTrace = trace;
        }
    }

    /**
     * @param trace a trace, typically from {@code event.getTrace()}
     * @return {@code true} if this trace has been identified as the host
     *         trace; {@code false} if not (yet) known
     */
    public boolean isHostTrace(@Nullable ITmfTrace trace) {
        return fHostTrace != null && fHostTrace.equals(trace);
    }

    /**
     * @param trace a trace, typically from {@code event.getTrace()}
     * @return {@code true} if this trace has been identified as the guest
     *         trace; {@code false} if not (yet) known
     */
    public boolean isGuestTrace(@Nullable ITmfTrace trace) {
        return fGuestTrace != null && fGuestTrace.equals(trace);
    }
}