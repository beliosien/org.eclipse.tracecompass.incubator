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


import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import org.eclipse.jdt.annotation.NonNull;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.analysis.profiling.core.base.ICallStackElement;
import org.eclipse.tracecompass.analysis.profiling.core.callstack2.CallStackHostUtils.IHostIdProvider;
import org.eclipse.tracecompass.analysis.profiling.core.callstack2.CallStackSeries.IThreadIdProvider;
import org.eclipse.tracecompass.analysis.profiling.core.callstack2.CallStackSeries.IThreadIdResolver;
import org.eclipse.tracecompass.analysis.profiling.core.instrumented.InstrumentedCallStackAnalysis;
import org.eclipse.tracecompass.analysis.profiling.core.model.IHostModel;
import org.eclipse.tracecompass.internal.analysis.profiling.core.instrumented.InstrumentedCallStackElement;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystem;
import org.eclipse.tracecompass.tmf.core.exceptions.TmfAnalysisException;
import org.eclipse.tracecompass.tmf.core.statesystem.ITmfStateProvider;
import org.eclipse.tracecompass.tmf.core.trace.ITmfTrace;
import org.eclipse.tracecompass.tmf.core.trace.experiment.TmfExperiment;

/**
 * Call stack analysis for VM/Native performance comparison.
 *
 * <p>
 * Builds a call stack state system from kernel traces collected in a native
 * Linux environment and a virtualized KVM/QEMU environment. The analysis
 * window is delimited by a {@code syscall_entry_openat} marker event on
 * {@code ./VM_ANALYSIS.txt} and tracks system calls, hardware interrupts,
 * hypervisor overhead periods, and forked child processes.
 * </p>
 *
 * @see HostOverheadCallStackStateProvider
 * @author Francois Belias
 */
public class HostOverheadCallStackAnalysis extends InstrumentedCallStackAnalysis {
    /**
     * ID of this analysis
     */
    public static final String ID = "org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.flow.analysis.vm.native.hostcallstack"; //$NON-NLS-1$

    @Override
    public boolean setTrace(ITmfTrace trace) throws TmfAnalysisException {
        return super.setTrace(trace);
    }

    @Override
    protected @NonNull ITmfStateProvider createStateProvider() {
        return new HostOverheadCallStackStateProvider(Objects.requireNonNull(getTrace()));
    }

    /** Depth of the thread element in the Processes/&lt;name&gt;/&lt;name-tid&gt; hierarchy. */
    private static final int THREAD_LEVEL = 1;

    /**
     * The wake-up links written by the state provider, drawn as arrows between
     * rows of the flame chart.
     */
    @Override
    protected Collection<Integer> getEdgeQuarks() {
        ITmfStateSystem ss = getStateSystem();
        if (ss == null) {
            return Collections.emptyList();
        }
        int edgeQuark = ss.optQuarkAbsolute(HostOverheadCallStackStateProvider.EDGES);
        if (edgeQuark == ITmfStateSystem.INVALID_ATTRIBUTE) {
            return Collections.emptyList();
        }
        return ss.getSubAttributes(edgeQuark, false);
    }

    /**
     * Arrow endpoints are matched to rows by host thread, so each row must tell
     * which thread it is.
     */
    @Override
    protected @Nullable IThreadIdResolver getCallStackTidResolver() {
        return new TrailingTidResolver();
    }

    /**
     * Thread-level attributes are named "&lt;name&gt;-&lt;tid&gt;" (vCPU-0-5355,
     * IO iothread2-5347): the thread id is the number after the last dash.
     */
    private static final class TrailingTidResolver implements IThreadIdResolver {
        @Override
        public @Nullable IThreadIdProvider resolve(IHostIdProvider hostProvider, ICallStackElement element) {
            if (!(element instanceof InstrumentedCallStackElement)) {
                throw new IllegalArgumentException();
            }
            List<InstrumentedCallStackElement> elements = new ArrayList<>();
            InstrumentedCallStackElement el = (InstrumentedCallStackElement) element;
            while (el != null) {
                elements.add(el);
                el = el.getParentElement();
            }
            Collections.reverse(elements);
            if (elements.size() <= THREAD_LEVEL) {
                return null;
            }
            InstrumentedCallStackElement threadElement = elements.get(THREAD_LEVEL);
            int parsed = IHostModel.UNKNOWN_TID;
            try {
                String name = threadElement.getStateSystem().getAttributeName(threadElement.getQuark());
                parsed = Integer.parseInt(name.substring(name.lastIndexOf('-') + 1));
            } catch (IndexOutOfBoundsException | NumberFormatException e) {
                parsed = IHostModel.UNKNOWN_TID;
            }
            final int tid = parsed;
            return new IThreadIdProvider() {
                @Override
                public int getThreadId(long time) {
                    return tid;
                }

                @Override
                public boolean variesInTime() {
                    return false;
                }
            };
        }
    }

    @Override
    public boolean canExecute(ITmfTrace trace) {
        if (trace instanceof TmfExperiment) {
            return true;
        }
        return super.canExecute(trace);
    }

}