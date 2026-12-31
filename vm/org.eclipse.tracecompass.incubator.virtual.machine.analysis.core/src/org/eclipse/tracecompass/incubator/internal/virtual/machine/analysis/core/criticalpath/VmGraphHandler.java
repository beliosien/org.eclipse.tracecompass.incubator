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
package org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.criticalpath;

import org.eclipse.jdt.annotation.NonNull;
import org.eclipse.tracecompass.analysis.graph.core.building.AbstractTraceEventHandler;
import org.eclipse.tracecompass.analysis.graph.core.building.ITraceEventHandler;
import org.eclipse.tracecompass.analysis.os.linux.core.execution.graph.IOsExecutionGraphHandlerBuilder;
import org.eclipse.tracecompass.analysis.os.linux.core.execution.graph.OsExecutionGraphProvider;
import org.eclipse.tracecompass.analysis.os.linux.core.execution.graph.OsWorker;
import org.eclipse.tracecompass.analysis.os.linux.core.model.HostThread;
import org.eclipse.tracecompass.analysis.os.linux.core.model.ProcessStatus;
import org.eclipse.tracecompass.analysis.os.linux.core.trace.IKernelAnalysisEventLayout;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;

/**
 * Extra rules for the execution graph, so that the critical path can follow the
 * work of a VM through the host.
 *
 * It must run after the handlers of Trace Compass (see the priority in
 * plugin.xml): they build the graph, this one completes it.
 *
 * @author Francois Belias
 */
public class VmGraphHandler extends AbstractTraceEventHandler {

    /** prev_state of a kernel thread that sleeps until it gets work (recent kernels) */
    private static final int STATE_IDLE = 128;

    private final OsExecutionGraphProvider fProvider;

    /**
     * Constructor
     *
     * @param provider
     *            The graph provider
     * @param priority
     *            The priority of this handler
     */
    public VmGraphHandler(OsExecutionGraphProvider provider, int priority) {
        super(priority);
        fProvider = provider;
    }

    /** Creates the handler, called by the extension point */
    public static class HandlerBuilderVm implements IOsExecutionGraphHandlerBuilder {
        @Override
        public ITraceEventHandler createHandler(@NonNull OsExecutionGraphProvider provider, int priority) {
            return new VmGraphHandler(provider, priority);
        }
    }

    @Override
    public void handleEvent(ITmfEvent event) {
        IKernelAnalysisEventLayout layout = fProvider.getEventLayout(event.getTrace());
        if (event.getName().equals(layout.eventSchedSwitch())) {
            handleSchedSwitch(event, layout);
        }
    }

    /**
     * An idle kernel thread is waiting, not preempted: Trace Compass does not
     * know the state 128 and takes it for "waits for a CPU".
     */
    private void handleSchedSwitch(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        Integer prevTid = event.getContent().getFieldValue(Integer.class, layout.fieldPrevTid());
        Integer prevState = event.getContent().getFieldValue(Integer.class, layout.fieldPrevState());

        if (prevTid == null || prevState == null || prevState != STATE_IDLE) {
            return;
        }

        String host = event.getTrace().getHostId();
        OsWorker worker = fProvider.getSystem().findWorker(new HostThread(host, prevTid), null);
        if (worker == null) {
            return;
        }

        worker.setStatus(ProcessStatus.WAIT_BLOCKED);
    }
}
