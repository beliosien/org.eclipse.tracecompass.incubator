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

import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.PriorityQueue;
import java.util.Queue;

import org.eclipse.jdt.annotation.NonNull;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.analysis.graph.core.building.AbstractTraceEventHandler;
import org.eclipse.tracecompass.analysis.graph.core.building.ITraceEventHandler;
import org.eclipse.tracecompass.analysis.graph.core.graph.ITmfGraph;
import org.eclipse.tracecompass.analysis.graph.core.graph.ITmfVertex;
import org.eclipse.tracecompass.analysis.os.linux.core.execution.graph.IOsExecutionGraphHandlerBuilder;
import org.eclipse.tracecompass.analysis.os.linux.core.execution.graph.OsExecutionGraphProvider;
import org.eclipse.tracecompass.analysis.os.linux.core.execution.graph.OsWorker;
import org.eclipse.tracecompass.analysis.os.linux.core.model.HostThread;
import org.eclipse.tracecompass.analysis.os.linux.core.model.ProcessStatus;
import org.eclipse.tracecompass.analysis.os.linux.core.trace.IKernelAnalysisEventLayout;
import org.eclipse.tracecompass.internal.analysis.graph.core.graph.legacy.OSEdgeContextState;
import org.eclipse.tracecompass.internal.analysis.graph.core.graph.legacy.OSEdgeContextState.OSEdgeContextEnum;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;
import org.eclipse.tracecompass.tmf.core.event.aspect.TmfCpuAspect;
import org.eclipse.tracecompass.tmf.core.trace.TmfTraceUtils;

/**
 * Extra rules for the execution graph, so that the critical path can follow the
 * work of a VM through the host.
 *
 * Rule 1, the disk: it gets its own rows in the graph, as if it was a thread.
 *
 * <pre>
 * thread that sends    ──●
 *                        │ block_rq_issue
 * disk                   ●════════●
 *                                 │ block_rq_complete, then sched_waking
 * thread woken up                 ●──
 * </pre>
 *
 * It must run after the Trace Compass handlers that follow the state of the
 * threads and before the one that builds the graph (see the priority in
 * plugin.xml).
 *
 * @author Francois Belias
 */
public class VmGraphHandler extends AbstractTraceEventHandler {

    private static final String SCHED_WAKING = "sched_waking"; //$NON-NLS-1$

    /** The disk rows are not threads: they get ids that no thread can have */
    private static final int FIRST_DISK_ID = -1000;
    /** The ids of the rows go down: the first row created has the highest one */
    private static final Comparator<OsWorker> FIRST_ROW_FIRST = (a, b) -> Integer.compare(b.getHostThread().getTid(), a.getHostThread().getTid());

    private final OsExecutionGraphProvider fProvider;

    /** Requests that the disk is working on, and the row of each one */
    private final Map<String, OsWorker> fInFlight = new HashMap<>();
    /**
     * Rows without a request, by device: a row holds one request at a time. The
     * first row comes first, so that requests sent one by one share the same row
     */
    private final Map<String, Queue<OsWorker>> fFreeRows = new HashMap<>();
    /** Number of rows created, by device */
    private final Map<String, Integer> fNbRows = new HashMap<>();
    /** End of the last request, by CPU, until this CPU wakes up a thread */
    private final Map<String, ITmfVertex> fCompleted = new HashMap<>();
    private int fNextDiskId = FIRST_DISK_ID;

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
        String name = event.getName();
        if (name.equals(layout.eventBlockRqIssue())) {
            handleIssue(event, layout);
        } else if (name.equals(layout.eventBlockRqComplete())) {
            handleComplete(event, layout);
        } else if (name.equals(SCHED_WAKING) || layout.eventsSchedWakeup().contains(name)) {
            handleWakeup(event, layout);
        } else if (name.equals(layout.eventSchedSwitch()) || name.equals(layout.eventIrqHandlerEntry())) {
            // This CPU does something else: its next wake-up is not for the disk
            fCompleted.remove(cpuKey(event));
        }
    }

    /** A thread sends a request: the path goes from this thread to the disk. */
    private void handleIssue(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        String request = requestKey(event, layout);
        String device = deviceKey(event, layout);
        if (request == null || device == null) {
            return;
        }
        ITmfGraph graph = Objects.requireNonNull(fProvider.getGraph());
        long ts = event.getTimestamp().toNanos();

        OsWorker disk = fInFlight.remove(request);
        if (disk == null) {
            disk = takeRow(event, layout, graph, device);
        }
        fInFlight.put(request, disk);
        // Until now the disk waited for work
        ITmfVertex start = graph.createVertex(disk, ts);
        graph.append(start, new OSEdgeContextState(OSEdgeContextEnum.BLOCKED));

        OsWorker sender = getCurrentThread(event);
        if (sender != null) {
            ITmfVertex send = graph.createVertex(sender, ts);
            graph.append(send, new OSEdgeContextState(OSEdgeContextEnum.RUNNING));
            graph.edgeVertical(send, start, new OSEdgeContextState(OSEdgeContextEnum.DEFAULT), null);
        }
    }

    /** The disk is done: keep the end of its work for the wake-up that follows. */
    private void handleComplete(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        String request = requestKey(event, layout);
        String device = deviceKey(event, layout);
        OsWorker disk = request == null ? null : fInFlight.remove(request);
        if (disk == null || device == null) {
            return;
        }
        ITmfGraph graph = Objects.requireNonNull(fProvider.getGraph());
        ITmfVertex end = graph.createVertex(disk, event.getTimestamp().toNanos());
        graph.append(end, new OSEdgeContextState(OSEdgeContextEnum.BLOCK_DEVICE));
        fCompleted.put(cpuKey(event), end);
        fFreeRows.computeIfAbsent(device, d -> new PriorityQueue<>(FIRST_ROW_FIRST)).add(disk);
    }

    /** First wake-up after the end of a request: the path goes from the disk to this thread. */
    private void handleWakeup(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        String cpu = cpuKey(event);
        ITmfVertex end = fCompleted.get(cpu);
        Integer tid = event.getContent().getFieldValue(Integer.class, layout.fieldTid());
        if (end == null || tid == null) {
            return;
        }
        OsWorker target = fProvider.getSystem().findWorker(new HostThread(event.getTrace().getHostId(), tid), null);
        // The Trace Compass handler has just changed it from "blocked" to "waits for a CPU"
        if (target == null || target.getStatus() != ProcessStatus.WAIT_CPU) {
            return;
        }
        fCompleted.remove(cpu);

        ITmfGraph graph = Objects.requireNonNull(fProvider.getGraph());
        ITmfVertex wakeup = graph.createVertex(target, event.getTimestamp().toNanos());
        graph.append(wakeup, new OSEdgeContextState(OSEdgeContextEnum.BLOCKED));
        graph.edgeVertical(end, wakeup, new OSEdgeContextState(OSEdgeContextEnum.DEFAULT), null);
        // The previous status becomes "waits for a CPU" too, so that the graph
        // handler, called next, does not add a second cause for this wake-up
        target.setStatus(ProcessStatus.WAIT_CPU);
    }

    /** @return a row of this device without a request, a new one if they are all busy */
    private OsWorker takeRow(ITmfEvent event, IKernelAnalysisEventLayout layout, ITmfGraph graph, String device) {
        Queue<OsWorker> free = fFreeRows.get(device);
        OsWorker row = free == null ? null : free.poll();
        if (row != null) {
            return row;
        }
        int number = fNbRows.merge(device, 1, Integer::sum);
        long dev = Objects.requireNonNull(event.getContent().getFieldValue(Long.class, layout.fieldBlockDeviceId()));
        // Same split as the kernel: major number, then 20 bits of minor number
        String name = "disk " + (dev >> 20) + ':' + (dev & 0xFFFFF) + (number == 1 ? "" : " #" + number); //$NON-NLS-1$ //$NON-NLS-2$ //$NON-NLS-3$
        long start = fProvider.getStartTime();
        row = new OsWorker(new HostThread(event.getTrace().getHostId(), fNextDiskId--), name, start);
        graph.add(graph.createVertex(row, start));
        return row;
    }

    private @Nullable OsWorker getCurrentThread(ITmfEvent event) {
        Integer cpu = getCpu(event);
        OsWorker worker = cpu == null ? null : fProvider.getSystem().getWorkerOnCpu(event.getTrace().getHostId(), cpu);
        // Not the idle thread
        return worker == null || worker.getHostThread().getTid() == 0 ? null : worker;
    }

    private static @Nullable Integer getCpu(ITmfEvent event) {
        return TmfTraceUtils.resolveIntEventAspectOfClassForEvent(event.getTrace(), TmfCpuAspect.class, event);
    }

    private static String cpuKey(ITmfEvent event) {
        return event.getTrace().getHostId() + '/' + getCpu(event);
    }

    private static @Nullable String deviceKey(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        Long dev = event.getContent().getFieldValue(Long.class, layout.fieldBlockDeviceId());
        return dev == null ? null : event.getTrace().getHostId() + '/' + dev;
    }

    private static @Nullable String requestKey(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        Long sector = event.getContent().getFieldValue(Long.class, layout.fieldBlockSector());
        String device = deviceKey(event, layout);
        if (sector == null || device == null) {
            return null;
        }
        // A flush has no sector: it can be sent as -1 and completed as 0
        return device + '/' + Math.max(sector, 0);
    }
}
