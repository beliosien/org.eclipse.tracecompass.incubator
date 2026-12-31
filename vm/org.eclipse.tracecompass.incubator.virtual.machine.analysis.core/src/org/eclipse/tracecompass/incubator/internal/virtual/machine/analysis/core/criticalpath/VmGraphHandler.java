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
import java.util.Set;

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
 * Rule 2, the vCPU that waits: when the guest has nothing to do (HLT), KVM first
 * keeps the vCPU turning on its CPU, in case an interrupt comes soon, and only
 * then lets it sleep. In both cases it waits, from the HLT to the interrupt.
 *
 * <pre>
 * vCPU                 ──●┄┄┄┄┄┄┄ waits ┄┄┄┄┄┄┄●──
 *                        HLT                    │ kvm_x86_apic_accept_irq
 * thread that sends the interrupt  ─────────────●──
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

    private static final Set<String> KVM_EXIT = Set.of("kvm_x86_exit", "kvm_exit"); //$NON-NLS-1$ //$NON-NLS-2$
    private static final Set<String> KVM_ENTRY = Set.of("kvm_x86_entry", "kvm_entry"); //$NON-NLS-1$ //$NON-NLS-2$
    /** An interrupt is given to a vCPU, by the thread that sends it */
    private static final Set<String> KVM_ACCEPT_IRQ = Set.of("kvm_x86_apic_accept_irq", "kvm_apic_accept_irq"); //$NON-NLS-1$ //$NON-NLS-2$
    /** exit_reason of HLT, on Intel (isa = 1) and on AMD (isa = 2) */
    private static final int HLT_INTEL = 12;
    private static final int HLT_AMD = 0x78;
    private static final int ISA_AMD = 2;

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
    /** Thread of each vCPU, by process and vCPU number */
    private final Map<String, OsWorker> fVcpus = new HashMap<>();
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
        if (KVM_EXIT.contains(name)) {
            handleKvmExit(event);
        } else if (KVM_ACCEPT_IRQ.contains(name)) {
            handleAcceptIrq(event);
        } else if (KVM_ENTRY.contains(name)) {
            handleKvmEntry(event);
        } else if (name.equals(layout.eventBlockRqIssue())) {
            handleIssue(event, layout);
        } else if (name.equals(layout.eventBlockRqComplete())) {
            handleComplete(event, layout);
        } else if (name.equals(SCHED_WAKING) || layout.eventsSchedWakeup().contains(name)) {
            handleVcpuWakeup(event, layout);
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
        PausableGraph graph = getGraph();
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
        if (sender != null && !graph.isPaused(sender)) {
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
        PausableGraph graph = getGraph();
        ITmfVertex end = graph.createVertex(disk, event.getTimestamp().toNanos());
        graph.append(end, new OSEdgeContextState(OSEdgeContextEnum.BLOCK_DEVICE));
        fCompleted.put(cpuKey(event), end);
        fFreeRows.computeIfAbsent(device, d -> new PriorityQueue<>(FIRST_ROW_FIRST)).add(disk);
    }

    /** First wake-up after the end of a request: the path goes from the disk to this thread. */
    private void handleWakeup(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        String cpu = cpuKey(event);
        ITmfVertex end = fCompleted.get(cpu);
        OsWorker target = getWokenThread(event, layout);
        // The Trace Compass handler has just changed it from "blocked" to "waits for a CPU"
        if (end == null || target == null || target.getStatus() != ProcessStatus.WAIT_CPU) {
            return;
        }
        fCompleted.remove(cpu);

        PausableGraph graph = getGraph();
        ITmfVertex wakeup = graph.createVertex(target, event.getTimestamp().toNanos());
        graph.append(wakeup, new OSEdgeContextState(OSEdgeContextEnum.BLOCKED));
        graph.edgeVertical(end, wakeup, new OSEdgeContextState(OSEdgeContextEnum.DEFAULT), null);
        // The previous status becomes "waits for a CPU" too, so that the graph
        // handler, called next, does not add a second cause for this wake-up
        target.setStatus(ProcessStatus.WAIT_CPU);
    }

    /** The guest has nothing to do: from now on the vCPU waits, on its CPU or not. */
    private void handleKvmExit(ITmfEvent event) {
        OsWorker vcpu = getCurrentThread(event);
        Long number = getLong(event, "vcpu_id"); //$NON-NLS-1$
        Long reason = getLong(event, "exit_reason"); //$NON-NLS-1$
        if (vcpu == null || number == null || reason == null) {
            return;
        }
        fVcpus.put(vcpuKey(event, number), vcpu);
        Long isa = getLong(event, "isa"); //$NON-NLS-1$
        PausableGraph graph = getGraph();
        if (reason != (isa != null && isa == ISA_AMD ? HLT_AMD : HLT_INTEL) || graph.isPaused(vcpu)) {
            return;
        }
        graph.append(graph.createVertex(vcpu, event.getTimestamp().toNanos()), new OSEdgeContextState(OSEdgeContextEnum.RUNNING));
        graph.pause(vcpu);
    }

    /** An interrupt for a vCPU that waits: this is the end of its wait. */
    private void handleAcceptIrq(ITmfEvent event) {
        Long number = getLong(event, "apicid"); //$NON-NLS-1$
        OsWorker vcpu = number == null ? null : fVcpus.get(vcpuKey(event, number));
        PausableGraph graph = getGraph();
        if (vcpu == null || !graph.isPaused(vcpu)) {
            return;
        }
        long ts = event.getTimestamp().toNanos();
        ITmfVertex wakeup = graph.createVertex(vcpu, ts);
        OsWorker sender = getCurrentThread(event);
        graph.resume(vcpu);
        if (vcpu.equals(sender)) {
            // Nobody else sent it: the vCPU was waiting for its own timer
            graph.append(wakeup, new OSEdgeContextState(OSEdgeContextEnum.TIMER));
            return;
        }
        graph.append(wakeup, new OSEdgeContextState(OSEdgeContextEnum.BLOCKED));
        if (sender != null && !graph.isPaused(sender) && !isInInterrupt(event)) {
            ITmfVertex send = graph.createVertex(sender, ts);
            graph.append(send, new OSEdgeContextState(OSEdgeContextEnum.RUNNING));
            graph.edgeVertical(send, wakeup, new OSEdgeContextState(OSEdgeContextEnum.DEFAULT), null);
        }
    }

    /** The vCPU slept and is woken up: the graph handler, called next, ends its wait. */
    private void handleVcpuWakeup(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        OsWorker target = getWokenThread(event, layout);
        // If it is still on its CPU, this wake-up changes nothing for it
        if (target != null && target.getStatus() == ProcessStatus.WAIT_CPU) {
            getGraph().resume(target);
        }
    }

    /** The guest runs again without a known cause: the wait ends here, unexplained. */
    private void handleKvmEntry(ITmfEvent event) {
        OsWorker vcpu = getCurrentThread(event);
        PausableGraph graph = getGraph();
        if (vcpu != null && graph.isPaused(vcpu)) {
            graph.resume(vcpu);
            graph.append(graph.createVertex(vcpu, event.getTimestamp().toNanos()), new OSEdgeContextState(OSEdgeContextEnum.BLOCKED));
        }
    }

    /** @return the graph, with the filter that pauses the vCPUs that wait */
    private PausableGraph getGraph() {
        ITmfGraph graph = Objects.requireNonNull(fProvider.getGraph());
        if (graph instanceof PausableGraph) {
            return (PausableGraph) graph;
        }
        // First call: the other handlers must go through the filter too
        PausableGraph pausable = new PausableGraph(graph);
        fProvider.assignGraph(pausable);
        return pausable;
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

    private @Nullable OsWorker getWokenThread(ITmfEvent event, IKernelAnalysisEventLayout layout) {
        Integer tid = event.getContent().getFieldValue(Integer.class, layout.fieldTid());
        return tid == null ? null : fProvider.getSystem().findWorker(new HostThread(event.getTrace().getHostId(), tid), null);
    }

    private boolean isInInterrupt(ITmfEvent event) {
        Integer cpu = getCpu(event);
        return cpu != null && fProvider.getSystem().peekContextStack(event.getTrace().getHostId(), cpu).getContext() != OsExecutionGraphProvider.Context.NONE;
    }

    private static @Nullable Long getLong(ITmfEvent event, String field) {
        return event.getContent().getFieldValue(Long.class, field);
    }

    /** The process tells the VMs apart, when the trace has the vpid context */
    private static String vcpuKey(ITmfEvent event, Long number) {
        return event.getTrace().getHostId() + '/' + getLong(event, "context._vpid") + '/' + number; //$NON-NLS-1$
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
