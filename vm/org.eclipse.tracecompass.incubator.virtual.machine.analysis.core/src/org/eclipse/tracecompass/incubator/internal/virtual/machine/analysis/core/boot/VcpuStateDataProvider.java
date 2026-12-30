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
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.eclipse.core.runtime.IProgressMonitor;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.flow.analysis.ExitReasonMap;
import org.eclipse.tracecompass.internal.tmf.core.model.filters.FetchParametersUtils;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystem;
import org.eclipse.tracecompass.statesystem.core.exceptions.StateSystemDisposedException;
import org.eclipse.tracecompass.statesystem.core.interval.ITmfStateInterval;
import org.eclipse.tracecompass.tmf.core.model.CommonStatusMessage;
import org.eclipse.tracecompass.tmf.core.model.IOutputStyleProvider;
import org.eclipse.tracecompass.tmf.core.model.OutputElementStyle;
import org.eclipse.tracecompass.tmf.core.model.OutputStyleModel;
import org.eclipse.tracecompass.tmf.core.model.StyleProperties;
import org.eclipse.tracecompass.tmf.core.model.filters.SelectionTimeQueryFilter;
import org.eclipse.tracecompass.tmf.core.model.filters.TimeQueryFilter;
import org.eclipse.tracecompass.tmf.core.model.timegraph.AbstractTimeGraphDataProvider;
import org.eclipse.tracecompass.tmf.core.model.timegraph.ITimeGraphArrow;
import org.eclipse.tracecompass.tmf.core.model.timegraph.TimeGraphArrow;
import org.eclipse.tracecompass.tmf.core.model.timegraph.ITimeGraphRowModel;
import org.eclipse.tracecompass.tmf.core.model.timegraph.ITimeGraphState;
import org.eclipse.tracecompass.tmf.core.model.timegraph.TimeGraphEntryModel;
import org.eclipse.tracecompass.tmf.core.model.timegraph.TimeGraphModel;
import org.eclipse.tracecompass.tmf.core.model.timegraph.TimeGraphRowModel;
import org.eclipse.tracecompass.tmf.core.model.timegraph.TimeGraphState;
import org.eclipse.tracecompass.tmf.core.model.tree.TmfTreeModel;
import org.eclipse.tracecompass.tmf.core.response.ITmfResponse;
import org.eclipse.tracecompass.tmf.core.response.TmfModelResponse;
import org.eclipse.tracecompass.tmf.core.trace.ITmfTrace;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;

/**
 * The VM Boot view: a row "Boot" with the boot phases, then one row per vCPU,
 * one colour per kind of state, the exact exit reason in the block and the
 * tooltip. Under each vCPU, one row per guest pid with the initcalls it
 * started on that vCPU.
 *
 * @author Francois Belias
 */
public class VcpuStateDataProvider extends AbstractTimeGraphDataProvider<VcpuStateAnalysis, TimeGraphEntryModel>
        implements IOutputStyleProvider {

    /** ID of this data provider, as declared in plugin.xml */
    public static final String ID = VcpuStateAnalysis.ID + ".dataprovider"; //$NON-NLS-1$

    /*
     * Style keys: one per colour of the view. A key must not contain a comma:
     * Trace Compass reads "a,b" as two styles (StyleManager), and a key it
     * cannot find is drawn in black. The text shown is in the legend below.
     */
    private static final String GUEST = "guest"; //$NON-NLS-1$
    private static final String HLT = "hlt"; //$NON-NLS-1$
    private static final String IO = "io"; //$NON-NLS-1$
    private static final String MEMORY = "memory"; //$NON-NLS-1$
    private static final String MSR = "msr"; //$NON-NLS-1$
    private static final String PREEMPTED = "preempted"; //$NON-NLS-1$
    private static final String OTHER = "other"; //$NON-NLS-1$
    private static final String INITCALL = "initcall"; //$NON-NLS-1$
    private static final String IOCTL = "ioctl"; //$NON-NLS-1$
    private static final String QMP_WAIT = "qmpwait"; //$NON-NLS-1$
    private static final String QMP_READ = "qmpread"; //$NON-NLS-1$
    private static final String QMP_EXEC = "qmpexec"; //$NON-NLS-1$

    /** Style of a boot phase that covers several (a milestone was missing) */
    private static final String MERGED = "merged"; //$NON-NLS-1$

    /** Colour of each phase of BootChainTracker.PHASES, in the same order */
    private static final String[] PHASE_COLORS = {
            "#6C8EBF", //$NON-NLS-1$ libvirt
            "#9673A6", //$NON-NLS-1$ QEMU
            "#D79B00", //$NON-NLS-1$ firmware + GRUB
            "#B5D99C", //$NON-NLS-1$ kernel (early)
            "#5FA05F", //$NON-NLS-1$ kernel (initcalls)
            "#E6A0C4", //$NON-NLS-1$ initramfs
            "#4A90C2", //$NON-NLS-1$ systemd
    };

    /**
     * The legend: style key -> name shown and colour. Boot phases are
     * "phase0" to "phase6" and "merged".
     */
    private static final Map<String, OutputElementStyle> STYLES;

    static {
        ImmutableMap.Builder<String, OutputElementStyle> styles = ImmutableMap.builder();
        styles.put(GUEST, style("In guest", "#3B9C5A")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(HLT, style("HLT (waiting)", "#C8C8C8")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(IO, style("I/O: PIO and MMIO", "#F0A030")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(MEMORY, style("Memory (EPT)", "#8B5A2B")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(MSR, style("MSR", "#4A7FD0")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(PREEMPTED, style("Preempted on host", "#D03030")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(OTHER, style("Other exit", "#8E6BB8")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(INITCALL, style("Initcall", "#B8CCE8")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(IOCTL, style("QEMU ioctl (all VFIO, KVM if 1 ms or more)", "#C9A0DC")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(QMP_WAIT, style("QMP: libvirt waits for QEMU", "#E6D9A8")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(QMP_READ, style("QMP: QEMU reads the command", "#E07B39")) //$NON-NLS-1$ //$NON-NLS-2$
                .put(QMP_EXEC, style("QMP: QEMU executes it", "#7FB77E")); //$NON-NLS-1$ //$NON-NLS-2$
        for (int i = 0; i < BootChainTracker.PHASES.length; i++) {
            styles.put("phase" + i, style("Boot: " + BootChainTracker.PHASES[i], PHASE_COLORS[i])); //$NON-NLS-1$ //$NON-NLS-2$
        }
        styles.put(MERGED, style("Boot: several phases (milestone missing)", "#BBBBBB")); //$NON-NLS-1$ //$NON-NLS-2$
        STYLES = styles.build();
    }

    private static OutputElementStyle style(String name, String color) {
        return new OutputElementStyle(null, ImmutableMap.of(
                StyleProperties.STYLE_NAME, name,
                StyleProperties.BACKGROUND_COLOR, color,
                StyleProperties.HEIGHT, 1.0f));
    }

    /**
     * Constructor
     *
     * @param trace
     *            the trace
     * @param module
     *            the vCPU state analysis of this trace
     */
    public VcpuStateDataProvider(ITmfTrace trace, VcpuStateAnalysis module) {
        super(trace, module);
    }

    /**
     * Colour group of a state value.
     *
     * @param value
     *            the value in the state system: VcpuStateProvider.GUEST,
     *            VcpuStateProvider.PREEMPTED, or an exit reason
     * @return one of the style keys above
     */
    private static String styleOf(int value) {
        switch (value) {
        case VcpuStateProvider.GUEST:
            return GUEST;
        case VcpuStateProvider.PREEMPTED:
            return PREEMPTED;
        case 12: // HLT
            return HLT;
        case 30: // IO_INSTRUCTION (port I/O)
        case 49: // EPT_MISCONFIG (MMIO)
            return IO;
        case 48: // EPT_VIOLATION: mostly the first touch of a guest RAM page
            return MEMORY;
        case 31: // MSR_READ
        case 32: // MSR_WRITE
            return MSR;
        default:
            return OTHER;
        }
    }

    /**
     * Text of a state value, for the tooltip.
     */
    private static String nameOf(int value) {
        if (value == VcpuStateProvider.GUEST) {
            return "In guest"; //$NON-NLS-1$
        }
        if (value == VcpuStateProvider.PREEMPTED) {
            return "Preempted on host"; //$NON-NLS-1$
        }
        return ExitReasonMap.getExitReasonName(value).replace("EXIT_REASON_", ""); //$NON-NLS-1$ //$NON-NLS-2$
    }

    /**
     * Style key of a QMP state.
     */
    private static String styleOfQmp(String value) {
        if (value.startsWith(QmpTracker.READING)) {
            return QMP_READ;
        }
        return value.equals(QmpTracker.EXECUTING) ? QMP_EXEC : QMP_WAIT;
    }

    /**
     * Style key of a boot phase: its own colour if it is one phase, grey if it
     * covers several.
     */
    private static String styleOfPhase(String phase) {
        String name = phase.replace(BootChainTracker.END_NOT_SEEN, ""); //$NON-NLS-1$
        for (int i = 0; i < BootChainTracker.PHASES.length; i++) {
            if (BootChainTracker.PHASES[i].equals(name)) {
                return "phase" + i; //$NON-NLS-1$
            }
        }
        return MERGED;
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    protected boolean isCacheable() {
        return true;
    }

    /**
     * The rows: the trace name, one row "Boot" with the boot phases, one row
     * "vCPU n" per vCPU in number order, and under each vCPU one row "pid n"
     * per guest pid that started an initcall on it (like the syscalls under a
     * thread in Control Flow).
     */
    @Override
    protected TmfTreeModel<TimeGraphEntryModel> getTree(ITmfStateSystem ss, Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) throws StateSystemDisposedException {
        long start = ss.getStartTime();
        long end = ss.getCurrentEndTime();
        ImmutableList.Builder<TimeGraphEntryModel> entries = ImmutableList.builder();

        long rootId = getId(ITmfStateSystem.ROOT_ATTRIBUTE);
        entries.add(new TimeGraphEntryModel(rootId, -1, Collections.singletonList(getTrace().getName()), start, end));

        int bootQuark = ss.optQuarkAbsolute(BootChainTracker.ATTRIBUTE);
        if (bootQuark != ITmfStateSystem.INVALID_ATTRIBUTE) {
            entries.add(new TimeGraphEntryModel(getId(bootQuark), rootId, Collections.singletonList("Boot"), start, end)); //$NON-NLS-1$
        }

        // "QEMU ioctl", then one row per QEMU thread
        int ioctlQuark = ss.optQuarkAbsolute(QemuIoctlTracker.ATTRIBUTE);
        if (ioctlQuark != ITmfStateSystem.INVALID_ATTRIBUTE) {
            long ioctlId = getId(ioctlQuark);
            entries.add(new TimeGraphEntryModel(ioctlId, rootId, Collections.singletonList(QemuIoctlTracker.ATTRIBUTE), start, end));
            List<Integer> tidQuarks = new ArrayList<>(ss.getSubAttributes(ioctlQuark, false));
            tidQuarks.sort(Comparator.comparingLong(q -> Long.parseLong(ss.getAttributeName(q))));
            for (int tidQuark : tidQuarks) {
                String tid = "tid " + ss.getAttributeName(tidQuark); //$NON-NLS-1$
                entries.add(new TimeGraphEntryModel(getId(tidQuark), ioctlId, Collections.singletonList(tid), start, end));
            }
        }

        // "QMP", then libvirt and the QEMU monitor
        int qmpQuark = ss.optQuarkAbsolute(QmpTracker.ATTRIBUTE);
        if (qmpQuark != ITmfStateSystem.INVALID_ATTRIBUTE) {
            long qmpId = getId(qmpQuark);
            entries.add(new TimeGraphEntryModel(qmpId, rootId, Collections.singletonList("QMP (libvirt <-> QEMU)"), start, end)); //$NON-NLS-1$
            for (String row : new String[] { QmpTracker.LIBVIRT, QmpTracker.QEMU }) {
                int rowQuark = ss.optQuarkRelative(qmpQuark, row);
                if (rowQuark != ITmfStateSystem.INVALID_ATTRIBUTE) {
                    entries.add(new TimeGraphEntryModel(getId(rowQuark), qmpId, Collections.singletonList(row), start, end));
                }
            }
        }

        List<Integer> vcpuQuarks = new ArrayList<>(ss.getQuarks("VCPUs", "*")); //$NON-NLS-1$ //$NON-NLS-2$
        vcpuQuarks.sort(Comparator.comparingInt(q -> Integer.parseInt(ss.getAttributeName(q))));
        for (int vcpuQuark : vcpuQuarks) {
            int stateQuark = ss.optQuarkRelative(vcpuQuark, "state"); //$NON-NLS-1$
            if (stateQuark == ITmfStateSystem.INVALID_ATTRIBUTE) {
                continue;
            }
            long vcpuId = getId(stateQuark);
            String label = "vCPU " + ss.getAttributeName(vcpuQuark); //$NON-NLS-1$
            entries.add(new TimeGraphEntryModel(vcpuId, rootId, Collections.singletonList(label), start, end));

            int initcallsQuark = ss.optQuarkRelative(vcpuQuark, "initcalls"); //$NON-NLS-1$
            if (initcallsQuark == ITmfStateSystem.INVALID_ATTRIBUTE) {
                continue;
            }
            List<Integer> pidQuarks = new ArrayList<>(ss.getSubAttributes(initcallsQuark, false));
            pidQuarks.sort(Comparator.comparingLong(q -> Long.parseLong(ss.getAttributeName(q))));
            for (int pidQuark : pidQuarks) {
                String pid = "pid " + ss.getAttributeName(pidQuark); //$NON-NLS-1$
                entries.add(new TimeGraphEntryModel(getId(pidQuark), vcpuId, Collections.singletonList(pid), start, end));
            }
        }
        return new TmfTreeModel<>(Collections.emptyList(), entries.build());
    }

    /**
     * The coloured states of the requested rows, between the requested times.
     */
    @Override
    protected @Nullable TimeGraphModel getRowModel(ITmfStateSystem ss, Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) throws StateSystemDisposedException {
        SelectionTimeQueryFilter filter = FetchParametersUtils.createSelectionTimeQuery(parameters);
        if (filter == null) {
            return null;
        }
        Map<Long, Integer> selected = getSelectedEntries(filter);
        Collection<Long> times = getTimes(filter, ss.getStartTime(), ss.getCurrentEndTime());
        int bootQuark = ss.optQuarkAbsolute(BootChainTracker.ATTRIBUTE);
        int ioctlQuark = ss.optQuarkAbsolute(QemuIoctlTracker.ATTRIBUTE);
        int qmpQuark = ss.optQuarkAbsolute(QmpTracker.ATTRIBUTE);

        Map<Integer, List<ITimeGraphState>> statesOfQuark = new HashMap<>();
        for (ITmfStateInterval interval : ss.query2D(selected.values(), times)) {
            if (monitor != null && monitor.isCanceled()) {
                return null;
            }
            long start = interval.getStartTime();
            long duration = interval.getEndTime() - start + 1;
            Object value = interval.getValue();
            ITimeGraphState state;
            if (value instanceof Integer) {
                // vCPU row
                state = new TimeGraphState(start, duration, nameOf((Integer) value), new OutputElementStyle(styleOf((Integer) value)));
            } else if (value instanceof String && interval.getAttribute() == bootQuark) {
                // Boot row
                state = new TimeGraphState(start, duration, (String) value, new OutputElementStyle(styleOfPhase((String) value)));
            } else if (value instanceof String && ss.getParentAttributeQuark(interval.getAttribute()) == ioctlQuark) {
                // QEMU thread row
                state = new TimeGraphState(start, duration, (String) value, new OutputElementStyle(IOCTL));
            } else if (value instanceof String && ss.getParentAttributeQuark(interval.getAttribute()) == qmpQuark) {
                // QMP rows
                state = new TimeGraphState(start, duration, (String) value, new OutputElementStyle(styleOfQmp((String) value)));
            } else if (value instanceof String) {
                // initcall row
                state = new TimeGraphState(start, duration, (String) value, new OutputElementStyle(INITCALL));
            } else {
                state = new TimeGraphState(start, duration, Integer.MIN_VALUE); // no state: nothing drawn
            }
            statesOfQuark.computeIfAbsent(interval.getAttribute(), q -> new ArrayList<>()).add(state);
        }

        List<ITimeGraphRowModel> rows = new ArrayList<>();
        for (Map.Entry<Long, Integer> entry : selected.entrySet()) {
            List<ITimeGraphState> states = statesOfQuark.getOrDefault(entry.getValue(), new ArrayList<>());
            states.sort(Comparator.comparingLong(ITimeGraphState::getStartTime));
            rows.add(new TimeGraphRowModel(entry.getKey(), states));
        }
        return new TimeGraphModel(rows);
    }

    /**
     * The tooltip of the state under the mouse: its exact name.
     */
    @Override
    public TmfModelResponse<Map<String, String>> fetchTooltip(Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) {
        ITmfStateSystem ss = getAnalysisModule().getStateSystem();
        SelectionTimeQueryFilter filter = FetchParametersUtils.createSelectionTimeQuery(parameters);
        if (ss == null || filter == null) {
            return new TmfModelResponse<>(null, ITmfResponse.Status.FAILED, CommonStatusMessage.INCORRECT_QUERY_PARAMETERS);
        }
        Collection<Integer> quarks = getSelectedEntries(filter).values();
        long time = filter.getStart();
        if (quarks.size() != 1 || !getAnalysisModule().isQueryable(time)) {
            return new TmfModelResponse<>(null, ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
        }
        try {
            int quark = quarks.iterator().next();
            ITmfStateInterval interval = ss.querySingleState(time, quark);
            Object value = interval.getValue();
            Map<String, String> tooltip;
            if (value instanceof String && quark == ss.optQuarkAbsolute(BootChainTracker.ATTRIBUTE)) {
                double ms = (interval.getEndTime() - interval.getStartTime() + 1) / 1e6;
                tooltip = ImmutableMap.of(
                        "Phase", (String) value, //$NON-NLS-1$
                        "Duration", String.format("%.1f ms", ms)); //$NON-NLS-1$ //$NON-NLS-2$
            } else if (value instanceof String && ss.getParentAttributeQuark(quark) == ss.optQuarkAbsolute(QemuIoctlTracker.ATTRIBUTE)) {
                double ms = (interval.getEndTime() - interval.getStartTime() + 1) / 1e6;
                tooltip = ImmutableMap.of(
                        "ioctl", (String) value, //$NON-NLS-1$
                        "Duration", String.format("%.1f ms", ms)); //$NON-NLS-1$ //$NON-NLS-2$
            } else if (value instanceof String && ss.getParentAttributeQuark(quark) == ss.optQuarkAbsolute(QmpTracker.ATTRIBUTE)) {
                double us = (interval.getEndTime() - interval.getStartTime() + 1) / 1e3;
                tooltip = ImmutableMap.of(
                        "QMP", (String) value, //$NON-NLS-1$
                        "Duration", String.format("%.1f us", us)); //$NON-NLS-1$ //$NON-NLS-2$
            } else if (value instanceof Integer) {
                tooltip = Collections.singletonMap("State", nameOf((Integer) value)); //$NON-NLS-1$
            } else if (value instanceof String) {
                tooltip = Collections.singletonMap("Initcall", (String) value); //$NON-NLS-1$
            } else {
                tooltip = Collections.emptyMap();
            }
            return new TmfModelResponse<>(tooltip, ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
        } catch (StateSystemDisposedException e) {
            return new TmfModelResponse<>(null, ITmfResponse.Status.CANCELLED, CommonStatusMessage.TASK_CANCELLED);
        }
    }

    /**
     * The legend of the view.
     */
    @Override
    public TmfModelResponse<OutputStyleModel> fetchStyle(Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) {
        return new TmfModelResponse<>(new OutputStyleModel(STYLES), ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
    }

    /**
     * The QMP arrows: libvirt -> QEMU monitor for each command (from the
     * command sent to the first byte read), QEMU monitor -> libvirt for each
     * reply (from the reply to libvirt reading it).
     */
    @Override
    public TmfModelResponse<List<ITimeGraphArrow>> fetchArrows(Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) {
        ITmfStateSystem ss = getAnalysisModule().getStateSystem();
        TimeQueryFilter filter = FetchParametersUtils.createTimeQuery(parameters);
        if (ss == null || filter == null) {
            return new TmfModelResponse<>(null, ITmfResponse.Status.FAILED, CommonStatusMessage.INCORRECT_QUERY_PARAMETERS);
        }
        int libvirt = ss.optQuarkAbsolute(QmpTracker.ATTRIBUTE, QmpTracker.LIBVIRT);
        int qemu = ss.optQuarkAbsolute(QmpTracker.ATTRIBUTE, QmpTracker.QEMU);
        long start = Math.max(ss.getStartTime(), filter.getStart());
        long end = Math.min(ss.getCurrentEndTime(), filter.getEnd());
        if (libvirt == ITmfStateSystem.INVALID_ATTRIBUTE || qemu == ITmfStateSystem.INVALID_ATTRIBUTE || start > end) {
            return new TmfModelResponse<>(Collections.emptyList(), ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
        }

        List<ITmfStateInterval> waits = new ArrayList<>();
        TreeMap<Long, ITmfStateInterval> qemuByStart = new TreeMap<>();
        try {
            for (ITmfStateInterval interval : ss.query2D(Arrays.asList(libvirt, qemu), start, end)) {
                if (monitor != null && monitor.isCanceled()) {
                    return new TmfModelResponse<>(null, ITmfResponse.Status.CANCELLED, CommonStatusMessage.TASK_CANCELLED);
                }
                if (interval.getValue() == null) {
                    continue;
                }
                if (interval.getAttribute() == libvirt) {
                    waits.add(interval);
                } else {
                    qemuByStart.put(interval.getStartTime(), interval);
                }
            }
        } catch (StateSystemDisposedException e) {
            return new TmfModelResponse<>(null, ITmfResponse.Status.CANCELLED, CommonStatusMessage.TASK_CANCELLED);
        }

        long libvirtId = getId(libvirt);
        long qemuId = getId(qemu);
        List<ITimeGraphArrow> arrows = new ArrayList<>();
        for (ITmfStateInterval wait : waits) {
            // The QEMU "reading" block of this command starts during the wait
            Map.Entry<Long, ITmfStateInterval> reading = qemuByStart.ceilingEntry(wait.getStartTime());
            if (reading == null || reading.getKey() > wait.getEndTime()) {
                continue;
            }
            // Command: libvirt sends -> QEMU reads the first byte
            arrows.add(new TimeGraphArrow(libvirtId, qemuId, wait.getStartTime(), reading.getKey() - wait.getStartTime()));
            // The "executing" block follows; it ends at the reply
            ITmfStateInterval executing = qemuByStart.get(reading.getValue().getEndTime() + 1);
            if (executing != null) {
                long reply = executing.getEndTime() + 1;
                // Reply: QEMU sends -> libvirt reads it
                arrows.add(new TimeGraphArrow(qemuId, libvirtId, reply, wait.getEndTime() + 1 - reply));
            }
        }
        return new TmfModelResponse<>(arrows, ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
    }
}
