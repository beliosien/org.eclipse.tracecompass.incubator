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
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.core.runtime.IProgressMonitor;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.flow.analysis.ExitReasonMap;
import org.eclipse.tracecompass.internal.tmf.core.model.filters.FetchParametersUtils;
import org.eclipse.tracecompass.statesystem.core.ITmfStateSystem;
import org.eclipse.tracecompass.statesystem.core.exceptions.StateSystemDisposedException;
import org.eclipse.tracecompass.statesystem.core.interval.ITmfStateInterval;
import org.eclipse.tracecompass.tmf.core.dataprovider.DataProviderParameterUtils;
import org.eclipse.tracecompass.tmf.core.model.CommonStatusMessage;
import org.eclipse.tracecompass.tmf.core.model.IOutputStyleProvider;
import org.eclipse.tracecompass.tmf.core.model.annotations.Annotation;
import org.eclipse.tracecompass.tmf.core.model.annotations.AnnotationCategoriesModel;
import org.eclipse.tracecompass.tmf.core.model.annotations.AnnotationModel;
import org.eclipse.tracecompass.tmf.core.model.annotations.IOutputAnnotationProvider;
import org.eclipse.tracecompass.tmf.core.model.OutputElementStyle;
import org.eclipse.tracecompass.tmf.core.model.OutputStyleModel;
import org.eclipse.tracecompass.tmf.core.model.StyleProperties;
import org.eclipse.tracecompass.tmf.core.model.filters.SelectionTimeQueryFilter;
import org.eclipse.tracecompass.tmf.core.model.timegraph.AbstractTimeGraphDataProvider;
import org.eclipse.tracecompass.tmf.core.model.timegraph.ITimeGraphArrow;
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
 * Time graph of the vCPU states: one row per vCPU, one colour per kind of
 * state. The exact exit reason is in the tooltip.
 *
 * @author Francois Belias
 */
public class VcpuStateDataProvider extends AbstractTimeGraphDataProvider<VcpuStateAnalysis, TimeGraphEntryModel>
        implements IOutputStyleProvider, IOutputAnnotationProvider {

    /** Annotation category: the initcall running on each vCPU */
    private static final String INITCALLS = "Initcalls"; //$NON-NLS-1$

    /** A translucent band over the vCPU row, with the initcall name */
    private static final OutputElementStyle INITCALL_STYLE = new OutputElementStyle(null, ImmutableMap.of(
            StyleProperties.COLOR, "#1E3A8A", //$NON-NLS-1$
            StyleProperties.OPACITY, 0.25f));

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

    /** The legend: style key -> name shown and colour */
    private static final Map<String, OutputElementStyle> STYLES = ImmutableMap.<String, OutputElementStyle> builder()
            .put(GUEST, style("In guest", "#3B9C5A")) //$NON-NLS-1$ //$NON-NLS-2$
            .put(HLT, style("HLT (waiting)", "#C8C8C8")) //$NON-NLS-1$ //$NON-NLS-2$
            .put(IO, style("I/O: PIO and MMIO", "#F0A030")) //$NON-NLS-1$ //$NON-NLS-2$
            .put(MEMORY, style("Memory (EPT)", "#8B5A2B")) //$NON-NLS-1$ //$NON-NLS-2$
            .put(MSR, style("MSR", "#4A7FD0")) //$NON-NLS-1$ //$NON-NLS-2$
            .put(PREEMPTED, style("Preempted on host", "#D03030")) //$NON-NLS-1$ //$NON-NLS-2$
            .put(OTHER, style("Other exit", "#8E6BB8")) //$NON-NLS-1$ //$NON-NLS-2$
            .build();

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

    @Override
    public String getId() {
        return ID;
    }

    @Override
    protected boolean isCacheable() {
        return true;
    }

    /**
     * The rows: the trace name, then one row "vCPU n" per vCPU, in number order.
     */
    @Override
    protected TmfTreeModel<TimeGraphEntryModel> getTree(ITmfStateSystem ss, Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) throws StateSystemDisposedException {
        long start = ss.getStartTime();
        long end = ss.getCurrentEndTime();
        ImmutableList.Builder<TimeGraphEntryModel> entries = ImmutableList.builder();

        long rootId = getId(ITmfStateSystem.ROOT_ATTRIBUTE);
        entries.add(new TimeGraphEntryModel(rootId, -1, Collections.singletonList(getTrace().getName()), start, end));

        List<Integer> vcpuQuarks = new ArrayList<>(ss.getQuarks("VCPUs", "*")); //$NON-NLS-1$ //$NON-NLS-2$
        vcpuQuarks.sort(Comparator.comparingInt(q -> Integer.parseInt(ss.getAttributeName(q))));
        for (int vcpuQuark : vcpuQuarks) {
            int stateQuark = ss.optQuarkRelative(vcpuQuark, "state"); //$NON-NLS-1$
            if (stateQuark != ITmfStateSystem.INVALID_ATTRIBUTE) {
                String label = "vCPU " + ss.getAttributeName(vcpuQuark); //$NON-NLS-1$
                entries.add(new TimeGraphEntryModel(getId(stateQuark), rootId, Collections.singletonList(label), start, end));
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

        Map<Integer, List<ITimeGraphState>> statesOfQuark = new HashMap<>();
        for (ITmfStateInterval interval : ss.query2D(selected.values(), times)) {
            if (monitor != null && monitor.isCanceled()) {
                return null;
            }
            long start = interval.getStartTime();
            long duration = interval.getEndTime() - start + 1;
            Object value = interval.getValue();
            ITimeGraphState state = (value instanceof Integer)
                    ? new TimeGraphState(start, duration, nameOf((Integer) value), new OutputElementStyle(styleOf((Integer) value)))
                    : new TimeGraphState(start, duration, Integer.MIN_VALUE); // no state: nothing drawn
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
            Object value = ss.querySingleState(time, quarks.iterator().next()).getValue();
            Map<String, String> tooltip = (value instanceof Integer)
                    ? Collections.singletonMap("State", nameOf((Integer) value)) //$NON-NLS-1$
                    : Collections.emptyMap();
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

    @Override
    public TmfModelResponse<AnnotationCategoriesModel> fetchAnnotationCategories(Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) {
        return new TmfModelResponse<>(new AnnotationCategoriesModel(Collections.singletonList(INITCALLS)),
                ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
    }

    /**
     * One annotation per initcall, on the row of the vCPU that started it,
     * from its start (302) to its end (303).
     */
    @Override
    public TmfModelResponse<AnnotationModel> fetchAnnotations(Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) {
        ITmfStateSystem ss = getAnalysisModule().getStateSystem();
        List<Long> times = DataProviderParameterUtils.extractTimeRequested(parameters);
        if (ss == null || times == null || times.isEmpty()) {
            return new TmfModelResponse<>(null, ITmfResponse.Status.FAILED, CommonStatusMessage.INCORRECT_QUERY_PARAMETERS);
        }
        long start = Math.max(times.get(0), ss.getStartTime());
        long end = Math.min(times.get(times.size() - 1), ss.getCurrentEndTime());

        List<Annotation> annotations = new ArrayList<>();
        try {
            List<Integer> initcallQuarks = ss.getQuarks("Initcalls", "*"); //$NON-NLS-1$ //$NON-NLS-2$
            if (start <= end && !initcallQuarks.isEmpty()) {
                for (ITmfStateInterval interval : ss.query2D(initcallQuarks, start, end)) {
                    if (monitor != null && monitor.isCanceled()) {
                        return new TmfModelResponse<>(null, ITmfResponse.Status.CANCELLED, CommonStatusMessage.TASK_CANCELLED);
                    }
                    Object initcall = interval.getValue();
                    if (!(initcall instanceof String)) {
                        continue; // no initcall running in this pid
                    }
                    // Which vCPU started it, and so which row it goes on
                    int vcpuQuark = ss.optQuarkRelative(interval.getAttribute(), "vcpu"); //$NON-NLS-1$
                    if (vcpuQuark == ITmfStateSystem.INVALID_ATTRIBUTE) {
                        continue;
                    }
                    Object vcpu = ss.querySingleState(interval.getStartTime(), vcpuQuark).getValue();
                    if (!(vcpu instanceof Integer)) {
                        continue;
                    }
                    int rowQuark = ss.optQuarkAbsolute("VCPUs", String.valueOf(vcpu), "state"); //$NON-NLS-1$ //$NON-NLS-2$
                    if (rowQuark == ITmfStateSystem.INVALID_ATTRIBUTE) {
                        continue;
                    }
                    long duration = interval.getEndTime() - interval.getStartTime() + 1;
                    annotations.add(new Annotation(interval.getStartTime(), duration, getId(rowQuark), (String) initcall, INITCALL_STYLE));
                }
            }
        } catch (StateSystemDisposedException e) {
            return new TmfModelResponse<>(null, ITmfResponse.Status.CANCELLED, CommonStatusMessage.TASK_CANCELLED);
        }
        Map<String, Collection<Annotation>> model = Collections.singletonMap(INITCALLS, annotations);
        return new TmfModelResponse<>(new AnnotationModel(model), ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
    }

    /**
     * No arrows in this view.
     */
    @Override
    public TmfModelResponse<List<ITimeGraphArrow>> fetchArrows(Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) {
        return new TmfModelResponse<>(null, ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
    }
}
