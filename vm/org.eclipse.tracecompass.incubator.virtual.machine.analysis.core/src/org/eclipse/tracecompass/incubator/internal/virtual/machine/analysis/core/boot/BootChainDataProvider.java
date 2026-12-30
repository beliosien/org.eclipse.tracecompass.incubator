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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.core.runtime.IProgressMonitor;
import org.eclipse.jdt.annotation.Nullable;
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
 * Time graph of the boot chain: one row, one block per phase.
 *
 * @author Francois Belias
 */
public class BootChainDataProvider extends AbstractTimeGraphDataProvider<BootChainAnalysis, TimeGraphEntryModel>
        implements IOutputStyleProvider {

    /** ID of this data provider, as declared in plugin.xml */
    public static final String ID = BootChainAnalysis.ID + ".dataprovider"; //$NON-NLS-1$

    /** Colour of each phase of BootChainStateProvider.PHASES, in the same order */
    private static final String[] COLORS = {
            "#6C8EBF", //$NON-NLS-1$ libvirt
            "#9673A6", //$NON-NLS-1$ QEMU
            "#D79B00", //$NON-NLS-1$ firmware + GRUB
            "#B5D99C", //$NON-NLS-1$ kernel (early)
            "#5FA05F", //$NON-NLS-1$ kernel (initcalls)
            "#E6A0C4", //$NON-NLS-1$ initramfs
            "#4A90C2", //$NON-NLS-1$ systemd
    };

    /** Style of a phase that covers several (a milestone was missing) */
    private static final String MERGED = "merged"; //$NON-NLS-1$

    /** The legend. Keys are "phase0" to "phase6" and "merged": no comma (see VcpuStateDataProvider) */
    private static final Map<String, OutputElementStyle> STYLES;

    static {
        Map<String, OutputElementStyle> styles = new LinkedHashMap<>();
        for (int i = 0; i < BootChainStateProvider.PHASES.length; i++) {
            styles.put("phase" + i, style(BootChainStateProvider.PHASES[i], COLORS[i])); //$NON-NLS-1$
        }
        styles.put(MERGED, style("Several phases (milestone missing)", "#BBBBBB")); //$NON-NLS-1$ //$NON-NLS-2$
        STYLES = ImmutableMap.copyOf(styles);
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
     *            the boot chain analysis of this trace
     */
    public BootChainDataProvider(ITmfTrace trace, BootChainAnalysis module) {
        super(trace, module);
    }

    /**
     * Style key of a phase name: its own colour if it is one phase, grey if it
     * covers several.
     */
    private static String styleOf(String phase) {
        String name = phase.replace(" (end not seen)", ""); //$NON-NLS-1$ //$NON-NLS-2$
        for (int i = 0; i < BootChainStateProvider.PHASES.length; i++) {
            if (BootChainStateProvider.PHASES[i].equals(name)) {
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
     * The rows: the trace name, and one row "Boot".
     */
    @Override
    protected TmfTreeModel<TimeGraphEntryModel> getTree(ITmfStateSystem ss, Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) throws StateSystemDisposedException {
        long start = ss.getStartTime();
        long end = ss.getCurrentEndTime();
        ImmutableList.Builder<TimeGraphEntryModel> entries = ImmutableList.builder();
        long rootId = getId(ITmfStateSystem.ROOT_ATTRIBUTE);
        entries.add(new TimeGraphEntryModel(rootId, -1, Collections.singletonList(getTrace().getName()), start, end));
        int bootQuark = ss.optQuarkAbsolute("Boot"); //$NON-NLS-1$
        if (bootQuark != ITmfStateSystem.INVALID_ATTRIBUTE) {
            entries.add(new TimeGraphEntryModel(getId(bootQuark), rootId, Collections.singletonList("Boot"), start, end)); //$NON-NLS-1$
        }
        return new TmfTreeModel<>(Collections.emptyList(), entries.build());
    }

    @Override
    protected @Nullable TimeGraphModel getRowModel(ITmfStateSystem ss, Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) throws StateSystemDisposedException {
        SelectionTimeQueryFilter filter = FetchParametersUtils.createSelectionTimeQuery(parameters);
        if (filter == null) {
            return null;
        }
        Map<Long, Integer> selected = getSelectedEntries(filter);
        Collection<Long> times = getTimes(filter, ss.getStartTime(), ss.getCurrentEndTime());

        Map<Integer, List<ITimeGraphState>> statesOfQuark = new LinkedHashMap<>();
        for (ITmfStateInterval interval : ss.query2D(selected.values(), times)) {
            if (monitor != null && monitor.isCanceled()) {
                return null;
            }
            long start = interval.getStartTime();
            long duration = interval.getEndTime() - start + 1;
            Object value = interval.getValue();
            ITimeGraphState state = (value instanceof String)
                    ? new TimeGraphState(start, duration, (String) value, new OutputElementStyle(styleOf((String) value)))
                    : new TimeGraphState(start, duration, Integer.MIN_VALUE);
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
            ITmfStateInterval interval = ss.querySingleState(time, quarks.iterator().next());
            Object value = interval.getValue();
            if (!(value instanceof String)) {
                return new TmfModelResponse<>(Collections.emptyMap(), ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
            }
            double ms = (interval.getEndTime() - interval.getStartTime() + 1) / 1e6;
            Map<String, String> tooltip = ImmutableMap.of(
                    "Phase", (String) value, //$NON-NLS-1$
                    "Duration", String.format("%.1f ms", ms)); //$NON-NLS-1$ //$NON-NLS-2$
            return new TmfModelResponse<>(tooltip, ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
        } catch (StateSystemDisposedException e) {
            return new TmfModelResponse<>(null, ITmfResponse.Status.CANCELLED, CommonStatusMessage.TASK_CANCELLED);
        }
    }

    @Override
    public TmfModelResponse<OutputStyleModel> fetchStyle(Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) {
        return new TmfModelResponse<>(new OutputStyleModel(STYLES), ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
    }

    @Override
    public TmfModelResponse<List<ITimeGraphArrow>> fetchArrows(Map<String, Object> parameters,
            @Nullable IProgressMonitor monitor) {
        return new TmfModelResponse<>(null, ITmfResponse.Status.COMPLETED, CommonStatusMessage.COMPLETED);
    }
}
