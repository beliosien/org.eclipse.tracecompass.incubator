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

import java.util.Arrays;
import java.util.Collections;
import java.util.Objects;

import org.eclipse.tracecompass.tmf.core.analysis.requirements.TmfAbstractAnalysisRequirement;
import org.eclipse.tracecompass.tmf.core.analysis.requirements.TmfAbstractAnalysisRequirement.PriorityLevel;
import org.eclipse.tracecompass.tmf.core.analysis.requirements.TmfAnalysisEventRequirement;
import org.eclipse.tracecompass.tmf.core.statesystem.ITmfStateProvider;
import org.eclipse.tracecompass.tmf.core.statesystem.TmfStateSystemAnalysisModule;

/**
 * State of each vCPU over time (in the guest, out for a given exit reason, or
 * preempted on the host), built by {@link VcpuStateProvider}.
 *
 * @author Francois Belias
 */
public class VcpuStateAnalysis extends TmfStateSystemAnalysisModule {

    /** The ID of this analysis, as declared in plugin.xml */
    public static final String ID = "org.eclipse.tracecompass.incubator.virtual.machine.analysis.core.boot.vcpu.state"; //$NON-NLS-1$

    @Override
    protected ITmfStateProvider createStateProvider() {
        return new VcpuStateProvider(Objects.requireNonNull(getTrace()));
    }

    @Override
    public Iterable<TmfAbstractAnalysisRequirement> getAnalysisRequirements() {
        // Without these three events the states would be wrong, so the analysis
        // is not offered on a trace that lacks one of them.
        return Collections.singleton(new TmfAnalysisEventRequirement(
                Arrays.asList("kvm_x86_exit", "kvm_x86_entry", "sched_switch"), //$NON-NLS-1$ //$NON-NLS-2$ //$NON-NLS-3$
                PriorityLevel.ALL_OR_NOTHING));
    }
}
