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

import java.util.Objects;

import org.eclipse.tracecompass.analysis.profiling.core.instrumented.InstrumentedCallStackAnalysis;
import org.eclipse.tracecompass.tmf.core.statesystem.ITmfStateProvider;

/**
 * Flame chart of the guest initcalls during boot, built from the host trace
 * only (hypercalls 302, 303, 305 and 306 sent by the guest boot tracer).
 *
 * @author Francois Belias
 */
public class BootInitcallAnalysis extends InstrumentedCallStackAnalysis {

    /** ID of this analysis */
    public static final String ID = "org.eclipse.tracecompass.incubator.virtual.machine.analysis.core.boot.initcalls"; //$NON-NLS-1$

    @Override
    protected ITmfStateProvider createStateProvider() {
        return new BootInitcallStateProvider(Objects.requireNonNull(getTrace()));
    }
}
