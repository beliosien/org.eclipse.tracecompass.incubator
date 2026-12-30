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
package org.eclipse.tracecompass.incubator.virtual.machine.analysis.ui.flow.analysis;

import org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.boot.VcpuStateDataProvider;
import org.eclipse.tracecompass.internal.provisional.tmf.ui.widgets.timegraph.BaseDataProviderTimeGraphPresentationProvider;
import org.eclipse.tracecompass.tmf.ui.views.timegraph.BaseDataProviderTimeGraphView;

/**
 * VM Boot view: boot phases, then one row per vCPU, coloured by what it is doing (in the
 * guest, out for an exit, preempted on the host). Everything comes from
 * {@link VcpuStateDataProvider}: this class only shows it.
 *
 * @author Francois Belias
 */
public class VcpuStateView extends BaseDataProviderTimeGraphView {

    /** View ID, as declared in plugin.xml */
    public static final String ID = "org.eclipse.tracecompass.incubator.virtual.machine.analysis.ui.boot.vcpu.state.view"; //$NON-NLS-1$

    /**
     * Constructor
     */
    public VcpuStateView() {
        super(ID, new BaseDataProviderTimeGraphPresentationProvider(), VcpuStateDataProvider.ID);
    }
}
