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

import org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.boot.BootChainDataProvider;
import org.eclipse.tracecompass.internal.provisional.tmf.ui.widgets.timegraph.BaseDataProviderTimeGraphPresentationProvider;
import org.eclipse.tracecompass.tmf.ui.views.timegraph.BaseDataProviderTimeGraphView;

/**
 * Boot Chain view: the phases of the VM boot on one row. Everything comes from
 * {@link BootChainDataProvider}: this class only shows it.
 *
 * @author Francois Belias
 */
public class BootChainView extends BaseDataProviderTimeGraphView {

    /** View ID, as declared in plugin.xml */
    public static final String ID = "org.eclipse.tracecompass.incubator.virtual.machine.analysis.ui.boot.chain.view"; //$NON-NLS-1$

    /**
     * Constructor
     */
    public BootChainView() {
        super(ID, new BaseDataProviderTimeGraphPresentationProvider(), BootChainDataProvider.ID);
    }
}
