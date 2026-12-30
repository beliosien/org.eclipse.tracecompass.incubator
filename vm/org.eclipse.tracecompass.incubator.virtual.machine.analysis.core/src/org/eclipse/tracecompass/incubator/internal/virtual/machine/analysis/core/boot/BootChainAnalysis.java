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

import org.eclipse.tracecompass.tmf.core.statesystem.ITmfStateProvider;
import org.eclipse.tracecompass.tmf.core.statesystem.TmfStateSystemAnalysisModule;

/**
 * Boot chain of a VM (libvirt, QEMU, firmware + GRUB, kernel, initramfs,
 * systemd), built by {@link BootChainStateProvider}.
 *
 * No event is mandatory: with missing milestones, the phases around them are
 * merged and named after what they cover.
 *
 * @author Francois Belias
 */
public class BootChainAnalysis extends TmfStateSystemAnalysisModule {

    /** The ID of this analysis, as declared in plugin.xml */
    public static final String ID = "org.eclipse.tracecompass.incubator.virtual.machine.analysis.core.boot.chain"; //$NON-NLS-1$

    @Override
    protected ITmfStateProvider createStateProvider() {
        return new BootChainStateProvider(Objects.requireNonNull(getTrace()));
    }
}
