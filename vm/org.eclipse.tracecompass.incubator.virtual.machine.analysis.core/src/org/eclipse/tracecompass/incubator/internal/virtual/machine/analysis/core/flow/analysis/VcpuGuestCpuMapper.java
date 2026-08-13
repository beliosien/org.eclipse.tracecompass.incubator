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
package org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.flow.analysis;

import org.eclipse.jdt.annotation.Nullable;

/**
 * Maps a host {@code vcpu_id} (as read from {@code kvm_exit}) to the logical
 * CPU number the guest kernel itself uses to identify that same vCPU (as
 * seen in guest-side event fields such as {@code context.cpu_id}), and back.
 *
 * <p>
 * Current assumption: the guest numbers its logical CPUs in the same order
 * QEMU/KVM assigns vCPUs, so {@code vcpu_id == guest CPU number} (identity).
 * This holds for standard configurations without CPU hotplug or custom vCPU
 * pinning that reorders guest CPU numbering relative to vCPU assignment.
 *
 * <p>
 * This mapping is intentionally isolated in its own class: it is the one
 * assumption in this analysis most likely to break on an exotic
 * configuration. If it ever needs to become non-trivial (e.g. derived from
 * a real correspondence table built from some other event or external
 * configuration), only this class needs to change.
 *
 * @author Francois Belias
 */
public final class VcpuGuestCpuMapper {

    private VcpuGuestCpuMapper() {
        // utility class
    }

    /**
     * @param vcpuId the host-side vcpu_id (from kvm_exit's vcpu_id field)
     * @return the corresponding guest logical CPU number
     */
    public static int vcpuToGuestCpu(int vcpuId) {
        return vcpuId;
    }

    /**
     * @param guestCpu the guest logical CPU number (from a guest event's
     *                 {@code context.cpu_id}, i.e. {@code event.getCPU()})
     * @return the corresponding host vcpu_id, or {@code null} if it cannot
     *         be determined (kept nullable for symmetry with other
     *         resolution helpers in this analysis, even though the current
     *         identity mapping never fails)
     */
    public static @Nullable Integer guestCpuToVcpu(int guestCpu) {
        return guestCpu;
    }
}