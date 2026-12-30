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

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * Text sent by the guest in hypercall registers (8 characters per register,
 * little endian, padded with zero bytes). Used by the initcall and vCPU
 * analyses for hypercalls 305 and 306.
 *
 * @author Francois Belias
 */
public final class HypercallText {

    private HypercallText() {
        // static methods only
    }

    /**
     * Turn three registers into a string, without the trailing zero bytes.
     *
     * @param r1
     *            first register (characters 0-7)
     * @param r2
     *            second register (characters 8-15)
     * @param r3
     *            third register (characters 16-23)
     * @return the text
     */
    public static String decode(long r1, long r2, long r3) {
        ByteBuffer buffer = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putLong(r1).putLong(r2).putLong(r3);
        byte[] bytes = buffer.array();
        int length = 0;
        while (length < bytes.length && bytes[length] != 0) {
            length++;
        }
        return new String(bytes, 0, length, StandardCharsets.US_ASCII);
    }
}
