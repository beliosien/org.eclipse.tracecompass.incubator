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
import java.util.HashMap;
import java.util.Map;

import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.analysis.profiling.core.callstack.CallStackStateProvider;
import org.eclipse.tracecompass.statesystem.core.statevalue.ITmfStateValue;
import org.eclipse.tracecompass.statesystem.core.statevalue.TmfStateValue;
import org.eclipse.tracecompass.tmf.core.event.ITmfEvent;
import org.eclipse.tracecompass.tmf.core.trace.ITmfTrace;

/**
 * Builds one call stack per guest task from the initcall hypercalls.
 *
 * <ul>
 * <li>305: a0 = initcall address, a1-a3 = characters 0-23 of its name</li>
 * <li>306: a0 = initcall address, a1-a3 = characters 24-47 of its name</li>
 * <li>302: a0 = initcall address, a1 = guest pid (function entry)</li>
 * <li>303: a0 = initcall address, a1 = return value, a2 = guest pid (function exit)</li>
 * </ul>
 *
 * @author Francois Belias
 */
public class BootInitcallStateProvider extends CallStackStateProvider {

    private static final String HYPERCALL = "kvm_x86_hypercall"; //$NON-NLS-1$
    private static final long HC_START = 302;
    private static final long HC_FINISH = 303;
    private static final long HC_NAME = 305;
    private static final long HC_NAME2 = 306;

    /** Initcall address -> function name, filled by 305 and 306 */
    private final Map<Long, String> fNames = new HashMap<>();

    /**
     * Constructor
     *
     * @param trace
     *            the host trace
     */
    public BootInitcallStateProvider(ITmfTrace trace) {
        super(trace);
    }

    @Override
    public int getVersion() {
        return 1;
    }

    @Override
    public BootInitcallStateProvider getNewInstance() {
        return new BootInitcallStateProvider(getTrace());
    }

    /**
     * Read one field of the hypercall as a long (0 if it is missing).
     */
    private static long field(ITmfEvent event, String name) {
        Long value = event.getContent().getFieldValue(Long.class, name);
        return value == null ? 0 : value;
    }

    /**
     * Turn three registers (8 bytes each, little endian) into a string, without
     * the trailing zero bytes.
     */
    private static String decode(long r1, long r2, long r3) {
        ByteBuffer buffer = ByteBuffer.allocate(24);
        buffer.order(ByteOrder.LITTLE_ENDIAN);

        buffer.putLong(r1);
        buffer.putLong(r2);
        buffer.putLong(r3);

        byte[] bytes = buffer.array();

        int length = 0;

        while (length < bytes.length && bytes[length] != 0) {
            length++;
        }

        return new String(bytes, 0, length, StandardCharsets.US_ASCII);
    }

    @Override
    protected void eventHandle(ITmfEvent event) {
        if (event.getName().equals(HYPERCALL)) {
            long nr = field(event, "nr"); //$NON-NLS-1$
            if (nr == HC_NAME || nr == HC_NAME2) {
                long addr = field(event, "a0"); //$NON-NLS-1$
                String part = decode(field(event, "a1"), //$NON-NLS-1$
                        field(event, "a2"), //$NON-NLS-1$
                        field(event, "a3")); //$NON-NLS-1$
                if (nr == HC_NAME) {
                    fNames.put(addr, part);
                } else {
                    fNames.merge(addr, part, String::concat);
                }
            }
        }
        super.eventHandle(event);
    }

    @Override
    protected boolean considerEvent(ITmfEvent event) {
        if (!event.getName().equals(HYPERCALL)) {
            return false;
        }
        long nr = field(event, "nr"); //$NON-NLS-1$
        return nr == HC_START || nr == HC_FINISH;
    }

    @Override
    protected @Nullable ITmfStateValue functionEntry(ITmfEvent event) {
        if (field(event, "nr") == HC_START) { //$NON-NLS-1$
            return nameOf(field(event, "a0")); //$NON-NLS-1$
        }
        return null;
    }

    @Override
    protected @Nullable ITmfStateValue functionExit(ITmfEvent event) {
        if (field(event, "nr") == HC_FINISH) { //$NON-NLS-1$
            return nameOf(field(event, "a0")); //$NON-NLS-1$
        }
        return null;
    }

    @Override
    protected int getProcessId(ITmfEvent event) {
        return UNKNOWN_PID;
    }

    @Override
    protected @Nullable String getProcessName(ITmfEvent event) {
        return "Guest initcalls"; //$NON-NLS-1$
    }

    @Override
    protected long getThreadId(ITmfEvent event) {
        long threadId = -1;
        long nr = field(event, "nr"); //$NON-NLS-1$

        if (nr == HC_START) {
            threadId = field(event, "a1"); //$NON-NLS-1$
        } else if (nr == HC_FINISH) {
            threadId = field(event, "a2"); //$NON-NLS-1$
        }
        return threadId;
    }

    /**
     * Name of the initcall at this address, or the address in hexadecimal if
     * no 305 was seen for it.
     */
    private ITmfStateValue nameOf(long addr) {
        String name = fNames.get(addr);
        if (name == null) {
            name = String.format("0x%x", addr); //$NON-NLS-1$
        }
        return TmfStateValue.newValueString(name);
    }
}
