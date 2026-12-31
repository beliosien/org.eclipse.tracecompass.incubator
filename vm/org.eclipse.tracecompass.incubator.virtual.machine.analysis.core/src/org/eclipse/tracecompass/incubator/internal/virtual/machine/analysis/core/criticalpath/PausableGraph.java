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
package org.eclipse.tracecompass.incubator.internal.virtual.machine.analysis.core.criticalpath;

import java.util.Collection;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Set;

import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.tracecompass.analysis.graph.core.base.IGraphWorker;
import org.eclipse.tracecompass.analysis.graph.core.graph.ITmfEdge;
import org.eclipse.tracecompass.analysis.graph.core.graph.ITmfEdgeContextState;
import org.eclipse.tracecompass.analysis.graph.core.graph.ITmfGraph;
import org.eclipse.tracecompass.analysis.graph.core.graph.ITmfVertex;
import org.eclipse.tracecompass.tmf.core.timestamp.ITmfTimestamp;

/**
 * The execution graph, with a filter in front: nothing is added to the row of a
 * paused worker. Everything else goes straight to the real graph.
 *
 * Used for a vCPU that waits: Trace Compass would cut its row when it leaves the
 * CPU, but its wait started before. With the row paused, the wait stays in one
 * piece, with one cause at its end.
 *
 * @author Francois Belias
 */
class PausableGraph implements ITmfGraph {

    private final ITmfGraph fGraph;
    private final Set<IGraphWorker> fPaused = new HashSet<>();

    PausableGraph(ITmfGraph graph) {
        fGraph = graph;
    }

    void pause(IGraphWorker worker) {
        fPaused.add(worker);
    }

    void resume(IGraphWorker worker) {
        fPaused.remove(worker);
    }

    boolean isPaused(IGraphWorker worker) {
        return fPaused.contains(worker);
    }

    private boolean isPaused(ITmfVertex vertex) {
        IGraphWorker worker = fGraph.getParentOf(vertex);
        return worker != null && fPaused.contains(worker);
    }

    // ------------------------------------------------------------------------
    // Filtered: what adds something to the graph
    // ------------------------------------------------------------------------

    @Override
    public void add(ITmfVertex vertex) {
        if (!isPaused(vertex)) {
            fGraph.add(vertex);
        }
    }

    @Override
    public @Nullable ITmfEdge appendUnknown(ITmfVertex vertex) {
        return isPaused(vertex) ? null : fGraph.appendUnknown(vertex);
    }

    @Override
    public @Nullable ITmfEdge append(ITmfVertex vertex) {
        return isPaused(vertex) ? null : fGraph.append(vertex);
    }

    @Override
    public @Nullable ITmfEdge append(ITmfVertex vertex, ITmfEdgeContextState type) {
        return isPaused(vertex) ? null : fGraph.append(vertex, type);
    }

    @Override
    public @Nullable ITmfEdge append(ITmfVertex vertex, ITmfEdgeContextState type, @Nullable String linkQualifier) {
        return isPaused(vertex) ? null : fGraph.append(vertex, type, linkQualifier);
    }

    @Override
    public @Nullable ITmfEdge edgeUnknown(ITmfVertex from, ITmfVertex to) {
        return isPaused(from) || isPaused(to) ? null : fGraph.edgeUnknown(from, to);
    }

    @Override
    public @Nullable ITmfEdge edge(ITmfVertex from, ITmfVertex to) {
        return isPaused(from) || isPaused(to) ? null : fGraph.edge(from, to);
    }

    @Override
    public @Nullable ITmfEdge edge(ITmfVertex from, ITmfVertex to, ITmfEdgeContextState type) {
        return isPaused(from) || isPaused(to) ? null : fGraph.edge(from, to, type);
    }

    @Override
    public @Nullable ITmfEdge edge(ITmfVertex from, ITmfVertex to, ITmfEdgeContextState type, String linkQualifier) {
        return isPaused(from) || isPaused(to) ? null : fGraph.edge(from, to, type, linkQualifier);
    }

    @Override
    public @Nullable ITmfEdge edgeVertical(ITmfVertex from, ITmfVertex to, ITmfEdgeContextState type, @Nullable String linkQualifier) {
        return isPaused(from) || isPaused(to) ? null : fGraph.edgeVertical(from, to, type, linkQualifier);
    }

    // ------------------------------------------------------------------------
    // Not filtered
    // ------------------------------------------------------------------------

    @Override
    public ITmfVertex createVertex(IGraphWorker worker, long timestamp) {
        return fGraph.createVertex(worker, timestamp);
    }

    @Override
    public @Nullable ITmfVertex getTail(IGraphWorker worker) {
        return fGraph.getTail(worker);
    }

    @Override
    public @Nullable ITmfVertex getHead(IGraphWorker worker) {
        return fGraph.getHead(worker);
    }

    @Override
    public @Nullable ITmfVertex getHead() {
        return fGraph.getHead();
    }

    @Override
    public ITmfVertex getHead(ITmfVertex vertex) {
        return fGraph.getHead(vertex);
    }

    @Override
    public Iterator<ITmfVertex> getNodesOf(IGraphWorker worker) {
        return fGraph.getNodesOf(worker);
    }

    @Override
    public @Nullable IGraphWorker getParentOf(ITmfVertex vertex) {
        return fGraph.getParentOf(vertex);
    }

    @Override
    public Collection<IGraphWorker> getWorkers() {
        return fGraph.getWorkers();
    }

    @Override
    public @Nullable ITmfVertex getVertexAt(ITmfTimestamp startTime, IGraphWorker worker) {
        return fGraph.getVertexAt(startTime, worker);
    }

    @Override
    public boolean isDoneBuilding() {
        return fGraph.isDoneBuilding();
    }

    @Override
    public void closeGraph(long endTime) {
        fGraph.closeGraph(endTime);
    }

    @Override
    public @Nullable ITmfEdge getEdgeFrom(ITmfVertex vertex, EdgeDirection direction) {
        return fGraph.getEdgeFrom(vertex, direction);
    }

    @Override
    public void dispose() {
        fGraph.dispose();
    }
}
