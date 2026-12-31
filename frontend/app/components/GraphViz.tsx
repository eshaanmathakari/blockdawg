"use client";

import dynamic from 'next/dynamic';
import { useMemo } from 'react';
import type { GraphData } from 'react-force-graph-2d';

const ForceGraph2D = dynamic(() => import('react-force-graph-2d'), { ssr: false });

type Endpoint = string | number | { id: string };
type GraphInput = {
    nodes: Array<{ id?: string; address?: string; label?: string; full_address?: string; group?: number; is_key?: boolean; is_center?: boolean; key_label?: string; role?: string; risk_level?: string }>;
    links: Array<{ source: Endpoint; target: Endpoint; value?: number; hash?: string; timestamp?: string; is_selected?: boolean }>;
};

const GraphViz = ({ data }: { data: GraphInput | string | null }) => {
    const graphData = useMemo<GraphData>(() => {
        if (data) {
            // Handle new format: { nodes: [], links: [] }
            if (data && typeof data === 'object' && data.nodes && Array.isArray(data.nodes)) {
                // Create a map of node IDs to indices for link resolution
                const nodeIdToIndex: Record<string, number> = {};
                const processedNodes = data.nodes.map((node, index) => {
                    const nodeId = node.id || node.address || node.label || String(index);
                    nodeIdToIndex[nodeId] = index;
                    return {
                        id: nodeId,
                        label: node.label || node.id || node.address || `Node ${index}`,
                        full_address: node.full_address || node.id || node.address,
                        group: node.group || 0,
                        is_key: node.is_key || false,
                        is_center: node.is_center || false,
                        key_label: node.key_label || "",
                        role: node.role || "unknown",
                        risk_level: node.risk_level || "Medium"
                    };
                });
                
                // Process links - ensure source and target are valid indices
                const processedLinks = data.links
                    .map((link) => {
                        let source = link.source;
                        let target = link.target;
                        
                        // Convert node IDs to indices if needed
                        if (typeof source === 'string') {
                            source = nodeIdToIndex[source] ?? source;
                        }
                        if (typeof target === 'string') {
                            target = nodeIdToIndex[target] ?? target;
                        }
                        
                        // If still not a number, try to find by node object
                        if (typeof source !== 'number' && typeof source === 'object' && source.id) {
                            source = nodeIdToIndex[source.id] ?? 0;
                        }
                        if (typeof target !== 'number' && typeof target === 'object' && target.id) {
                            target = nodeIdToIndex[target.id] ?? 0;
                        }
                        
                        // Final validation - ensure indices are valid
                        if (typeof source !== 'number' || typeof target !== 'number') {
                            return null;
                        }
                        if (!Number.isInteger(source) || !Number.isInteger(target) ||
                            source < 0 || source >= processedNodes.length ||
                            target < 0 || target >= processedNodes.length) {
                            return null;
                        }
                        
                        return {
                            // ForceGraph resolves links by node ID, not by array position.
                            source: processedNodes[source].id,
                            target: processedNodes[target].id,
                            value: link.value || 1,
                            hash: link.hash || "",
                            timestamp: link.timestamp || "",
                            is_selected: link.is_selected || false
                        };
                    })
                    .filter((link) => link !== null); // Remove invalid links
                
                return {
                    nodes: processedNodes,
                    links: processedLinks
                };
            }
        }
        return { nodes: [], links: [] };
    }, [data]);

    if (!graphData.nodes || graphData.nodes.length === 0) {
        return (
            <div className="border rounded-lg h-[400px] bg-slate-900 flex items-center justify-center">
                <p className="text-slate-500">No graph data available</p>
            </div>
        );
    }

    return (
        <div className="border rounded-lg overflow-hidden h-[600px] bg-slate-900">
            <ForceGraph2D
                graphData={graphData}
                nodeLabel={(node) => `${String(node.label)}\n${node.full_address || node.id}`}
                nodeAutoColorBy="group"
                linkDirectionalArrowLength={3.5}
                linkDirectionalArrowRelPos={1}
                nodeVal={(node) => node.is_center ? 10 : (node.is_key ? 7 : 5)}
                linkWidth={(link) => Math.sqrt(typeof link.value === "number" ? link.value : 1) * 2}
            />
        </div>
    );
};

export default GraphViz;
