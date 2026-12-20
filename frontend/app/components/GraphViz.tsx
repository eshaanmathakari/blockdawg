"use client";

import dynamic from 'next/dynamic';
import { useEffect, useState } from 'react';
import type { GraphData } from 'react-force-graph-2d';

const ForceGraph2D = dynamic(() => import('react-force-graph-2d'), { ssr: false });

const GraphViz = ({ data }: { data: any }) => {
    const [graphData, setGraphData] = useState<GraphData>({ nodes: [], links: [] });

    useEffect(() => {
        if (data) {
            // Handle new format: { nodes: [], links: [] }
            if (data && typeof data === 'object' && data.nodes && Array.isArray(data.nodes)) {
                // Create a map of node IDs to indices for link resolution
                const nodeIdToIndex: Record<string, number> = {};
                const processedNodes = data.nodes.map((node: any, index: number) => {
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
                    .map((link: any) => {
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
                    .filter((link: any) => link !== null); // Remove invalid links
                
                setGraphData({
                    nodes: processedNodes,
                    links: processedLinks
                });
            } else if (typeof data === 'string') {
                // Fallback: mock data for string input
                setGraphData({
                    nodes: [
                        { id: 'Victim', group: 1, label: 'Victim' },
                        { id: 'Attacker', group: 2, label: 'Attacker' },
                        { id: 'Mixer', group: 3, label: 'Mixer' }
                    ],
                    links: [
                        { source: 'Victim', target: 'Attacker', value: 5 },
                        { source: 'Attacker', target: 'Mixer', value: 4 }
                    ]
                });
            } else {
                setGraphData({ nodes: [], links: [] });
            }
        } else {
            setGraphData({ nodes: [], links: [] });
        }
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
                nodeLabel={(node: any) => `${node.label}\n${node.full_address || node.id}`}
                nodeAutoColorBy="group"
                linkDirectionalArrowLength={3.5}
                linkDirectionalArrowRelPos={1}
                nodeVal={(node: any) => node.is_center ? 10 : (node.is_key ? 7 : 5)}
                linkWidth={(link: any) => Math.sqrt(link.value || 1) * 2}
                onNodeHover={(node: any) => {
                    if (node) {
                        // Could show tooltip here
                    }
                }}
            />
        </div>
    );
};

export default GraphViz;
