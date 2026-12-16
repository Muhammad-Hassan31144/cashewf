import React, { useEffect, useRef } from 'react';
import cytoscape from 'cytoscape';

export default function GraphCanvas({ nodes, edges, origin, select }) {
  const container = useRef(null);
  useEffect(() => {
    const graph = cytoscape({
      container: container.current,
      elements: [
        ...nodes.map(({ id, name }) => ({ data: { id, label: name }, classes: id === origin ? 'origin' : '' })),
        ...edges.map(({ source, target, evidence_id, kind }) => ({ data: { id: evidence_id, source, target, kind } })),
      ],
      style: [
        { selector: 'node', style: {
          label: 'data(label)', 'background-color': '#94a3b8', color: '#e2e8f0',
          'font-size': 12, 'text-wrap': 'ellipsis', 'text-max-width': 110, 'text-margin-y': 5,
        } },
        { selector: '.origin', style: { 'background-color': '#d4a373' } },
        { selector: 'edge', style: {
          width: 2, 'line-color': '#5eead4', 'target-arrow-color': '#5eead4',
          'target-arrow-shape': 'triangle', 'curve-style': 'bezier',
        } },
        { selector: 'edge[kind = "permission"]', style: {
          'line-style': 'dashed', 'line-color': '#d4a373', 'target-arrow-color': '#d4a373',
        } },
      ],
      layout: { name: 'breadthfirst', directed: true, roots: [origin], padding: 24 },
      minZoom: 0.2,
      maxZoom: 3,
    });
    graph.on('tap', 'node', (event) => select(event.target.id()));
    return () => graph.destroy();
  }, [nodes, edges, origin, select]);
  return <div className="graph" ref={container} aria-hidden="true" />;
}
