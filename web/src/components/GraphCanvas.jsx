import React, { useEffect, useRef } from 'react';
import cytoscape from 'cytoscape';

export default function GraphCanvas({ nodes, edges, origin, select }) {
  const container = useRef(null);
  useEffect(() => {
    const tokens = getComputedStyle(container.current);
    const color = (name) => tokens.getPropertyValue('--' + name).trim();
    const graph = cytoscape({
      container: container.current,
      elements: [
        ...nodes.map(({ id, name }) => ({ data: { id, label: name }, classes: id === origin ? 'origin' : '' })),
        ...edges.map(({ source, target, evidence_id, kind }) => ({ data: { id: evidence_id, source, target, kind, label: kind === 'member_of' ? 'member of' : 'permission' } })),
      ],
      style: [
        { selector: 'node', style: {
          label: 'data(label)', 'background-color': color('secondary'), color: color('foreground'),
          'font-size': 12, 'text-wrap': 'ellipsis', 'text-max-width': 110, 'text-margin-y': 5,
        } },
        { selector: '.origin', style: { 'background-color': color('accent') } },
        { selector: 'edge', style: {
          label: 'data(label)', 'font-size': 10, color: color('foreground'),
          'text-background-color': color('surface'), 'text-background-opacity': 1,
          'text-background-padding': 2, 'text-rotation': 'autorotate',
          width: 2, 'line-color': color('positive'), 'target-arrow-color': color('positive'),
          'target-arrow-shape': 'triangle', 'curve-style': 'bezier',
        } },
        { selector: 'edge[kind = "permission"]', style: {
          'line-style': 'dashed', 'line-color': color('accent'), 'target-arrow-color': color('accent'),
        } },
      ],
      layout: { name: 'breadthfirst', directed: true, roots: [origin], padding: 24 },
      minZoom: 0.2,
      maxZoom: 3,
    });
    graph.on('tap', 'node', (event) => select(event.target.id()));
    const observer = new MutationObserver(() => {
      graph.style().selector('node').style({color: color('foreground'), 'background-color': color('secondary')})
        .selector('.origin').style({'background-color': color('accent')})
        .selector('edge').style({color: color('foreground'), 'text-background-color': color('surface'),
          'line-color': color('positive'), 'target-arrow-color': color('positive')})
        .selector('edge[kind = "permission"]').style({'line-color': color('accent'),
          'target-arrow-color': color('accent')}).update();
    });
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    return () => { observer.disconnect(); graph.destroy(); };
  }, [nodes, edges, origin, select]);
  return <div className="graph" ref={container} aria-hidden="true" />;
}
