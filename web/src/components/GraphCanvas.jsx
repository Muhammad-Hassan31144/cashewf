import React, { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';

export default function GraphCanvas({ nodes, edges, origin, select }) {
  const container = useRef(null);
  const instance = useRef(null);
  const [zoom, setZoom] = useState(100);
  function move(event) {
    const direction = { ArrowLeft: [40, 0], ArrowRight: [-40, 0], ArrowUp: [0, 40], ArrowDown: [0, -40] }[event.key];
    if (!direction) return;
    event.preventDefault();
    instance.current.panBy({ x: direction[0], y: direction[1] });
  }
  function scale(factor) {
    const graph = instance.current;
    graph.zoom({ level: graph.zoom() * factor, renderedPosition: { x: graph.width()/2, y: graph.height()/2 } });
  }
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
    instance.current = graph;
    const update = () => setZoom(Math.round(graph.zoom() * 100));
    update();
    graph.on('zoom', update);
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
  return <div role="group" aria-label="Relationship graph controls" onKeyDown={move}>
    <div className="actions">
      <button onClick={() => scale(1.25)}>Zoom in</button>
      <button onClick={() => scale(0.8)}>Zoom out</button>
      <button onClick={() => instance.current.fit(undefined, 24)}>Fit graph</button>
      <output aria-label="Graph zoom">{zoom}%</output>
      <small>Use arrow keys on these controls to pan.</small>
    </div>
    <div className="graph" ref={container} aria-hidden="true" />
  </div>;
}
