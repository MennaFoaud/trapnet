import cytoscape from "cytoscape";
import { useEffect, useRef } from "react";

const style = [
  { selector: "node", style: {
    label: "data(id)", "text-valign": "bottom", "text-margin-y": 8, "font-size": 14, color: "#1c2430",
    width: 48, height: 48, "background-color": "#3568b8", "border-width": 0,
  } },
  { selector: "node[?outside]", style: { shape: "diamond", "background-color": "#b3261e" } },
  { selector: "node[?bait]", style: { shape: "round-rectangle", "background-color": "#d98200" } },
  { selector: "node[?chosen]", style: { "border-width": 4, "border-color": "#1c2430" } },
  { selector: "edge", style: {
    label: "data(step)", width: 2, "line-color": "#66707d", "target-arrow-color": "#66707d",
    "target-arrow-shape": "triangle", "curve-style": "bezier", "font-size": 14, color: "#1c2430",
    "text-background-color": "#fff", "text-background-opacity": 1, "text-background-padding": 4,
  } },
];

export default function AttackMap({ map, machine, onMachine }) {
  const box = useRef(null);
  const graph = useRef(null);

  useEffect(() => {
    const cy = cytoscape({
      container: box.current,
      style,
      elements: [
        ...map.machines.map(m => ({ data: { id: m.name, outside: m.outside, bait: m.bait } })),
        ...map.moves.map(m => ({ data: { id: `move-${m.step}`, source: m.from, target: m.to, step: m.step } })),
      ],
      layout: { name: "breadthfirst", directed: true, direction: "rightward", padding: 40 },
      maxZoom: 1.5,
      userZoomingEnabled: false,
    });
    cy.on("tap", "node", tap => onMachine(tap.target.id()));
    graph.current = cy;
    return () => cy.destroy();
  }, [map, onMachine]);

  useEffect(() => {
    graph.current.nodes().forEach(node => { node.data("chosen", node.id() === machine); });
  }, [map, machine]);

  return <div className="map" ref={box} aria-hidden="true" />;
}
