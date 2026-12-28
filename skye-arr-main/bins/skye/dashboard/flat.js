import { colourFor, truncHash, h } from "/assets/dom.js";

export function renderFlat(host, model, onSelect) {
  host.replaceChildren();
  const w = Math.max(640, host.clientWidth || 640);
  const hgt = Math.max(240, host.clientHeight || 240);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${hgt}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "2D hash chain");
  const lanes = [
    { key: "jobs", x: w * 0.18, items: model.jobs || [] },
    { key: "record", x: w * 0.5, items: (model.record && model.record.ticks) || [] },
    { key: "git", x: w * 0.82, items: (model.git && model.git.commits) || [] },
  ];
  for (const lane of lanes) {
    lane.items.forEach((item, i) => {
      const y = 24 + i * 28;
      const id = item.tick_id != null ? "tick-" + item.tick_id : item.id || item.job_id || ("n" + i);
      const hash = item.entry_hash || item.id || "";
      const state = item.state || "unknown";
      const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
      const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      c.setAttribute("cx", String(lane.x));
      c.setAttribute("cy", String(y));
      c.setAttribute("r", "8");
      c.setAttribute("fill", state === "unknown" ? "none" : colourFor(state));
      c.setAttribute("stroke", colourFor(state));
      c.setAttribute("tabindex", "0");
      c.setAttribute("aria-label", `${lane.key} ${id} ${truncHash(hash)} ${state} ${item.label || ""}`);
      c.addEventListener("click", () => onSelect({ lane: lane.key, item }));
      c.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") onSelect({ lane: lane.key, item });
      });
      g.appendChild(c);
      if (i > 0) {
        const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
        line.setAttribute("x1", String(lane.x));
        line.setAttribute("y1", String(y - 28));
        line.setAttribute("x2", String(lane.x));
        line.setAttribute("y2", String(y - 8));
        const broken = item.link_ok === false;
        line.setAttribute("stroke", broken ? colourFor("refused") : colourFor(state));
        if (broken) line.setAttribute("stroke-dasharray", "4 3");
        svg.appendChild(line);
      }
      svg.appendChild(g);
    });
  }
  host.appendChild(svg);
  const _ = h;
}
