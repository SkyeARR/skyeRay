export const COLOUR = {
  healthy: "#44a282",
  stale: "#8a8c92",
  refused: "#e5566f",
  quarantined: "#d9a441",
  unknown: "#5d5f66",
};

export function h(tag, attrs, children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "dataset") {
        for (const [dk, dv] of Object.entries(v)) el.dataset[dk] = String(dv);
      } else if (k.startsWith("on") && typeof v === "function") {
        el.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (k === "checked" || k === "hidden" || k === "disabled") {
        el[k] = !!v;
      } else {
        el.setAttribute(k, String(v));
      }
    }
  }
  for (const child of children || []) {
    if (child == null) continue;
    if (typeof child === "string" || typeof child === "number") {
      el.appendChild(document.createTextNode(String(child)));
    } else {
      el.appendChild(child);
    }
  }
  return el;
}

export function truncHash(value) {
  const s = String(value || "");
  if (s.length < 16) return s;
  return s.slice(0, 8) + "…" + s.slice(-4);
}

export function colourFor(state) {
  return COLOUR[state] || COLOUR.unknown;
}

export function copyBtn(value) {
  return h("button", {
    type: "button",
    onClick: () => navigator.clipboard.writeText(value),
  }, ["copy"]);
}
