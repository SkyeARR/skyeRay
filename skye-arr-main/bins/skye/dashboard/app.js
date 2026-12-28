import { h, truncHash, colourFor, copyBtn } from "/assets/dom.js";
import { renderFlat } from "/assets/flat.js";
import { createTunnel } from "/assets/tunnel.js";

const tokenStore = "skye-dashboard-token";
(function takeToken() {
  const m = location.hash.match(/token=([0-9a-f]+)/);
  if (m) {
    sessionStorage.setItem(tokenStore, m[1]);
    history.replaceState(null, "", location.pathname + location.search);
  }
})();
const token = sessionStorage.getItem(tokenStore) || "";
const headers = { Authorization: "Bearer " + token };

const state = {
  snapshot: null,
  events: [],
  cursor: "live",
  selected: null,
  view2d: false,
  reduced: window.matchMedia("(prefers-reduced-motion: reduce)").matches,
  lastEventAt: Date.now(),
  filters: { record: true, git: true, jobs: true, problems: false },
};

const canvas = document.getElementById("tunnel");
const flatHost = document.getElementById("flat-host");
let tunnel = null;
try {
  if (canvas.getContext("webgl") || canvas.getContext("webgl2")) {
    tunnel = createTunnel(canvas);
  } else {
    set2d(true);
  }
} catch (_err) {
  set2d(true);
}
canvas.addEventListener("skye-fallback-2d", () => set2d(true));

function set2d(on) {
  state.view2d = on;
  canvas.hidden = on;
  flatHost.hidden = !on;
  document.getElementById("btn-2d").setAttribute("aria-pressed", String(on));
  draw();
}

function authFetch(path, opt) {
  return fetch(path, Object.assign({ headers }, opt || {}));
}

async function loadSnapshot() {
  const r = await authFetch("/api/v1/snapshot");
  if (!r.ok) return;
  state.snapshot = await r.json();
  draw();
}

function asOfModel() {
  return state.snapshot || {};
}

function draw() {
  const model = asOfModel();
  const rec = (model.record && model.record.state) || "unknown";
  const git = (model.git && model.git.state) || "unknown";
  const gate = (model.gate && model.gate.state) || "unknown";
  setPill("record-pill", "record " + rec, rec);
  setPill("git-pill", "git " + git, git);
  setPill("gate-pill", "gate " + gate, gate);
  setPill("send-pill", "send closed", "refused");
  const jobs = (model.jobs || []).filter((j) => j.type === "job_progress");
  const note = document.getElementById("stage-note");
  note.textContent = jobs.length
    ? "Hash work in progress"
    : "Idle: no hash work in progress";
  renderList(model);
  renderApprovals(model);
  if (state.view2d) renderFlat(flatHost, filterModel(model), select);
  else if (tunnel) {
    tunnel.setReduced(state.reduced);
    tunnel.setModel(filterModel(model));
    const worms = jobs.map((j) => ({
      progress: j.summary && j.summary.bytes_total ? j.summary.bytes_done / j.summary.bytes_total : 0,
      x: 0,
    }));
    tunnel.setWorms(state.reduced ? [] : worms);
  }
}

function filterModel(model) {
  const out = {
    record: { ticks: [] },
    git: { commits: [] },
    jobs: [],
  };
  if (state.filters.record && model.record) out.record = model.record;
  if (state.filters.git && model.git) out.git = model.git;
  if (state.filters.jobs) out.jobs = model.jobs || [];
  if (state.filters.problems) {
    const bad = (t) => t.state && t.state !== "healthy";
    out.record = { ticks: ((out.record && out.record.ticks) || []).filter(bad) };
    out.git = { commits: ((out.git && out.git.commits) || []).filter(bad) };
  }
  return out;
}

function setPill(id, text, kind) {
  const n = document.getElementById(id);
  n.textContent = text;
  n.className = "pill " + kind;
}

function renderList(model) {
  const ul = document.getElementById("chain-list");
  ul.replaceChildren();
  const ticks = ((model.record && model.record.ticks) || []).slice().reverse();
  ticks.forEach((t, i) => {
    const li = h("li", {
      role: "option",
      tabindex: i === 0 ? "0" : "-1",
      "aria-selected": state.selected && state.selected.tick_id === t.tick_id ? "true" : "false",
      onClick: () => select({ lane: "record", item: t }),
    }, [
      "#" + t.tick_id + " " + truncHash(t.entry_hash) + " " + (t.state || "") + " " + (t.label || ""),
    ]);
    ul.appendChild(li);
  });
}

function renderApprovals(model) {
  const host = document.getElementById("approvals");
  host.replaceChildren();
  const rows = (model.approvals && model.approvals.rows) || [];
  for (const row of rows) {
    const box = h("article", {}, [
      h("p", { class: "mono" }, [row.approval_id + " " + row.status]),
      h("p", { class: "mono" }, [row.plan_hash]),
    ]);
    if (row.status === "pending") {
      const input = h("input", { placeholder: "type confirmation including " + String(row.plan_hash).slice(0, 8) });
      box.appendChild(input);
      box.appendChild(h("button", {
        type: "button",
        onClick: () => bind(row.approval_id, input.value),
      }, ["bind text"]));
      box.appendChild(h("p", {}, ["Binding stores the text. It does not sign."]));
    }
    host.appendChild(box);
  }
}

async function bind(id, typed) {
  await authFetch("/api/v1/approvals/bind", {
    method: "POST",
    headers: Object.assign({ "Content-Type": "application/json" }, headers),
    body: JSON.stringify({ approval_id: id, typed_confirmation: typed }),
  });
  loadSnapshot();
}

function select(sel) {
  state.selected = sel.item;
  const body = document.getElementById("inspector-body");
  const item = sel.item;
  const inspector = document.getElementById("inspector");
  inspector.hidden = false;
  body.replaceChildren();
  const hashes = [
    ["entry_hash", item.entry_hash],
    ["prev_hash", item.prev_hash],
    ["recomputed", item.recomputed],
    ["file_sha256", item.file_sha256],
    ["id", item.id],
  ].filter((x) => x[1]);
  for (const [role, value] of hashes) {
    body.appendChild(h("p", { class: "mono" }, [role + " " + value, copyBtn(value)]));
  }
  body.appendChild(h("p", {}, ["state " + (item.state || "") + " label " + (item.label || "")]));
  body.appendChild(h("p", { class: "mono" }, ["source " + (item.source || "")]));
  body.appendChild(h("p", {}, ["formula " + (item.formula || "")]));
  body.appendChild(h("p", {}, [
    "canonical " + String(item.canonical) + " name_ok " + String(item.name_ok) + " hash_ok " + String(item.hash_ok) + " link_ok " + String(item.link_ok),
  ]));
  inspector.querySelector("#inspector-close").focus();
}

function markStale(on) {
  document.getElementById("stale-banner").hidden = !on;
  document.body.classList.toggle("greyscale", on);
}

async function readStream() {
  let since = 0;
  for (;;) {
    try {
      const res = await authFetch("/api/v1/hashstream?since=" + since);
      if (!res.ok || !res.body) throw new Error("stream");
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let cut;
        while ((cut = buf.indexOf("\n\n")) >= 0) {
          const block = buf.slice(0, cut);
          buf = buf.slice(cut + 2);
          const data = block.split("\n").find((l) => l.startsWith("data: "));
          const evline = block.split("\n").find((l) => l.startsWith("event: "));
          const kind = evline ? evline.slice(7).trim() : "hash";
          if (!data) continue;
          const payload = JSON.parse(data.slice(6));
          if (kind === "heartbeat") {
            if (Date.now() - state.lastEventAt > 12000) markStale(true);
            continue;
          }
          state.lastEventAt = Date.now();
          markStale(false);
          if (payload.seq != null) since = payload.seq;
          state.events.push(payload);
          const tl = document.getElementById("timeline");
          tl.max = String(state.events.length);
          if (state.cursor === "live") tl.value = tl.max;
          if (payload.type === "job_done" || payload.type === "chain_link" || payload.type === "head") {
            loadSnapshot();
          }
        }
      }
    } catch (_err) {
      markStale(true);
      await new Promise((r) => setTimeout(r, 1500));
    }
  }
}

document.getElementById("inspector-close").onclick = () => {
  document.getElementById("inspector").hidden = true;
};
document.getElementById("btn-2d").onclick = () => set2d(!state.view2d);
document.getElementById("btn-motion").onclick = () => {
  state.reduced = !state.reduced;
  document.body.classList.toggle("reduced", state.reduced);
  document.getElementById("btn-motion").setAttribute("aria-pressed", String(state.reduced));
  draw();
};
document.getElementById("btn-live").onclick = () => {
  state.cursor = "live";
  draw();
};
document.getElementById("f-record").onchange = (e) => { state.filters.record = e.target.checked; draw(); };
document.getElementById("f-git").onchange = (e) => { state.filters.git = e.target.checked; draw(); };
document.getElementById("f-jobs").onchange = (e) => { state.filters.jobs = e.target.checked; draw(); };
document.getElementById("f-problems").onchange = (e) => { state.filters.problems = e.target.checked; draw(); };
document.getElementById("timeline").oninput = (e) => {
  state.cursor = Number(e.target.value);
};
if (tunnel) {
  canvas.addEventListener("click", (ev) => tunnel.pick(ev, (data) => select(data)));
  canvas.addEventListener("mousemove", (ev) => {
    const tip = document.getElementById("tooltip");
    tunnel.pick(ev, (data, e) => {
      tip.hidden = false;
      tip.style.left = e.offsetX + 12 + "px";
      tip.style.top = e.offsetY + 12 + "px";
      tip.textContent = (data.lane || "") + " " + truncHash(data.hash) + " " + (data.item && data.item.state) + " " + (data.item && data.item.label);
    });
  });
}

document.addEventListener("keydown", (ev) => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k" || ev.key === "/") {
    if (ev.key === "/" && ev.target.tagName === "INPUT") return;
    ev.preventDefault();
    const pal = document.getElementById("palette");
    pal.hidden = false;
    document.getElementById("palette-q").focus();
  }
  if (ev.key === "Escape") {
    document.getElementById("palette").hidden = true;
    document.getElementById("inspector").hidden = true;
  }
  if (ev.key === "2") set2d(!state.view2d);
  if (ev.key === "m") document.getElementById("btn-motion").click();
  if (ev.key === "r" && tunnel) tunnel.reset();
  if (ev.key === "l") document.getElementById("btn-live").click();
  if (ev.key === "Enter" && state.selected) select({ item: state.selected, lane: "record" });
});

document.getElementById("palette-q").addEventListener("input", async (ev) => {
  const q = ev.target.value;
  const list = document.getElementById("palette-list");
  list.replaceChildren();
  if (q.startsWith("?")) {
    const r = await authFetch("/api/v1/query", {
      method: "POST",
      headers: Object.assign({ "Content-Type": "application/json" }, headers),
      body: JSON.stringify({ text: q.slice(1).trim() }),
    });
    const body = await r.json();
    document.getElementById("palette-ast").textContent = body.ast || body.error || "";
    return;
  }
  const ticks = (state.snapshot && state.snapshot.record && state.snapshot.record.ticks) || [];
  const hits = ticks.filter((t) => String(t.entry_hash).startsWith(q) || String(t.tick_id) === q);
  for (const t of hits.slice(0, 12)) {
    list.appendChild(h("li", { role: "option", onClick: () => select({ item: t, lane: "record" }) }, [
      "#" + t.tick_id + " " + truncHash(t.entry_hash),
    ]));
  }
});

loadSnapshot();
readStream();
colourFor("healthy");
