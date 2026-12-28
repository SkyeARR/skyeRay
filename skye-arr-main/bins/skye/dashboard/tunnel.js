import * as THREE from "/assets/three.module.js";
import { OrbitControls } from "/assets/OrbitControls.js";
import { EffectComposer } from "/assets/EffectComposer.js";
import { RenderPass } from "/assets/RenderPass.js";
import { UnrealBloomPass } from "/assets/UnrealBloomPass.js";
import { colourFor, truncHash } from "/assets/dom.js";

const RIBS = 32;
const CAP = 64;

export function createTunnel(canvas) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: false });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x07080a);
  const camera = new THREE.PerspectiveCamera(55, 1, 0.1, 200);
  camera.position.set(0, 2.2, 14);
  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  const geo = new THREE.TorusGeometry(0.55, 0.045, 8, 16);
  const mat = new THREE.MeshBasicMaterial({ vertexColors: true });
  const lanes = ["jobs", "record", "git"].map((name, i) => {
    const mesh = new THREE.InstancedMesh(geo, mat, CAP * RIBS);
    mesh.count = 0;
    mesh.position.x = (i - 1) * 3.2;
    scene.add(mesh);
    const nodes = new THREE.Group();
    nodes.position.x = mesh.position.x;
    scene.add(nodes);
    return { name, mesh, nodes, dummy: new THREE.Object3D(), color: new THREE.Color() };
  });
  const worms = [];
  let composer = null;
  let bloom = true;
  let frames = [];
  let reduced = false;
  let visible = true;
  let dirty = true;
  const labels = [];

  function resize() {
    const w = canvas.clientWidth || 1;
    const h = canvas.clientHeight || 1;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    if (composer) composer.setSize(w, h);
    dirty = true;
  }
  resize();
  window.addEventListener("resize", resize);

  try {
    composer = new EffectComposer(renderer);
    composer.addPass(new RenderPass(scene, camera));
    const bloomPass = new UnrealBloomPass(new THREE.Vector2(canvas.clientWidth, canvas.clientHeight), 0.6, 0.4, 0.85);
    composer.addPass(bloomPass);
  } catch (_err) {
    composer = null;
    bloom = false;
  }

  function hexBytes(hex) {
    const s = String(hex || "").replace(/[^0-9a-f]/g, "");
    const out = [];
    for (let i = 0; i < 32; i++) {
      out.push(parseInt(s.slice(i * 2, i * 2 + 2) || "00", 16) || 0);
    }
    return out;
  }

  function setModel(model) {
    const packs = [
      { lane: lanes[0], items: model.jobs || [], hash: (it) => (it.hashes && it.hashes[0] && it.hashes[0].value) || it.job_id },
      { lane: lanes[1], items: (model.record && model.record.ticks) || [], hash: (it) => it.entry_hash },
      { lane: lanes[2], items: (model.git && model.git.commits) || [], hash: (it) => it.id },
    ];
    const m = new THREE.Matrix4();
    const q = new THREE.Quaternion();
    const p = new THREE.Vector3();
    const s = new THREE.Vector3();
    for (const pack of packs) {
      const items = pack.items.slice(-CAP);
      let n = 0;
      pack.lane.nodes.clear();
      items.forEach((item, i) => {
        const bytes = hexBytes(pack.hash(item));
        const z = -i * 0.85;
        for (let r = 0; r < RIBS; r++) {
          const b = bytes[r % 32];
          const radius = 0.45 + (b / 255) * 0.25;
          const twist = (b / 255) * Math.PI;
          p.set(Math.cos(twist) * 0.02, Math.sin(twist) * 0.02, z);
          s.set(radius, radius, 0.2 + (b / 255) * 0.15);
          q.setFromAxisAngle(new THREE.Vector3(0, 0, 1), twist);
          m.compose(p, q, s);
          pack.lane.mesh.setMatrixAt(n, m);
          pack.lane.color.set(colourFor(item.state || "unknown"));
          pack.lane.mesh.setColorAt(n, pack.lane.color);
          n += 1;
        }
        const node = new THREE.Mesh(
          new THREE.IcosahedronGeometry(0.12, 0),
          new THREE.MeshBasicMaterial({
            color: colourFor(item.state || "unknown"),
            wireframe: (item.state || "unknown") === "unknown",
          })
        );
        node.position.z = z;
        node.userData = { item, lane: pack.lane.name, hash: pack.hash(item) };
        pack.lane.nodes.add(node);
      });
      pack.lane.mesh.count = n;
      pack.lane.mesh.instanceMatrix.needsUpdate = true;
      if (pack.lane.mesh.instanceColor) pack.lane.mesh.instanceColor.needsUpdate = true;
    }
    dirty = true;
  }

  function setWorms(list) {
    while (worms.length) {
      const w = worms.pop();
      scene.remove(w.mesh);
    }
    for (const job of list) {
      const mesh = new THREE.Mesh(
        new THREE.SphereGeometry(0.08, 12, 12),
        new THREE.MeshBasicMaterial({ color: 0xb8fff0 })
      );
      scene.add(mesh);
      worms.push({ mesh, job, born: performance.now() });
    }
    dirty = true;
  }

  const ray = new THREE.Raycaster();
  const mouse = new THREE.Vector2();
  function pick(ev, cb) {
    const rect = canvas.getBoundingClientRect();
    mouse.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
    mouse.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
    ray.setFromCamera(mouse, camera);
    const objs = lanes.flatMap((l) => l.nodes.children);
    const hit = ray.intersectObjects(objs, false)[0];
    if (hit) cb(hit.object.userData, ev);
  }

  let last = performance.now();
  function frame(now) {
    if (!visible) {
      requestAnimationFrame(frame);
      return;
    }
    const dt = now - last;
    last = now;
    frames.push(dt);
    if (frames.length > 30) frames.shift();
    const avg = frames.reduce((a, b) => a + b, 0) / frames.length;
    if (bloom && avg > 14) {
      bloom = false;
      composer = null;
    }
    const damping = reduced ? false : true;
    controls.enableDamping = damping;
    const moving = controls.update() || worms.length > 0 || dirty;
    if (worms.length && !reduced) {
      for (const w of worms) {
        const prog = w.job.progress == null ? Math.min(1, (now - w.born) / 2500) : w.job.progress;
        w.mesh.position.z = -prog * 8;
        w.mesh.position.x = w.job.x || 0;
      }
    }
    if (moving || dirty) {
      const t0 = performance.now();
      if (composer && bloom) composer.render();
      else renderer.render(scene, camera);
      dirty = false;
      if (performance.now() - t0 > 10) dirty = false;
    }
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);

  document.addEventListener("visibilitychange", () => {
    visible = document.visibilityState === "visible";
  });
  canvas.addEventListener("webglcontextlost", (ev) => {
    ev.preventDefault();
    canvas.dispatchEvent(new Event("skye-fallback-2d"));
  });

  return {
    setModel,
    setWorms,
    pick,
    reset() {
      camera.position.set(0, 2.2, 14);
      controls.reset();
      dirty = true;
    },
    setReduced(v) {
      reduced = v;
    },
    truncHash,
  };
}
