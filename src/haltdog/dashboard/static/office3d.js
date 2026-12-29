/* The agent office in 3D: every machine a room, every agent a small robot at its desk, doing what it is really doing.
   Drawn with three.js (vendor/three.min.js) from simple shapes made here: no pictures, no downloads, works offline.
   The page (app.js) hands over what GET /api/v1/office says; nothing in here talks to the network.

     const o = HDOffice3D.create(stage, { onAgent(id), onRoom(key) });
     o.update(data);  o.doing(event);  o.select(id);  o.zoom(1.2);  o.reset();  o.dispose();                      */
(() => {
  "use strict";
  const TAU = Math.PI * 2, { sin, cos, abs, min, max, round, ceil, PI } = Math;
  const clamp = (v, a, b) => max(a, min(b, v)), mix = (a, b, t) => a + (b - a) * t;

  // ------------------------------------------------------------------ what is drawn for each state
  // The office's statuses, plus what a working agent is doing. A pose, a face, a screen and a mark over the head.
  const LOOK = {
    typing: { pose: "type", face: "open" },
    looking: { pose: "look", face: "open" },
    thinking: { pose: "think", face: "open", mark: "dots" },
    answered: { pose: "rest", face: "happy" },
    waiting: { pose: "raise", face: "happy", mark: "wave" },
    paused: { pose: "rest", face: "flat" },
    looping: { pose: "walk", face: "dizzy" },
    stuck: { pose: "scratch", face: "open", mark: "ask" },
    check: { pose: "show", face: "open" },
    unseen: { pose: "rest", face: "open", mark: "ask" },
    outside: { pose: "rest", face: "flat" },
    idle: { pose: "sleep", face: "asleep", mark: "zzz" },
  };
  const SCREEN = { editing: "code", planning: "code", reading: "doc", testing: "test", running: "shell", waiting: "shell", tool: "shell", searching: "web",
    browsing: "web", messaging: "chat", delegating: "chat", thinking: "think", answered: "done", stopped: "stopped", failed: "warn" };
  const LOOKING = new Set(["reading", "searching", "browsing", "waiting"]);
  const DOT = { waiting: "blue", paused: "red", looping: "orange", check: "orange", stuck: "orange", working: "green", unseen: "orange", outside: "grey", idle: "grey" };
  const SHORT = { waiting: "Needs you", paused: "Paused", looping: "Looping", check: "Check its work", stuck: "No progress", working: "Working", unseen: "Open, nothing seen", outside: "Not protected", idle: "Idle" };
  const ROOM = { off: "Not connected", own: "Has its own Haltdog", silent: "No report", quiet: "No report", none: "No agents" };
  const MAX_DESKS = 48;

  const lookOf = (a) => {
    if (a.status !== "working") return a.status in LOOK ? a.status : "idle";
    const k = a.doing && a.doing.kind;
    return k === "thinking" ? "thinking" : k === "answered" ? "answered" : LOOKING.has(k) ? "looking" : "typing";
  };
  const screenOf = (a) => a.status === "working" ? SCREEN[a.doing && a.doing.kind] || "code"
    : { waiting: "ask", paused: "paused", looping: "loop", stuck: "graph", check: "done" }[a.status] || "off";
  const since = (t) => { const s = (Date.now() - t) / 1000; return !t || s < 45 ? "" : s < 3600 ? round(s / 60) + " min" : s < 86400 ? round(s / 3600) + " h" : round(s / 86400) + " d"; };
  const tr = (s) => (window.HDI18n ? window.HDI18n.t(s) : s); // the screens and signs are drawn, not page text
  const briefOf = (a) => a.status === "working" ? (a.doing && a.doing.text) || "Working"
    : a.status === "outside" && a.connect ? "Not connected" : a.status === "idle" ? ["Idle", since(a.last_ms)].filter(Boolean).join(" · ") : SHORT[a.status] || "";

  // ------------------------------------------------------------------ colours
  const HUES = [0x9f8ae0, 0x7cc9a2, 0xf5cf5e, 0x6fa3f0, 0xf09a78, 0x5fc4bf, 0x93bfe8, 0xc79ddb, 0xa8cc74, 0xe893ac];
  const C = { wall: 0xf7f0ea, trim: 0xfffdf9, base: 0xf6eee8, wood: 0xefc99f, top: 0xfadcb8, oak: 0xd6a97e, cream: 0xf8efe3, iron: 0x566274, dark: 0x3a4250,
    white: 0xfbfcff, visor: 0x132033, rim: 0x3c4a60, eye: 0xaef3ff, red: 0xff4d4f, soil: 0x7f5d45 };
  const PLANKS = [0xf3d6b4, 0xefcfaa, 0xf5dab9, 0xf0d1ad];
  const LEAVES = [0x6fa35c, 0x4f9468, 0x93b85a, 0x44805e, 0x84ab54];
  const BOOKS = [0x7a9ba1, 0xf0cc8c, 0xe2a088, 0x7886a0, 0xb2c6c1, 0xf0e8cc];
  const hash = (s) => { let h = 7; for (const c of String(s)) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };

  let T = null;  // three.js, looked up when an office is made

  // ------------------------------------------------------------------ building: many small shapes into one mesh
  const shapes = new Map();
  const shape = (key, make) => {
    let g = shapes.get(key);
    if (!g) { g = make(); if (g.index) g = g.toNonIndexed(); g.deleteAttribute("uv"); shapes.set(key, g); }
    return g;
  };
  class Build {
    constructor(plain = false) { this.parts = []; this.glow = []; this.plain = plain; this.at = [new T.Matrix4()]; }
    // everything added inside fn is placed relative to (x, y, z), turned by ry, rx, rz
    group(x, y, z, fn, ry = 0, rx = 0, rz = 0) {
      const m = new T.Matrix4().compose(new T.Vector3(x, y, z), new T.Quaternion().setFromEuler(new T.Euler(rx, ry, rz, "YXZ")), new T.Vector3(1, 1, 1));
      this.at.push(this.at[this.at.length - 1].clone().multiply(m)); fn(); this.at.pop();
    }
    add(geo, m, color, glow) {
      const g = geo.clone().applyMatrix4(this.at[this.at.length - 1].clone().multiply(m)), n = g.attributes.position.count, c = new T.Color(color), a = new Float32Array(n * 3);
      for (let i = 0; i < n; i++) { a[i * 3] = c.r; a[i * 3 + 1] = c.g; a[i * 3 + 2] = c.b; }
      g.setAttribute("color", new T.BufferAttribute(a, 3));
      (glow ? this.glow : this.parts).push(g);
    }
    put(geo, x, y, z, color, o = {}) {
      this.add(geo, new T.Matrix4().compose(new T.Vector3(x, y, z), o.q || new T.Quaternion().setFromEuler(new T.Euler(o.rx || 0, o.ry || 0, o.rz || 0, "YXZ")), o.s || new T.Vector3(1, 1, 1)), color, o.glow);
    }
    box(x, y, z, w, h, d, r, color, o = {}) {
      r = min(r, w * .49, h * .49, d * .49);
      const seg = r > 15 ? (this.plain ? 4 : 8) : r > 9 ? (this.plain ? 3 : 5) : r > 2.5 ? (this.plain ? 1 : 3) : 1;
      this.put(r < .4 ? shape(`B${w},${h},${d}`, () => new T.BoxGeometry(w, h, d)) : shape(`b${w},${h},${d},${r},${seg}`, () => new T.RoundedBoxGeometry(w, h, d, seg, r)), x, y, z, color, o);
    }
    ball(x, y, z, w, h, d, color, o = {}) {
      const n = max(w, h, d) > 18 ? (this.plain ? 14 : 24) : this.plain ? 7 : 12;
      this.put(shape("s" + n, () => new T.SphereGeometry(1, n, round(n * .7))), x, y, z, color, { ...o, s: new T.Vector3(w, h, d) });
    }
    rod(x, y, z, r, h, color, o = {}) {
      const n = r > 8 ? 24 : 10, rt = o.rt === undefined ? r : o.rt;
      this.put(shape(`c${r},${rt},${h},${n}`, () => new T.CylinderGeometry(rt, r, h, n)), x, y, z, color, o);
    }
    limb(a, b, r, color, o = {}) {
      const p = new T.Vector3(...a), v = new T.Vector3(...b).sub(p), len = v.length();
      const g = shape(`l${r},${round(len * 4)}`, () => new T.CapsuleGeometry(r, len, 4, r > 4 ? 14 : 7));
      this.put(g, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2, (a[2] + b[2]) / 2, color, { ...o, q: new T.Quaternion().setFromUnitVectors(new T.Vector3(0, 1, 0), v.normalize()) });
    }
    path(pts, r, color, o) { for (let i = 1; i < pts.length; i++) this.limb(pts[i - 1], pts[i], r, color, o); }
    geometry(which = "parts") {
      const list = this[which];
      if (!list.length) return null;
      const g = T.mergeGeometries(list, false);
      list.forEach((x) => x.dispose());
      return g;
    }
  }

  // ------------------------------------------------------------------ furniture
  function plant(b, x, y, z, s, n = 11) {
    const r = 15 * s;
    b.rod(x, y + r * .8, z, r * .8, r * 1.6, C.cream, { rt: r }); b.rod(x, y + r * 1.62, z, r * .9, r * .06, C.soil);
    for (let j = 0; j < n; j++) {
      const a = j * 2.4, out = r * (.45 + j * .1), up = r * (3.5 - j * .13), tx = x + cos(a) * out, tz = z + sin(a) * out, ty = y + up;
      b.limb([x, y + r * 1.55, z], [tx, ty, tz], s, 0x7a9156);
      b.ball(tx, ty, tz, r * .42, r * (.8 + (j % 3) * .1), r * .13, LEAVES[j % 5], { ry: -a + PI / 2, rx: .45 + j * .07 });
    }
  }
  function trailing(b, x, y, z, s) {
    b.rod(x, y + 9 * s, z, 9 * s, 17 * s, C.cream, { rt: 11 * s });
    for (let i = 0; i < 9; i++) {
      const a = i * .72, dx = cos(a) * 15 * s, dz = 4 + abs(sin(a)) * 12 * s, drop = (i % 3) * 13 + 4;
      for (let k = 0; k < 4; k++) b.ball(x + dx * (1 + k * .14), y + 24 * s - k * drop * .5 * s, z + dz, 5.4 * s, 6.6 * s, 2 * s, LEAVES[(i + k) % 5], { rz: a, rx: .4 });
    }
  }
  function books(b, x, y, z, n, turned) {
    for (let j = 0; j < n; j++) {
      const h = 21 + (j * 7 + 13) % 12;
      if (turned) b.box(x, y + h / 2, z + j * 7.4, 15, h, 6.6, .8, BOOKS[j % 6]); else b.box(x + j * 7.4, y + h / 2, z, 6.6, h, 15, .8, BOOKS[j % 6]);
    }
  }
  function lampAndDesk(b, x, z, seed) {
    b.group(x, 0, z, () => {
      for (const j of [-1, 1]) b.box(j * 70, 27, -28, 9, 54, 54, 3, C.oak);
      b.box(0, 44, -50, 134, 16, 6, 2, C.oak);
      b.box(0, 56, -28, 166, 9, 72, 4, C.wood); b.box(0, 60.2, -28, 165, 2.6, 71, 1.2, C.top);
      b.group(-6, 62.6, 0, () => {  // keyboard
        b.box(0, 0, 0, 42, 2.6, 14, 1.2, 0xd6dbe2);
        for (let j = -1; j <= 1; j++) b.box(0, 1.5, j * 4, 38, .9, 3, .4, C.white);
      }, -.12);
      b.ball(25, 63, -4, 3.6, 2, 5.6, C.white);
      b.rod(73, 62.5, -38, 9, 2.6, C.cream); b.limb([73, 63, -38], [75, 100, -40], 1.5, C.iron); b.limb([75, 100, -40], [66, 124, -36], 1.5, C.iron);
      b.put(shape("shade", () => new T.CylinderGeometry(4.5, 12, 13, 22)), 61, 121, -33, 0xf3e2c8, { rz: -.55 });
      if (seed % 2) { b.rod(-62, 68, -24, 5.4, 12, C.white, { rt: 6.4 }); b.rod(-62, 74, -24, 5.4, .6, 0x775138); b.put(shape("ear", () => new T.TorusGeometry(3.6, 1.2, 6, 14)), -69, 68.5, -24, C.white); }
      else if (seed % 3 === 0) for (let i = 0; i < 3; i++) b.box(-60, 64 + i * 4.4, -34, 30 - i * 2, 4, 21, 1, BOOKS[(seed + i * 2) % 6], { ry: i * .14 });
    });
  }
  // the monitor stands on the desk and faces whoever looks into the office; its picture is a separate plane
  const MON = { x: 27, y: 97, z: -38, ry: -.2, rx: -.12, w: 72, h: 47 };
  function monitor(b, x, z) {
    b.group(x + MON.x, MON.y, z + MON.z, () => {
      b.box(0, -34, -2, 32, 3, 17, 1.4, C.iron); b.box(0, -26, -4, 8, 18, 4, 1.6, C.iron); b.box(0, 0, -1, MON.w + 7, MON.h + 7, 6, 3, C.dark);
    }, MON.ry, MON.rx);
  }
  function chairShape() {
    const b = new Build();
    b.rod(0, 20, 0, 3.6, 26, C.iron);
    for (let j = 0; j < 5; j++) { const a = j * TAU / 5; b.limb([0, 8, 0], [sin(a) * 23, 6, cos(a) * 23], 2.2, C.dark); b.ball(sin(a) * 24, 3.6, cos(a) * 24, 3.8, 3.8, 3.8, 0x2f3642); }
    b.box(0, 36, 0, 50, 11, 46, 5, 0xefe2d2); b.box(0, 62, -24, 48, 42, 10, 5, 0xefe2d2, { rx: -.14 }); b.box(0, 43, -23, 9, 18, 5, 2, 0xcbb59f);
    return b.geometry();
  }

  // ------------------------------------------------------------------ a room
  // depth: rows of desks, one behind the other; width: desks side by side
  const CELL = { w: 184, d: 276, back: 96, front: 158, side: 40 };
  function room(b, k, cx, cz, w, d, night) {
    const e = w / 2, zb = cz - d / 2, wall = C.wall;
    b.put(shape(`f${w},${d}`, () => {
      const s = new T.Shape(), x = w / 2 - 8, y = d / 2 - 8, q = 30;
      s.moveTo(-x, y); s.lineTo(x, y); s.lineTo(x, -y + q); s.quadraticCurveTo(x, -y, x - q, -y); s.lineTo(-x + q, -y); s.quadraticCurveTo(-x, -y, -x, -y + q); s.closePath();
      return new T.ExtrudeGeometry(s, { depth: 22, bevelEnabled: true, bevelThickness: 8, bevelSize: 8, bevelSegments: 5, curveSegments: 10 }).rotateX(-PI / 2);
    }), cx, -32, cz, C.base);
    for (let j = 0, n = round(d / 34), s = (d - 26) / n; j < n; j++) {
      const z = zb + 13 + s * (j + .5);
      b.box(cx, -.4, z, w - 30 - (j === n - 1 ? 34 : 0), 2, s - .7, .5, PLANKS[j % 4]);
      const cut = (j * 173) % max(60, w - 90) - e + 45; b.box(cx + cut, .7, z, .8, .3, s - 1, 0, 0xdfb78f);
    }
    b.box(cx, 81, zb + 8, w, 202, 18, 8.5, wall); b.box(cx, 5, zb + 18, w - 36, 9, 6, 2, C.trim);
    // side walls: full height at the back, sweeping down to a low rim, so nobody is hidden
    const side = shape(`w${d}`, () => {
      const s = new T.Shape(), hi = 176, lo = 20, run = min(d * .42, 260);
      s.moveTo(0, -14); s.lineTo(0, hi - 10); s.quadraticCurveTo(0, hi, 10, hi); s.lineTo(54, hi);
      s.bezierCurveTo(run * .62, hi, run * .55, lo + 18, run, lo + 4); s.bezierCurveTo(run + 26, lo, run + 40, lo, run + 60, lo);
      s.lineTo(d - 52, lo); s.quadraticCurveTo(d - 34, lo, d - 34, lo - 14); s.lineTo(d - 34, -14); s.lineTo(0, -14); s.closePath();
      return new T.ExtrudeGeometry(s, { depth: 7, bevelEnabled: true, bevelThickness: 6, bevelSize: 6, bevelSegments: 6, curveSegments: 18 });
    });
    for (const j of [-1, 1]) b.put(side, cx + j * (e - 9.5) + 3.5, 0, zb + 6, wall, { ry: -PI / 2 });
    // window, sign board, picture, shelves, plants, rug
    const ww = clamp(w * .5, 110, 300);
    const frame = (x, y, pw, ph) => b.box(x, y, zb + 19, pw, ph, 7, 2, C.trim);
    frame(cx, 124, ww + 12, 6); frame(cx, 34, ww + 24, 7); frame(cx, 81, ww, 4);
    for (let i = 0, n = ww > 200 ? 4 : 3; i <= n; i++) frame(cx - ww / 2 + i * ww / n, 80, i % n ? 4 : 6, 92);
    b.box(cx, 152, zb + 22, signWidth(w), 35, 10, 4.8, night ? 0x4a5468 : 0xf2c590);
    const px = cx + min(e - 40, ww / 2 + (e - ww / 2) / 2 + 3);
    if (e - ww / 2 > 56) { b.box(px, 92, zb + 19, 42, 52, 5, 1.6, C.oak); b.box(px, 92, zb + 21.5, 34, 44, 3, .6, 0xfff3df); b.ball(px + 5, 98, zb + 23, 6, 6, .8, 0xf3a76c); b.box(px, 81, zb + 23, 30, 14, 1, .4, [0x86a878, 0x869fb0, 0xe5b584][k % 3]); }
    const sx = cx - e + 25;
    for (const [y, len] of [[58, 78], [98, 66]]) { b.box(sx, y, zb + 74, 23, 4, len, 1.6, C.wood); books(b, sx, y + 2, zb + 74 - len / 2 + 6, floorOf(len / 8.6), true); }
    trailing(b, sx + 2, 136, zb + 58, 1); b.box(sx, 134, zb + 62, 23, 4, 44, 1.6, C.wood);
    plant(b, cx + e - 36, 0, zb + 44, 1.02);
    if (w > 330) plant(b, cx - e + 37, 0, cz + d / 2 - 44, 1.12);
    plant(b, cx + e - 38, 0, cz + d / 2 - 42, w > 330 ? .8 : 1.02);
    const rw = min(w * .46, 230); b.box(cx, 1.2, cz + d / 2 - 46, rw, 1.8, 50, .8, 0xf3e6d0);
    for (const j of [-1, 1]) b.box(cx + j * (rw / 2 - 9), 2.2, cz + d / 2 - 46, 2.4, .6, 47, .2, 0xdcc19c);
    return { ww };
  }
  const floorOf = Math.floor;
  const signWidth = (w) => clamp(w * .46, 128, 210);

  // ------------------------------------------------------------------ the robots
  // a rounded shape between a ball and a box: the glass of the face
  const oval = () => shape("oval", () => {
    const g = new T.SphereGeometry(1, 40, 28), p = g.attributes.position, n = g.attributes.normal, f = (v) => Math.sign(v) * abs(v) ** .72;
    for (let i = 0; i < p.count; i++) {
      const x = p.getX(i), y = p.getY(i), z = p.getZ(i), nx = Math.sign(x) * abs(x) ** 1.28, ny = Math.sign(y) * abs(y) ** 1.28, nz = Math.sign(z) * abs(z) ** 1.28, l = Math.hypot(nx, ny, nz);
      const k = 1 / (abs(f(x)) ** 2.78 + abs(f(y)) ** 2.78 + abs(f(z)) ** 2.78) ** .36;
      p.setXYZ(i, f(x) * k, f(y) * k, f(z) * k); n.setXYZ(i, nx / l, ny / l, nz / l);
    }
    return g;
  });
  const bodies = new Map();
  function robotShapes(hue, plain) {
    const id = hue * 2 + (plain ? 1 : 0);
    if (bodies.has(id)) return bodies.get(id);
    const part = (fn) => { const b = new Build(plain); fn(b); return b.geometry(); };
    const pale = new T.Color(hue).lerp(new T.Color(0xffffff), .45).getHex();
    const set = {
      body: part((b) => { b.box(0, -2, 0, 45, 46, 38, 18, hue); b.rod(0, 21, 0, 11, 8, C.rim); b.ball(0, -4, 17.4, 7, 5, 2.4, pale); }),
      head: part((b) => {
        b.box(0, 0, 0, 72, 60, 58, 28.5, hue); b.put(oval(), 0, -.5, 9, C.rim, { s: new T.Vector3(31, 23.4, 24.6) }); b.put(oval(), 0, -.5, 10.4, C.visor, { s: new T.Vector3(29.4, 21.8, 24.8) });
        for (const j of [-1, 1]) { b.ball(j * 34, -1, 0, 4.6, 9.5, 9.5, hue); b.ball(j * 37.4, -1, 0, 2, 5.4, 5.4, pale); }
      }),
      upper: part((b) => { b.ball(0, 0, 0, 8.4, 8.4, 8.4, hue); b.limb([0, 0, 0], [0, -15, 0], 7.2, hue); }),
      fore: part((b) => { b.limb([0, 0, 0], [0, -14, 0], 6.8, hue); b.ball(0, -18, 0, 8.6, 9.2, 8.4, hue); }),
      sit: part((b) => { b.limb([0, 0, 0], [0, -1, 17], 8.4, hue); b.limb([0, -2, 18], [0, -18, 20], 7.6, hue); b.box(0, -27, 24, 17, 11, 25, 5.4, hue); }),
      stand: part((b) => { b.limb([0, 0, 0], [0, -22, 0], 8.2, hue); b.box(0, -31, 3.5, 18, 12, 26, 5.8, hue); }),
    };
    bodies.set(id, set);
    return set;
  }
  function faces() {
    const mk = (fn) => { const b = new Build(); fn(b); return b.geometry("glow"); }, g = { glow: true };
    const arc = (b, x, up) => b.path([-2, -1, 0, 1, 2].map((i) => [x + i * 3, up * (3 - i * i * 1.3), -abs(i) * .5]), 1.55, C.eye, g);
    return {
      open: mk((b) => { for (const j of [-1, 1]) b.ball(j * 11.5, 0, 0, 3.7, 6.6, 1.5, C.eye, g); }),
      happy: mk((b) => { arc(b, -11.5, 1); arc(b, 11.5, 1); }),
      asleep: mk((b) => { arc(b, -11.5, -1); arc(b, 11.5, -1); }),
      flat: mk((b) => { for (const j of [-1, 1]) b.box(j * 11.5, 0, 0, 9, 3, 1.4, 1.2, 0x9db9d6, g); }),
      dizzy: mk((b) => { for (const j of [-1, 1]) b.path(Array.from({ length: 16 }, (_, i) => { const r = .8 + i * .48; return [j * 12.5 + r * cos(i * .72), r * sin(i * .72), 0]; }), .85, 0xfff1d2, g); }),
    };
  }
  // where the robot is and how it holds itself. sh/el: shoulder and elbow turns [x, z] of its right (0) and left (1) arm
  const POSES = {
    type: { x: -32, z: 26, yaw: 2.2, y: 66, lean: .1, head: [.02, -1.5, 0], sh: [[-.78, -.12], [-.78, .12]], el: [[-.82, 0], [-.82, 0]], sit: 1 },
    look: { x: -32, z: 28, yaw: 2.1, y: 66, lean: .16, head: [-.02, -1.35, .05], sh: [[-.5, -.1], [-.86, .3]], el: [[-1.0, 0], [-.7, 0]], sit: 1 },
    think: { x: -34, z: 34, yaw: 1.0, y: 65, lean: -.2, head: [-.2, -.6, .1], sh: [[-.35, -.1], [-.95, .1]], el: [[-1.1, 0], [-1.75, 0]], sit: 1 },
    rest: { x: -34, z: 34, yaw: .45, y: 65, lean: 0, head: [.04, -.2, 0], sh: [[-.42, -.12], [-.42, .12]], el: [[-.85, .2], [-.85, -.2]], sit: 1 },
    raise: { x: -22, z: 66, yaw: .05, y: 66, lean: 0, head: [-.1, .05, .1], sh: [[-.1, -.28], [-.15, 2.05]], el: [[-.25, 0], [0, .72]], sit: 0 },
    walk: { x: -24, z: 60, yaw: 0, y: 64, lean: .08, head: [.06, 0, -.14], sh: [[0, -.2], [0, .2]], el: [[-.5, 0], [-.5, 0]], sit: 0 },
    scratch: { x: -34, z: 34, yaw: .5, y: 65, lean: .03, head: [.05, -.2, .2], sh: [[-.15, -2.2], [-.5, .12]], el: [[0, -1.35], [-.9, 0]], sit: 1 },
    show: { x: -34, z: 34, yaw: .3, y: 65, lean: 0, head: [.02, -.1, -.08], sh: [[-.7, -.05], [-1.02, .1]], el: [[-1.15, .25], [-.75, -.1]], sit: 1 },
    sleep: { x: -30, z: 24, yaw: 2.05, y: 61, lean: .52, head: [.42, -1.05, -.38], sh: [[-1.0, -.2], [-1.0, .2]], el: [[-.55, .3], [-.55, -.3]], sit: 1 },
  };
  const flat = (p) => [p.x, p.z, p.yaw, p.y, p.lean, ...p.head, ...p.sh[0], ...p.sh[1], ...p.el[0], ...p.el[1]];

  // ------------------------------------------------------------------ screens: what the agent is looking at
  function drawScreen(c, W, H, kind, text, t) {
    const line = (x, y, w, h, f) => { c.fillStyle = f; c.beginPath(); c.roundRect(x, y, w, h, h / 2); c.fill(); };
    const say = (s, x, y, size, f, font = "600", w = W - x - 12) => { c.fillStyle = f; c.font = `${font} ${size}px ${font[0] === "m" ? "" : ""}-apple-system, "Segoe UI", Roboto, sans-serif`.replace("mono", "500"); fit(c, s, x, y, w); };
    const mono = (s, x, y, size, f) => { c.fillStyle = f; c.font = `500 ${size}px ui-monospace, Menlo, Consolas, monospace`; fit(c, s, x, y, W - x - 10); };
    const warn = (x, y, r) => {
      c.fillStyle = "#FFB21A"; c.strokeStyle = "#FFB21A"; c.lineJoin = "round"; c.lineWidth = r * .36;
      c.beginPath(); c.moveTo(x, y - r); c.lineTo(x + r, y + r * .76); c.lineTo(x - r, y + r * .76); c.closePath(); c.fill(); c.stroke();
      line(x - r * .11, y - r * .5, r * .22, r * .72, "#26303f"); line(x - r * .12, y + r * .42, r * .24, r * .24, "#26303f");
    };
    const tail = (text || "").replace(/^(Editing|Reading|Running tests:|Checking:|Running|Searching for|Using) /, "");
    const step = floorOf(t * 3);
    const light = ["doc", "web", "chat", "done", "ask"].includes(kind);
    c.fillStyle = kind === "off" ? "#1d2430" : light ? "#F7FAFF" : "#172131"; c.fillRect(0, 0, W, H);
    if (kind === "off") return;
    if (kind === "paused" || kind === "stopped") {
      if (kind === "paused") { c.fillStyle = "#2a1c26"; c.fillRect(0, 0, W, H); for (const x of [-34, 10]) line(W / 2 + x, H / 2 - 42, 24, 84, "#FF453A"); }
      else { warn(W / 2, H / 2 - 14, 30); say("Step stopped", W / 2 - 58, H - 24, 19, "#FFD9A0"); }
    } else if (kind === "code") {
      const pal = ["#6FE3CF", "#BFE6FA", "#D9A5F7", "#F7B860", "#8FB4FF"];
      say(tail || "Working", 14, 26, 16, "#8FA4BF");
      for (let i = 0; i < 9; i++) {
        const n = i + floorOf(step / 4), ind = (n * 7 % 4) * 16, a = 34 + n * 37 % 70, b = 18 + n * 53 % 60, y = 42 + i * 14.4, last = i === 8, grow = last ? (step % 4 + 1) / 4 : 1;
        line(14 + ind, y, a * grow, 7, pal[n % 5]); if (!last) line(22 + ind + a, y, b, 7, pal[(n + 2) % 5]);
      }
    } else if (kind === "shell" || kind === "test" || kind === "loop" || kind === "warn") {
      mono("$ " + (tail || "…"), 14, 28, 17, "#E7EEF9");
      const n = kind === "loop" ? 6 : 1 + step % 8;
      for (let i = 0; i < min(n, 7); i++) {
        const y = 46 + i * 16;
        if (kind === "test") { line(16, y, 8, 8, i < n - 1 ? "#4CD17A" : "#5B6E88"); line(32, y, 70 + i * 37 % 90, 8, "#8296B2"); }
        else line(16, y, 70 + i * 47 % 120, 8, kind === "loop" && i % 2 ? "#F2A65A" : "#6D819D");
      }
      if (kind === "loop" || kind === "warn") warn(W - 62, H - 58, 30);
    } else if (kind === "graph") {
      c.strokeStyle = "#8FC7FF"; c.lineWidth = 5; c.lineCap = c.lineJoin = "round"; c.beginPath();
      for (let i = 0; i <= 14; i++) { const x = 16 + i * (W - 32) / 14, y = 50 + sin(i * 1.3 + step * .1) * 15 + (i % 3) * 4; if (i) c.lineTo(x, y); else c.moveTo(x, y); }
      c.stroke(); for (let i = 0; i < 4; i++) line(18, 98 + i * 16, 90 + i * 29 % 50, 7, "#64789A");
      warn(W - 62, H - 52, 28);
    } else if (kind === "think") {
      for (let i = 0; i < 3; i++) { c.globalAlpha = .3 + .7 * max(0, sin(t * 4 - i * .9)); line(W / 2 - 46 + i * 36, H / 2 - 10, 20, 20, "#A9D8FF"); } c.globalAlpha = 1;
    } else if (kind === "web") {
      c.fillStyle = "#E3EBF6"; c.fillRect(0, 0, W, 40); c.fillStyle = "#fff"; c.beginPath(); c.roundRect(12, 8, W - 60, 24, 12); c.fill();
      say(tail || "Search", 24, 26, 15, "#33445c", "500", W - 90); line(W - 40, 8, 28, 24, "#3F8CFF");
      for (let i = 0; i < 4; i++) { const y = 54 + i * 30; line(16, y, 90 + i * 43 % 80, 9, i === step % 16 / 4 | 0 ? "#2F6FE4" : "#6C97DC"); line(16, y + 13, W - 60 - i * 31 % 70, 6, "#B4C0D0"); }
    } else if (kind === "chat") {
      for (let i = 0; i < 3; i++) { const r = i % 2, w = 120 + i * 17; c.fillStyle = r ? "#3F8CFF" : "#DDE5F0"; c.beginPath(); c.roundRect(r ? W - w - 16 : 16, 18 + i * 50, i === 2 ? 30 + step % 6 * 18 : w, 38, 16); c.fill(); }
    } else if (kind === "ask") {
      c.fillStyle = "#DCE9FB"; c.fillRect(0, 0, W, H); c.fillStyle = "#fff"; c.beginPath(); c.roundRect(28, 24, W - 56, H - 48, 14); c.fill();
      say("OK to go ahead?", 46, 62, 21, "#17202D"); line(46, 78, 130, 8, "#B8C4D6"); line(46, 106, 78, 28, "#E3E9F2"); line(136, 106, 78, 28, "#007AFF");
    } else {  // doc, done
      say(kind === "doc" ? tail || "Reading" : "Finished", 18, 36, 22, "#1B2A40"); const at = step % 24 / 3 | 0;
      for (let i = 0; i < 8; i++) line(18, 52 + i * 14, W - 44 - i * 47 % 90, 7, kind === "doc" && i === at ? "#6FA8FF" : i % 3 ? "#C3CDDB" : "#93A3BA");
      if (kind === "done") { c.fillStyle = "#34C759"; c.beginPath(); c.arc(W - 48, H - 46, 26, 0, TAU); c.fill(); c.strokeStyle = "#fff"; c.lineWidth = 7; c.lineCap = c.lineJoin = "round"; c.beginPath(); c.moveTo(W - 59, H - 46); c.lineTo(W - 51, H - 37); c.lineTo(W - 36, H - 55); c.stroke(); }
    }
  }
  function fit(c, s, x, y, w) { s = String(s); if (c.measureText(s).width > w) { while (s.length > 1 && c.measureText(s + "…").width > w) s = s.slice(0, -1); s += "…"; } c.fillText(s, x, y); }
  const LIVE = new Set(["code", "shell", "test", "graph", "think", "web", "chat", "doc"]);

  const canvas = (w, h, draw) => { const c = document.createElement("canvas"); c.width = w; c.height = h; draw(c.getContext("2d"), w, h); return c; };
  const texture = (cv) => { const t = new T.CanvasTexture(cv); t.colorSpace = T.SRGBColorSpace; t.anisotropy = 4; return t; };
  const view = (night) => canvas(512, 160, (c, w, h) => {
    const g = c.createLinearGradient(0, 0, 0, h);
    if (night) { g.addColorStop(0, "#141d33"); g.addColorStop(1, "#33466e"); } else { g.addColorStop(0, "#cfe9fb"); g.addColorStop(1, "#f5fbf3"); }
    c.fillStyle = g; c.fillRect(0, 0, w, h);
    for (let i = 0; i < 34; i++) {
      if (night) { const x = i * 16, bh = 30 + i * 37 % 66; c.fillStyle = i % 2 ? "#111a2e" : "#18233b"; c.fillRect(x, h - bh, 17, bh); c.fillStyle = "#ffdf9d"; for (let k = 0; k < 5; k++) if ((i * 5 + k * 3) % 4 === 0) c.fillRect(x + 4 + k % 2 * 6, h - bh + 8 + k * 12, 3, 4); }
      else { c.fillStyle = ["#c9dfa9cc", "#b4d39dcc", "#dfe9b8cc", "#a4c78ecc"][i % 4]; c.beginPath(); c.arc(i * 16 - 8, h - 6 - i * 41 % 46, 20 + i * 13 % 20, 0, TAU); c.fill(); }
    }
  });
  const blob = (rgb) => canvas(128, 128, (c) => { const g = c.createRadialGradient(64, 64, 0, 64, 64, 64); g.addColorStop(0, `rgba(${rgb},1)`); g.addColorStop(.45, `rgba(${rgb},.55)`); g.addColorStop(1, `rgba(${rgb},0)`); c.fillStyle = g; c.fillRect(0, 0, 128, 128); });

  // ------------------------------------------------------------------ where the rooms go
  // Rooms stand side by side on shelves; rows of desks and shelves are chosen so that the office is as large as
  // possible in the space there is. Nothing moves when a status changes, only when an agent or a machine is new.
  // On a phone (solo) one room fills the screen at a time, so each is as close to the screen's shape as it can be.
  function plan(rooms, aspect, solo) {
    let best = null;
    const most = max(1, ...rooms.map((r) => max(r.agents.length, r.empty || 0)));
    for (let rows = 1; rows <= min(6, most); rows++) {
      const size = rooms.map((r) => { const cols = max(1, ceil(max(r.agents.length, r.empty || 0) / rows)); return { cols, w: max(258, cols * CELL.w + CELL.side) }; });
      const d = CELL.back + 70 + (rows - 1) * CELL.d + CELL.front, widest = max(...size.map((s) => s.w));
      for (let shelves = solo ? rooms.length : 1; shelves <= rooms.length; shelves++) {
        const total = size.reduce((n, s) => n + s.w, 0), limit = max(widest, total / shelves * 1.08);
        const out = [], gap = solo ? 700 : 120; let x = 0, line = 0, wide = 0;
        size.forEach((s) => { if (x && (solo || x + s.w > limit)) { line++; x = 0; } out.push({ ...s, x: x + s.w / 2, line }); x += s.w + 12; wide = max(wide, x - 12); });
        const tall = (line + 1) * d + line * gap, h = (solo ? d : tall) * .6 + 190, scale = min(aspect / wide, 1 / h) * (rows === 2 ? 1.12 : 1);
        if (!best || scale > best.scale * 1.001) best = { scale, rows, d, wide, tall, out, gap };
      }
    }
    const lineW = []; best.out.forEach((o) => { lineW[o.line] = max(lineW[o.line] || 0, o.x + o.w / 2); });
    rooms.forEach((r, i) => {
      const o = best.out[i];
      Object.assign(r, { w: o.w, d: best.d, x: o.x - lineW[o.line] / 2, z: o.line * (best.d + best.gap) - best.tall / 2 + best.d / 2, line: o.line });
      r.seats = [];
      const n = max(r.agents.length, r.empty || 0), used = max(1, ceil(n / best.rows)), rowsUsed = ceil(n / used);
      for (let j = 0; j < n; j++) {
        const row = floorOf(j / used), inRow = min(used, n - row * used), col = j % used;
        r.seats.push([r.x + (col - (inRow - 1) / 2) * CELL.w + 8, r.z - best.d / 2 + CELL.back + 70 + (row + (best.rows - rowsUsed) / 2) * CELL.d]);
      }
    });
    return best;
  }

  // ================================================================== one office on one stage
  function create(stage, opts = {}) {
    T = window.THREE;
    const still = opts.still ?? matchMedia("(prefers-reduced-motion: reduce)").matches;
    const el = document.createElement("canvas"); el.className = "o3-canvas"; el.setAttribute("aria-hidden", "true");
    const gl = new T.WebGLRenderer({ canvas: el, antialias: true, alpha: true, powerPreference: "low-power" });
    const over = document.createElement("div"); over.className = "o3-labels";
    const tabs = document.createElement("div"); tabs.className = "o3-tabs"; tabs.hidden = true;
    stage.append(el, over, tabs);
    gl.outputColorSpace = T.SRGBColorSpace; gl.toneMapping = T.NeutralToneMapping; gl.shadowMap.enabled = true; gl.shadowMap.type = T.PCFShadowMap;
    const scene = new T.Scene(), cam = new T.PerspectiveCamera(15, 1, 200, 30000);
    const pm = new T.PMREMGenerator(gl); scene.environment = pm.fromScene(new T.RoomEnvironment(), .04).texture; pm.dispose();
    const sky = new T.HemisphereLight(0xffffff, 0xf3dfca, 1), sun = new T.DirectionalLight(0xfff0dc, 2);
    sun.castShadow = true; sun.shadow.mapSize.set(2048, 2048); sun.shadow.radius = 5; scene.add(sky, sun, sun.target);

    const matte = new T.MeshStandardMaterial({ vertexColors: true, roughness: .78, metalness: 0 });
    const skin = new T.MeshStandardMaterial({ vertexColors: true, roughness: .5, metalness: 0 });
    const bright = new T.MeshBasicMaterial({ vertexColors: true, toneMapped: false });
    const shadowTex = texture(blob("70,42,20")), softTex = texture(blob("40,52,80")), warmTex = texture(blob("255,190,95")), blueTex = texture(blob("0,122,255"));
    const spot = (map, o) => new T.MeshBasicMaterial({ map, transparent: true, depthWrite: false, toneMapped: false, ...o });
    const floorPlane = new T.PlaneGeometry(1, 1).rotateX(-PI / 2);
    const mats = { contact: spot(shadowTex, { opacity: .34 }), under: spot(softTex, { opacity: .3 }), lamp: spot(warmTex, { blending: T.AdditiveBlending }), call: spot(blueTex, { opacity: .5 }) };
    const views = { day: texture(view(false)), night: texture(view(true)) }, glass = new T.MeshBasicMaterial({ toneMapped: false });
    const chairGeo = chairShape(), face = faces();
    const pageGeo = (() => { const b = new Build(); b.box(0, 0, 0, 30, 39, 1.6, .7, C.white); b.box(-4, 11, 1, 15, 3, .5, .2, 0x5b7fa8); for (let i = 0; i < 4; i++) b.box(0, 5 - i * 4.4, 1, 21, 1.5, .5, .2, 0xa9b4c4); b.path([[2, -13, 1.2], [5, -15.5, 1.2], [10, -10.5, 1.2]], .9, 0x34b36a); return b.geometry(); })();
    const arrowGeo = (() => {
      const b = new Build();
      for (const j of [0, 1]) { const at = (a, r = 66) => [cos(a) * r, 0, sin(a) * r], a0 = j * PI; b.path(Array.from({ length: 15 }, (_, i) => at(a0 + i * .125)), 2.6, 0xffffff, { glow: true });
        const p = at(a0 + 14 * .125 + .1); b.put(shape("tip", () => new T.ConeGeometry(10, 20, 20).rotateX(PI / 2)), p[0], 0, p[2], 0xffffff, { ry: -(a0 + 1.87), glow: true }); }
      return b.geometry("glow");
    })();
    const loopMat = new T.MeshBasicMaterial({ color: 0xffffff, toneMapped: false });

    let night = false, data = null, key = "", world = null, office = null, robots = new Map(), dog = null, W = 0, H = 0, picked = null, tab = null;
    let shot = null, from = null, goal = null, moveAt = 0, turnBy = 0, tiltBy = 0, userView = false, dirty = true, dead = false, clock = 0, prev = 0, frame = 0, slow = 0, dpr = min(devicePixelRatio || 1, 2), visible = true;
    const v = new T.Vector3(), one = new T.Matrix4();

    // ---------------- light and dark
    function theme() {
      night = document.documentElement.dataset.theme === "dark";
      sky.color.set(night ? 0x7f9bd8 : 0xffffff); sky.groundColor.set(night ? 0x2a2f48 : 0xe9d9cc); sky.intensity = night ? .46 : 1.0;
      sun.color.set(night ? 0x9db8ff : 0xfff6ea); sun.intensity = night ? .7 : 2.0; scene.environmentIntensity = night ? .1 : .42; gl.toneMappingExposure = night ? .95 : 1;
      glass.map = night ? views.night : views.day; glass.color.set(night ? 0xb8c4e0 : 0xffffff); glass.needsUpdate = true;
      mats.contact.opacity = night ? .5 : .34; mats.under.opacity = night ? 0 : .3; mats.lamp.opacity = night ? .62 : .16; mats.lamp.needsUpdate = true; loopMat.color.set(night ? 0xffb547 : 0xffffff);
      if (data) { key = ""; update(data); }
      dirty = true;
    }

    // ---------------- the rooms and everything that stands still
    function clear() {
      if (!world) return;
      scene.remove(world);
      world.traverse((o) => { if (o.userData.own) { o.geometry.dispose(); if (o.material.map && o.userData.map) { o.material.map.dispose(); o.material.dispose(); } } if (o.isInstancedMesh) o.dispose(); });
      for (const r of robots.values()) r.drop();
      robots.clear(); over.textContent = ""; dog = null;
    }
    const own = (mesh, map) => { mesh.userData.own = true; mesh.userData.map = map; return mesh; };
    function build(rooms) {
      clear(); world = new T.Group(); scene.add(world);
      const p = plan(rooms, W / max(1, H), W < 710 && rooms.length > 1), seats = rooms.reduce((n, r) => n + r.seats.length, 0), b = new Build(seats > 18);
      office = { rooms, ...p, seats: [], contact: [] };
      rooms.forEach((r, k) => {
        const { ww } = room(b, k, r.x, r.z, r.w, r.d, night), zb = r.z - r.d / 2;
        const pane = own(new T.Mesh(new T.PlaneGeometry(ww, 88), glass)); pane.position.set(r.x, 80, zb + 17.4); world.add(pane);
        const sw = signWidth(r.w), sign = own(new T.Mesh(new T.PlaneGeometry(sw - 8, 31), new T.MeshBasicMaterial({ transparent: true, toneMapped: false, map: texture(canvas(round(sw * 3.87), 120, (c, w, h) => {
          c.font = "700 74px -apple-system, 'SF Pro Text', 'Segoe UI', Roboto, sans-serif"; c.textAlign = "center"; c.textBaseline = "middle"; c.fillStyle = night ? "#FBEBD8" : "#3B2A1E";
          const k2 = min(1, (w - 40) / c.measureText(r.name).width); c.translate(w / 2, h / 2 + 4); c.scale(k2, k2); c.fillText(r.name, 0, 0); })) })), true);
        sign.position.set(r.x, 152, zb + 27.6); world.add(sign);
        const u = new T.Mesh(floorPlane, mats.under); u.position.set(r.x + 14, -52, r.z + 30); u.scale.set(r.w * 1.35, 1, r.d * 1.3); u.renderOrder = -1; world.add(u);
        office.contact.push([r.x + r.w / 2 - 36, zb + 44, 74], [r.x + r.w / 2 - 38, r.z + r.d / 2 - 42, 70], [r.x, zb + 30, r.w * .95, 60]);
        if (r.w > 330) office.contact.push([r.x - r.w / 2 + 37, r.z + r.d / 2 - 44, 80]);
        r.seats.forEach(([x, z], j) => { lampAndDesk(b, x, z, hash(r.key + j)); monitor(b, x, z); office.contact.push([x, z - 26, 220, 124], [x - 32, z + 28, 104]); office.seats.push([x, z]); });
      });
      const mesh = own(new T.Mesh(b.geometry(), matte)); mesh.castShadow = mesh.receiveShadow = true; world.add(mesh);
      const spots = (list, mat, y) => { const m = new T.InstancedMesh(floorPlane, mat, max(1, list.length)); list.forEach(([x, z, w, d], i) => m.setMatrixAt(i, one.makeScale(w, 1, d || w).setPosition(x, y, z))); m.count = list.length; m.frustumCulled = false; m.renderOrder = 1; world.add(m); return m; };
      spots(office.contact, mats.contact, 1.5);
      office.lamps = spots(office.seats.map(([x, z]) => [x + 50, z - 28, 0.001]), mats.lamp, 62.4);
      office.bulbs = new T.InstancedMesh(new T.SphereGeometry(7, 12, 8), new T.MeshBasicMaterial({ toneMapped: false }), max(1, office.seats.length)); office.bulbs.count = office.seats.length; office.bulbs.frustumCulled = false;
      office.seats.forEach(([x, z], i) => { office.bulbs.setMatrixAt(i, one.makeTranslation(x + 58, 117, z - 32)); office.bulbs.setColorAt(i, new T.Color(0xffe6ad)); }); world.add(office.bulbs);
      // the light covers exactly this office
      const r = max(p.wide, p.tall) * .62 + 160, c = sun.shadow.camera;
      sun.position.set(-r * .55, r * 1.25, r * .75); sun.target.position.set(0, 0, 0); Object.assign(c, { left: -r, right: r, top: r, bottom: -r, near: 1, far: r * 3.4 }); c.updateProjectionMatrix();
      sun.shadow.bias = -.0004; sun.shadow.normalBias = r / 700;
      dog = makeDog(); world.add(dog.root);
      rooms.forEach((rm) => {
        const s = document.createElement("button"); s.type = "button"; s.className = "o3-sign"; s.dataset.room = rm.key; over.append(s); rm.el = s;
        s.addEventListener("click", () => opts.onRoom && opts.onRoom(rm.key));
      });
    }

    // each robot keeps its colour, and neighbours differ while there are colours left
    const hues = new Map();
    const hueOf = (id) => {
      if (!hues.has(id)) { let n = hash(id) % HUES.length; const used = new Set([...hues.values()].slice(-(hues.size % HUES.length) || HUES.length)); for (let i = 0; i < HUES.length && used.has(n) && hues.size % HUES.length; i++) n = (n + 1) % HUES.length; hues.set(id, n); }
      return HUES[hues.get(id)];
    };
    // ---------------- one robot
    function makeRobot(a, x, z, i) {
      const hue = hueOf(a.agent_id), g = robotShapes(hue, office.seats.length > 18), root = new T.Group(), body = new T.Group(), head = new T.Group(), eyes = new T.Mesh(face.open, bright);
      const mesh = (geo, parent) => { const m = new T.Mesh(geo, skin); m.castShadow = true; m.receiveShadow = true; parent.add(m); return m; };
      const grp = (parent, px, py, pz) => { const o = new T.Group(); o.position.set(px, py, pz); o.rotation.order = "YXZ"; parent.add(o); return o; };
      root.add(body); body.rotation.order = head.rotation.order = "YXZ"; body.add(head); head.position.set(0, 41, 2); mesh(g.body, body); mesh(g.head, head); eyes.position.set(0, .5, 34.6); head.add(eyes);
      const arms = [-1, 1].map((j) => { const s = grp(body, j * 21, 9, 1), e = grp(s, 0, -16, 0); mesh(g.upper, s); mesh(g.fore, e); return { s, e }; });
      const legs = [-1, 1].map((j) => { const l = grp(root, j * 11, 52, 0); return { l, m: mesh(g.sit, l) }; });
      const page = new T.Mesh(pageGeo, matte); page.position.set(27, 13, 37); page.rotation.set(-.12, .1, -.12); page.visible = false; page.castShadow = true; body.add(page);
      const chair = new T.Mesh(chairGeo, matte); chair.castShadow = chair.receiveShadow = true;
      const arrows = new T.Mesh(arrowGeo, loopMat); arrows.position.set(x - 24, 5, z + 60); arrows.visible = false;
      const call = new T.Mesh(floorPlane, mats.call); call.position.set(x - 22, 2, z + 66); call.visible = false; call.renderOrder = 2;
      const cv = canvas(268, 176, () => {}), ctx = cv.getContext("2d"), tex = texture(cv), scr = new T.Mesh(new T.PlaneGeometry(MON.w, MON.h), new T.MeshBasicMaterial({ map: tex, toneMapped: false }));
      const mg = grp(world, x + MON.x, MON.y, z + MON.z); mg.rotation.set(MON.rx, MON.ry, 0); scr.position.z = 2.4; mg.add(scr);
      world.add(root, chair, arrows, call);
      const label = document.createElement("button"); label.type = "button"; label.className = "o3-label"; label.innerHTML = "<i></i><b></b><span></span>";
      const mark = document.createElement("div"); mark.className = "o3-mark"; mark.setAttribute("aria-hidden", "true"); over.append(mark, label);
      label.addEventListener("click", () => opts.onAgent && opts.onAgent(a.agent_id));
      const seed = hash(a.agent_id) % 97, r = { a, x, z, i, label, mark, look: "", now: null, want: null, screen: "", drawn: -1 };
      const set = (cur, t) => {
        const L = LOOK[r.look], P = r.p, ph = t * 2 + seed;
        let [px, pz, yaw, y, lean, hx, hy, hz, s0x, s0z, s1x, s1z, e0x, e0z, e1x, e1z] = cur, legA = 0;
        const move = L.pose;
        y += move === "rest" && r.look === "paused" ? 0 : sin(ph) * (move === "sleep" ? 1.6 : .9);
        if (move === "type") { const k = t * 13 + seed; s0x += sin(k) * .07; s1x -= sin(k + .5) * .07; e0x += sin(k * .9) * .1; e1x -= sin(k * .9 + .7) * .1; hy += sin(ph * .4) * .12; hx += sin(ph * .7) * .04; }
        else if (move === "look") { hy += sin(t * .9 + seed) * .16; hx += sin(t * .6 + seed) * .06; s1z += sin(t * 1.7 + seed) * .06; }
        else if (move === "think") { hz += sin(t * .8 + seed) * .08; hx += sin(t * .5) * .05; }
        else if (move === "raise") { s1z += sin(t * 5) * .2; e1z += sin(t * 5 - .5) * .22; hz += sin(t * 2.5) * .04; y += max(0, sin(t * 2.5)) * 2.5; }
        else if (move === "scratch") { s0z += sin(t * 8) * .05; e0z += sin(t * 8) * .12; hz += sin(t * 1.4) * .06; }
        else if (move === "show") { s1x += sin(ph * .8) * .05; hz += sin(ph * .6) * .05; }
        if (move === "walk") {
          const an = t * 1.15 + seed, k = sin(t * 8 + seed); px = -24 + cos(an) * 46 * r.t; pz = 60 + sin(an) * 42 * r.t; yaw = -an; legA = k * .55; s0x += k * .55; s1x -= k * .55; y += abs(k) * 2.4; hz += sin(t * 3) * .13;
        }
        root.position.set(x + px, 0, z + pz); root.rotation.y = yaw; body.position.y = y; body.position.z = lean * 14; body.rotation.x = lean; head.rotation.set(hx, hy, hz);
        arms[0].s.rotation.set(s0x, 0, s0z); arms[1].s.rotation.set(s1x, 0, s1z); arms[0].e.rotation.set(e0x, 0, e0z); arms[1].e.rotation.set(e1x, 0, e1z);
        legs[0].l.rotation.x = legA; legs[1].l.rotation.x = -legA; legs.forEach((l) => { l.l.position.y = P.sit ? 50 : 41 + (y - P.y); });
        eyes.scale.y = r.look === "typing" || r.look === "looking" || L.face === "open" ? 1 - .92 * max(0, cos(t * 1.5 + seed)) ** 260 : 1;
        if (arrows.visible) arrows.rotation.y = -t * .9;
        if (call.visible) { const s = 128 + sin(t * 3) * 16; call.scale.set(s, 1, s * .9); }
      };
      Object.assign(r, {
        set(a2) {
          r.a = a2; const look = lookOf(a2), scrKind = screenOf(a2), text = tr(briefOf(a2));
          if (look !== r.look) {
            const first = !r.look; r.look = look; const L = LOOK[look]; r.p = POSES[L.pose]; r.start = first || still ? null : r.now; r.want = flat(r.p); r.t = first || still ? 1 : 0;
            if (r.start) { const d = r.want[2] - r.start[2]; r.start[2] += round(d / TAU) * TAU; }
            legs.forEach((l) => { l.m.geometry = r.p.sit ? g.sit : g.stand; }); eyes.geometry = face[L.face]; page.visible = look === "check"; arrows.visible = look === "looping"; call.visible = look === "waiting";
            const up = L.pose === "raise", loop = L.pose === "walk"; chair.position.set(x + (up ? -74 : loop ? -24 : r.p.x), 0, z + (up ? 22 : loop ? 60 : r.p.z)); chair.rotation.y = up ? .5 : loop ? .4 : r.p.yaw;
            mark.innerHTML = { dots: "<em></em><em></em><em></em>", ask: "?", zzz: "<em>z</em><em>z</em><em>z</em>", wave: "<svg viewBox='0 0 40 40'><path d='M8 20 4 6M20 16 22 2M30 22 38 11'/></svg>" }[L.mark] || ""; mark.className = "o3-mark " + (L.mark || "none");
            const off = look === "idle"; office.lamps.setMatrixAt(i, one.makeScale(off ? .001 : 124, 1, off ? .001 : 104).setPosition(x + 48, 62.6, z - 26)); office.lamps.instanceMatrix.needsUpdate = true;
            office.bulbs.setColorAt(i, new T.Color(off ? 0xb9b4aa : 0xffe6ad)); office.bulbs.instanceColor.needsUpdate = true; dirty = true;
          }
          if (scrKind + text !== r.screen) { r.screen = scrKind + text; r.kind = scrKind; r.text = text; r.drawn = -1; dirty = true; }
          label.className = `o3-label ${DOT[a2.status] || "grey"}${a2.status === "waiting" ? " call" : ""}${picked === a2.agent_id ? " on" : ""}`;
          const [, nm, br] = label.children; if (nm.textContent !== a2.agent) nm.textContent = a2.agent; if (br.textContent !== text) br.textContent = text;
          label.setAttribute("aria-label", `${a2.agent}: ${text}`);
        },
        paint(t) { const n = LIVE.has(r.kind) && !still ? floorOf(t * 3) : 0; if (n === r.drawn) return; r.drawn = n; drawScreen(ctx, 268, 176, r.kind, r.text, t); tex.needsUpdate = true; },
        step(t, dt) {
          if (r.t < 1) { r.t = min(1, r.t + dt / .55); const k = r.t * r.t * (3 - 2 * r.t); r.now = r.want.map((w, j) => mix(r.start ? r.start[j] : w, w, k)); } else r.now = r.want;
          set(r.now, t);
        },
        drop() { tex.dispose(); scr.material.dispose(); scr.geometry.dispose(); },
      });
      return r;
    }

    // ---------------- the guard dog
    function makeDog() {
      const gold = 0xefc27f, ear = 0xc98b52, milk = 0xfff0d8, nose = 0x33302f, root = new T.Group();
      const part = (parent, x, y, z, fn) => { const b = new Build(); fn(b); const o = new T.Group(); o.position.set(x, y, z); o.rotation.order = "YXZ"; const m = new T.Mesh(b.geometry(), skin); m.castShadow = m.receiveShadow = true; o.add(m); parent.add(o); return o; };
      const body = part(root, 0, 0, 0, (b) => { b.ball(0, 0, -6, 16, 16, 23, gold); b.ball(0, -3, 11, 13, 14, 11, milk); });
      const head = part(root, 0, 56, 14, (b) => {
        b.ball(0, 0, 0, 22, 20, 20, gold); b.ball(0, -6, 14, 11, 8.5, 9.5, milk); b.ball(0, -2.5, 22.6, 4.4, 3.2, 3, nose); b.ball(0, -11.5, 18, 4, 3, 4, 0xf58f8a);
        for (const j of [-1, 1]) { b.ball(j * 20, -3, -1, 6, 15, 10, ear, { rz: j * .24 }); b.ball(j * 8.6, 4, 17.4, 2.8, 3.5, 2, nose); b.ball(j * 8, 5.2, 19, .9, .9, .7, 0xffffff); }
      });
      const collar = part(root, 0, 40, 9, (b) => { b.put(shape("collar", () => new T.TorusGeometry(13.5, 3.2, 10, 26).rotateX(PI / 2)), 0, 0, 0, C.red); b.ball(0, -4, 15, 3.6, 4, 1.8, 0xf6bd4c); });
      const tail = part(root, 0, 0, 0, (b) => b.path([[0, 0, 0], [0, 10, -7], [0, 20, -7]], 4.6, gold));
      const legs = [-1, 1].flatMap((j) => [1, -1].map((f) => part(root, j * 9, 0, 0, (b) => { b.limb([0, 0, 0], [0, -14, 0], 5.4, f > 0 ? milk : gold); b.ball(0, -19, 2.5, 6.4, 4.6, 8.4, milk); })));
      let path = [], at = null, facing = 0, aim = null, speed = 150, stride = 0;
      const d = {
        root,
        // sit beside the agent that was stopped; otherwise stroll along the front of the rooms
        send(spot) {
          const id = spot ? spot.id : "walk"; if (id === aim && at) return; aim = id;
          if (!spot) { if (!at) { const r = office.rooms[0]; at = [r.x, r.z + r.d / 2 - 46, r]; } path = []; return; }
          const to = [spot.x + 58, spot.z + 44, spot.room];
          if (!at || still || at[2].line !== spot.room.line) { at = to; path = []; d.pop = still ? 1 : 0; return; }
          const front = at[2].z + at[2].d / 2 - 46; path = [[at[0], front, at[2]], [to[0], front, spot.room], to];
        },
        step(t, dt) {
          if (!at) return;
          if (!path.length && aim === "walk" && !still) { const rs = office.rooms.filter((r) => r.line === at[2].line), r = rs[floorOf(abs(sin(t * 7.3)) * rs.length) % rs.length]; path = [[r.x + (sin(t * 3.1)) * r.w * .3, r.z + r.d / 2 - 46, r]]; d.wait = 2.5; }
          let hop = 0, walking = false;
          if (d.wait > 0 && aim === "walk") d.wait -= dt;
          else if (path.length) {
            const [tx, tz, r] = path[0], dx = tx - at[0], dz = tz - at[1], len = Math.hypot(dx, dz), go = (aim === "walk" ? 62 : speed) * dt;
            if (len <= go) { at = [tx, tz, r]; path.shift(); if (!path.length) d.wait = 4; } else { at = [at[0] + dx / len * go, at[1] + dz / len * go, at[2]]; facing = Math.atan2(dx, dz); walking = true; }
            for (const q of office.rooms) for (const e of [q.x - q.w / 2, q.x + q.w / 2]) { const g2 = abs(at[0] - e); if (walking && g2 < 42 && abs(at[1] - q.z) < q.d / 2 && abs(dx) > 4) hop = max(hop, cos(g2 / 42 * PI / 2) * 42); }
          }
          stride += dt * (aim === "walk" ? 9 : 15);
          const sit = !walking && aim !== "walk", w = walking ? sin(stride) * .6 : 0, want = walking ? facing : -.2; let dy = want - root.rotation.y; dy -= round(dy / TAU) * TAU; root.rotation.y += dy * min(1, dt * 9 + (still ? 1 : 0));
          if (d.pop !== undefined && d.pop < 1) d.pop = min(1, d.pop + dt * 2.5); root.scale.setScalar(max(.01, d.pop === undefined ? 1 : d.pop));
          root.position.set(at[0], hop + (walking ? abs(sin(stride)) * 2 : 0), at[1]);
          body.position.set(0, sit ? 27 : 30, sit ? 0 : -4); body.rotation.x = sit ? -.85 : 0; head.position.set(0, sit ? 60 : 53, sit ? 12 : 19); collar.position.set(0, sit ? 43 : 39, sit ? 10 : 13); collar.rotation.x = sit ? .1 : .6;
          head.rotation.set(.05 + sin(t * 1.3) * .03, sin(t * .7) * .18, sin(t * 1.7) * .09); tail.position.set(0, sit ? 13 : 34, sit ? -20 : -25); tail.rotation.set(sit ? -.6 : -.1, 0, sin(t * (sit ? 7 : 11)) * .45);
          legs.forEach((l, n) => { const f = n % 2 === 0; l.position.set(l.position.x, f ? (sit ? 25 : 23.5) : sit ? 11 : 23.5, f ? 11 : sit ? -2 : -18); l.rotation.x = sit ? (f ? 0 : -1.35) : (n === 0 || n === 3 ? w : -w); });
        },
      };
      return d;
    }

    // ---------------- camera: look at a box, leaving room for the card at the side
    const YAW = .13, TILT = .68;
    function frameOn(box, pad) {
      const yaw = YAW + turnBy, tilt = clamp(TILT + tiltBy, .3, 1.2), dir = new T.Vector3(sin(yaw) * cos(tilt), sin(tilt), cos(yaw) * cos(tilt));
      const c = box.getCenter(new T.Vector3()); let dist = 3000;
      const test = new T.PerspectiveCamera(cam.fov, W / H, 10, 50000), up = new T.Vector3(), right = new T.Vector3();
      const w = 1 - (pad.l + pad.r) / W, h = 1 - (pad.t + pad.b) / H, ox = (pad.l - pad.r) / W, oy = (pad.b - pad.t) / H;
      for (let n = 0; n < 7; n++) {
        test.position.copy(c).addScaledVector(dir, dist); test.lookAt(c); test.updateMatrixWorld(); let x0 = 9, x1 = -9, y0 = 9, y1 = -9;
        for (let i = 0; i < 8; i++) { v.set(i & 1 ? box.max.x : box.min.x, i & 2 ? box.max.y : box.min.y, i & 4 ? box.max.z : box.min.z).project(test); x0 = min(x0, v.x); x1 = max(x1, v.x); y0 = min(y0, v.y); y1 = max(y1, v.y); }
        const half = dist * Math.tan(cam.fov * PI / 360); right.setFromMatrixColumn(test.matrixWorld, 0); up.setFromMatrixColumn(test.matrixWorld, 1);
        const f = max((x1 - x0) / 2 / w, (y1 - y0) / 2 / h); dist *= f; const s = half * f;
        c.addScaledVector(right, (((x0 + x1) / 2) / f - ox) * s * W / H).addScaledVector(up, (((y0 + y1) / 2) / f - oy) * s);
      }
      return { c, dist, yaw, tilt };
    }
    function home() {
      const rs = tab === null ? office.rooms : [office.rooms[tab]], box = new T.Box3();
      rs.forEach((r) => box.union(new T.Box3(new T.Vector3(r.x - r.w / 2, -34, r.z - r.d / 2), new T.Vector3(r.x + r.w / 2, 178, r.z + r.d / 2))));
      return frameOn(box, { l: 10, r: 10, t: tabs.hidden ? 8 : 48, b: robots.size ? (W < 710 ? 70 : 26) : min(230, H * .34) });
    }
    function close(r) {
      const narrow = W < 710;
      return frameOn(new T.Box3(new T.Vector3(r.x - 150, 0, r.z - 90), new T.Vector3(r.x + 130, 200, r.z + 140)), narrow ? { l: 10, r: 10, t: 54, b: min(330, H * .52) } : { l: 40, r: min(400, W * .4), t: 50, b: 60 });
    }
    const look = (s) => { const d = s.dist, cc = cos(s.tilt); cam.position.set(s.c.x + sin(s.yaw) * cc * d, s.c.y + sin(s.tilt) * d, s.c.z + cos(s.yaw) * cc * d); cam.lookAt(s.c); cam.near = max(20, d - 6000); cam.far = d + 6000; cam.updateProjectionMatrix(); cam.updateMatrixWorld(); };
    function fly(to, now) { if (now || still || !shot) { shot = to; goal = null; look(shot); place(); } else { from = { ...shot, c: shot.c.clone() }; goal = to; moveAt = 0; } dirty = true; }
    function moveCamera(dt) {
      if (!goal) return; moveAt = min(1, moveAt + dt / .65); const k = 1 - (1 - moveAt) ** 3;
      shot = { c: from.c.clone().lerp(goal.c, k), dist: mix(from.dist, goal.dist, k), yaw: mix(from.yaw, goal.yaw, k), tilt: mix(from.tilt, goal.tilt, k) }; if (moveAt === 1) goal = null; look(shot); place();
    }

    // ---------------- names over the heads, kept sharp as page text
    const px = (x, y, z) => { v.set(x, y, z).project(cam); return [(v.x + 1) * W / 2, (1 - v.y) * H / 2]; };
    function place() {
      if (!office || !W) return;
      const per = H / (2 * shot.dist * Math.tan(cam.fov * PI / 360)), many = robots.size > 18;
      over.style.setProperty("--o3", clamp(per, .72, 1.12).toFixed(3)); over.classList.toggle("far", per < .56);
      for (const r of robots.values()) {
        const P = r.p, stand = !P.sit, asleep = r.look === "idle", hx = r.x + P.x + (asleep ? 18 : 0), hz = r.z + P.z, top = stand ? 150 : asleep ? 128 : 143, [x, y] = px(hx + (stand ? 0 : 20), top, hz);
        const wide = max(64, CELL.w * per - (many ? 4 : 10)); r.label.style.maxWidth = min(230, r.a.agent_id === picked ? 230 : wide) + "px";
        r.label.style.transform = `translate(${x.toFixed(1)}px,${y.toFixed(1)}px) translate(-50%,-100%)`; r.label.style.zIndex = r.a.agent_id === picked || r.a.status === "waiting" ? 9000 : round(r.z + 4000);
        const right = { wave: [68, 142], dots: [46, 138], zzz: [84, 128], ask: [-48, 138] }[LOOK[r.look].mark] || [0, 0], [mx, my] = px(r.x + P.x + right[0], right[1], hz); r.mark.style.zIndex = 8000; r.mark.style.transform = `translate(${mx.toFixed(1)}px,${my.toFixed(1)}px) translate(-50%,-50%) scale(${clamp(per, .5, 1.5).toFixed(2)})`;
      }
      for (const r of office.rooms) {
        const sw = signWidth(r.w), zb = r.z - r.d / 2 + 24, [x0, y0] = px(r.x - sw / 2, 167, zb), [x1, y1] = px(r.x + sw / 2, 137, zb);
        r.el.style.transform = `translate(${x0.toFixed(1)}px,${min(y0, y1).toFixed(1)}px)`; r.el.style.width = x1 - x0 + "px"; r.el.style.height = abs(y1 - y0) + "px";
      }
    }

    // ---------------- data in
    function update(d) {
      data = d;
      const shown = d.desks.slice(0, MAX_DESKS);  // the most urgent first, as the server sorts them
      const rooms = d.machines.map((m) => ({ key: m.key, m, name: m.local ? tr("This computer") : m.name || m.ip || m.key, agents: shown.filter((a) => a.machine === m.key).sort((p, q) => (p.agent_id < q.agent_id ? -1 : 1)) }))
        .filter((r) => r.agents.length || r.m.status === "blocked" || r.m.status === "new" || r.m.state !== undefined);
      rooms.filter((r) => !r.agents.length && r.m.status === "known").slice(12).forEach((r) => rooms.splice(rooms.indexOf(r), 1));  // the list view has them all
      if (!rooms.length) rooms.push({ key: "local", m: { local: true, status: "known" }, name: tr("This computer"), agents: [], empty: 4 });
      const k2 = JSON.stringify(rooms.map((r) => [r.key, r.name, r.agents.map((a) => a.agent_id)])) + (W < 710) + round(max(.5, W / max(1, H)) * 3);
      if (!W) return;
      if (k2 !== key) {
        key = k2; build(rooms); let i = 0;
        rooms.forEach((r) => r.seats.forEach(([x, z], j) => { const a = r.agents[j]; if (a) { const bot = makeRobot(a, x, z, i); bot.room = r; robots.set(a.agent_id, bot); } else { const c = new T.Mesh(chairGeo, matte); c.position.set(x - 30, 0, z + 30); c.rotation.y = 2.4; c.castShadow = true; world.add(c); } i++; }));
        const narrow = W < 710 && rooms.length > 1; tabs.hidden = !narrow; if (tab !== null && tab >= rooms.length) tab = null;
        if (!narrow) tab = null; else if (tab === null) { const u = shown[0]; tab = max(0, rooms.findIndex((r) => u && r.key === u.machine)); }
        tabs.innerHTML = ""; if (narrow) rooms.forEach((r, n) => { const t = document.createElement("button"); t.type = "button"; t.textContent = r.name; t.setAttribute("aria-pressed", n === tab); t.onclick = () => { tab = n; [...tabs.children].forEach((x, q) => x.setAttribute("aria-pressed", q === n)); userView = false; turnBy = tiltBy = 0; fly(home()); }; tabs.append(t); });
        rooms.forEach((r) => { const bot = r.agents.map((a) => robots.get(a.agent_id)); bot.forEach((b, n) => b.set(r.agents[n])); });
        userView = false; fly(picked && robots.has(picked) ? close(robots.get(picked)) : home(), true);
      }
      office.rooms.forEach((r) => { const m = d.machines.find((x) => x.key === r.key) || r.m; r.el.innerHTML = m.status === "new" ? "<em>New</em>" : m.status === "blocked" ? "<em class=red>Blocked</em>" : ROOM[m.state] ? `<em class=grey>${ROOM[m.state]}</em>` : ""; r.el.setAttribute("aria-label", `${r.name}, options`); });
      shown.forEach((a) => { const r = robots.get(a.agent_id); if (r) r.set(a); });
      if (picked && !robots.has(picked)) picked = null;
      const stopped = shown.filter((a) => a.status === "paused").sort((p, q) => q.last_ms - p.last_ms)[0], s = stopped && robots.get(stopped.agent_id);
      dog.send(s ? { id: stopped.agent_id, x: s.x, z: s.z, room: s.room } : null);
      place(); dirty = true;
    }
    // an agent started thinking or picked up a tool. A quick thought between two steps is not acted out.
    const waiting = new Map();
    function doing(ev) {
      if (!data || !ev.doing) return;
      const a = data.desks.find((x) => x.agent_id === ev.actor_id); if (!a || a.status !== "working" || (a.task && a.task.id !== ev.session_id)) return;
      clearTimeout(waiting.get(a.agent_id));
      const apply = () => { a.doing = ev.doing; const r = robots.get(a.agent_id); if (r && !dead) { r.set(a); place(); } };
      if (ev.doing.kind === "thinking") waiting.set(a.agent_id, setTimeout(apply, 900)); else apply();
    }

    // ---------------- hands on the office
    const pts = new Map(); let grab = null;
    el.addEventListener("contextmenu", (e) => e.preventDefault());
    el.addEventListener("pointerdown", (e) => { pts.set(e.pointerId, [e.clientX, e.clientY]); el.setPointerCapture(e.pointerId); goal = null; grab = { x: e.clientX, y: e.clientY, moved: false, turn: e.button === 2 || e.shiftKey, shot: shot && { ...shot, c: shot.c.clone() }, gap: gap() }; });
    const gap = () => { const p = [...pts.values()]; return p.length > 1 ? Math.hypot(p[0][0] - p[1][0], p[0][1] - p[1][1]) : 0; };
    el.addEventListener("pointermove", (e) => {
      if (!pts.has(e.pointerId) || !grab || !grab.shot) return; pts.set(e.pointerId, [e.clientX, e.clientY]);
      if (pts.size > 1) { const g = gap(); if (grab.gap && g) { shot.dist = limit(grab.shot.dist * grab.gap / g); grab.moved = userView = true; look(shot); place(); dirty = true; } return; }
      const dx = e.clientX - grab.x, dy = e.clientY - grab.y; if (!grab.moved && Math.hypot(dx, dy) < 5) return; grab.moved = userView = true;
      if (grab.turn) { shot.yaw = clamp(grab.shot.yaw - dx * .005, YAW - .62, YAW + .62); shot.tilt = clamp(grab.shot.tilt + dy * .004, .35, 1.2); turnBy = shot.yaw - YAW; tiltBy = shot.tilt - TILT; }
      else {
        const u = 2 * shot.dist * Math.tan(cam.fov * PI / 360) / H, s = sin(shot.yaw), c = cos(shot.yaw), fwd = dy * u / sin(shot.tilt), R = max(office.wide, office.tall) * .6;
        shot.c.set(clamp(grab.shot.c.x - dx * u * c - fwd * s, -R, R), grab.shot.c.y, clamp(grab.shot.c.z + dx * u * s - fwd * c, -R, R));
      }
      look(shot); place(); dirty = true;
    });
    const up = (e) => {
      pts.delete(e.pointerId); if (pts.size) { grab = null; return; }
      if (grab && !grab.moved && e.type === "pointerup") {
        const b = el.getBoundingClientRect(), mx = e.clientX - b.left, my = e.clientY - b.top; let hit = null, far = 1e9;
        for (const r of robots.values()) { const [x, y] = px(r.x + r.p.x, 80, r.z + r.p.z), [, y2] = px(r.x + r.p.x, 0, r.z + r.p.z), n = Math.hypot(mx - x, my - y); if (n < max(26, (y2 - y) * .95) && n < far) { hit = r; far = n; } }
        if (opts.onAgent) opts.onAgent(hit ? hit.a.agent_id : null);
      }
      grab = null;
    };
    el.addEventListener("pointerup", up); el.addEventListener("pointercancel", up);
    const limit = (dist) => { const h = home().dist; return clamp(dist, h * .18, h * 1.5); };
    const zoom = (f) => { if (!shot) return; userView = true; const g = goal || shot; fly({ ...g, c: g.c.clone(), dist: limit(g.dist / f) }); };
    el.addEventListener("wheel", (e) => {  // the page scrolls when it can; the office zooms when it cannot, or on a pinch
      const doc = document.documentElement; if (!e.ctrlKey && !e.metaKey && !document.fullscreenElement && doc.scrollHeight > doc.clientHeight + 4) return;
      e.preventDefault(); if (!shot) return; goal = null; userView = true; shot.dist = limit(shot.dist * Math.exp(clamp(e.deltaY, -60, 60) * .004)); look(shot); place(); dirty = true;
    }, { passive: false });

    // ---------------- drawing: 30 pictures a second while someone can see them, fewer when the computer is slow
    function draw(t, dt) {
      moveCamera(dt); for (const r of robots.values()) { r.step(t, dt); r.paint(t); } dog.step(t, dt); gl.render(scene, cam); frame++;
    }
    function tick(now) {
      if (dead) return; requestAnimationFrame(tick);
      if (!office || !visible || document.hidden || !W) { prev = now; return; }
      const dt = (now - prev) / 1000, gapS = opts.rate ? 1 / opts.rate : 1 / 30; if (dt < gapS - .004) return; prev = now;
      if (still && !dirty && !goal) return; dirty = false; const d2 = min(dt, .1); if (!still) clock += d2; draw(still ? 1.2 : clock, d2);
      // too slow for this computer: fewer pixels first, then no moving shadows
      if (frame > 20 && dt < 1) { slow = slow * .95 + (dt > .055 ? 1 : 0) * .05; if (slow > .7) { slow = 0; frame = 0; if (dpr > 1) { dpr = max(1, dpr - .5); gl.setPixelRatio(dpr); } else if (gl.shadowMap.autoUpdate) { gl.shadowMap.autoUpdate = false; gl.shadowMap.needsUpdate = true; } else opts.rate = 12; } }
    }
    function resize() {
      const w = stage.clientWidth, h = stage.clientHeight; if (!w || !h || (w === W && h === H)) return;
      W = w; H = h; gl.setPixelRatio(dpr); gl.setSize(W, H, false); cam.aspect = W / H; cam.updateProjectionMatrix();
      if (data) { update(data); if (!userView) fly(picked && robots.has(picked) ? close(robots.get(picked)) : home(), true); else { look(shot); place(); } } dirty = true;
      if (office && !visible) draw(clock, 0);
    }
    const ro = new ResizeObserver(resize); ro.observe(stage);
    const io = new IntersectionObserver((e) => { visible = e[e.length - 1].isIntersecting; }); io.observe(stage);
    const mo = new MutationObserver(theme); mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    el.addEventListener("webglcontextlost", (e) => { e.preventDefault(); if (!dead && opts.onLost) opts.onLost(); });
    theme(); resize(); requestAnimationFrame(tick);

    return {
      update, doing, zoom,
      select(id) { picked = id && robots.has(id) ? id : null; for (const r of robots.values()) r.label.classList.toggle("on", r.a.agent_id === picked); if (picked) { userView = true; fly(close(robots.get(picked))); } else { userView = false; fly(home()); } },
      reset() { turnBy = tiltBy = 0; userView = false; fly(picked ? close(robots.get(picked)) : home()); },
      // one still picture at second t, for tests and for making pictures of the office
      hold(t) { opts.rate = 1e-6; clock = t; for (let i = 0; i < 40; i++) dog.step(t, .1); draw(t, 1); gl.render(scene, cam); return { calls: gl.info.render.calls, triangles: gl.info.render.triangles, robots: robots.size }; },
      dispose() { dead = true; ro.disconnect(); io.disconnect(); mo.disconnect(); waiting.forEach(clearTimeout); clear(); gl.dispose(); gl.forceContextLoss(); el.remove(); over.remove(); tabs.remove(); },
    };
  }

  const supported = () => { try { const c = document.createElement("canvas"); return !!c.getContext("webgl2"); } catch (_) { return false; } };
  window.HDOffice3D = { create, supported, briefOf, lookOf, MAX_DESKS };
})();
