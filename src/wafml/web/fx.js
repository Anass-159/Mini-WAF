"use strict";
// Effets visuels (GSAP). Purement décoratifs : aucune donnée n'est visible uniquement ici.
const FX = (() => {
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const still = () => reduced.matches || document.hidden;
  const RGB = { allowed: "76,162,255", blocked: "255,77,99", flagged: "240,190,50", refused: "170,150,255" };
  const TAU = Math.PI * 2, rnd = (a, b) => a + Math.random() * (b - a);

  // Scène : un bouclier de points protège la boutique. Chaque trait vif est une vraie requête.
  function stage(canvas) {
    const g = canvas.getContext("2d");
    let W = 0, H = 0, cx = 0, cy = 0, R = 0, dots = [], dust = [], shots = [], sparks = [], waves = [], core = 0, coreRGB = RGB.allowed, running = false;

    function size() {
      const w = canvas.clientWidth, h = canvas.clientHeight;
      if (!w || (w === W && h === H)) return;
      const dpr = Math.min(2, devicePixelRatio || 1);
      W = w; H = h;
      canvas.width = W * dpr; canvas.height = H * dpr;
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      const small = W < 700;
      R = small ? Math.min(W * .3, H * .24) : Math.min(H * .39, W * .2);
      cx = small ? W * .64 : W * .74; cy = small ? H * .7 : H * .5;
      shots = []; sparks = []; waves = [];
      // sphère de Fibonacci : répartition régulière des points
      const count = small ? 320 : 620;
      dots = Array.from({ length: count }, (_, i) => {
        const y = 1 - 2 * (i + .5) / count, r = Math.sqrt(1 - y * y), t = i * Math.PI * (3 - Math.sqrt(5));
        return { x: Math.cos(t) * r, y, z: Math.sin(t) * r };
      });
      dust = Array.from({ length: small ? 30 : 70 }, () => ({ x: rnd(0, W), y: rnd(0, H), v: rnd(4, 16), r: rnd(.5, 1.3) }));
    }

    function impact(x, y, action) {
      waves.push({ x, y, t: 0, c: RGB[action] });
      if (action !== "blocked" && action !== "refused") return;
      const n = Math.atan2(y - cy, x - cx);
      for (let i = 0; i < 46; i++) {
        const a = n + rnd(-1.25, 1.25), v = rnd(40, 330);
        sparks.push({ x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, t: 0, life: rnd(.4, 1.1), c: RGB[action] });
      }
    }
    function pulse(action) { core = 1; coreRGB = RGB[action]; }

    function emit(action) {
      if (still() || !W || shots.length > 60) return;
      const wide = W >= 700, x0 = wide ? W * .36 : -20, y0 = wide ? rnd(-H * .1, H * 1.1) : rnd(H * .5, H * .9), a = Math.PI + rnd(-.62, .62);
      shots.push({ x0, y0, hx: cx + Math.cos(a) * R, hy: cy + Math.sin(a) * R, t: 0, d: rnd(.7, 1.05), hit: false, action });
    }

    function draw(time, dt) {
      g.clearRect(0, 0, W, H);
      g.globalCompositeOperation = "lighter";
      g.fillStyle = "rgba(190,205,230,.28)";
      for (const p of dust) {
        p.x += p.v * dt; if (p.x > W) { p.x = -4; p.y = rnd(0, H); }
        g.fillRect(p.x, p.y, p.r, p.r);
      }
      // cœur : la boutique
      core = Math.max(0, core - dt * 1.6);
      const halo = g.createRadialGradient(cx, cy, 0, cx, cy, R * 1.25);
      halo.addColorStop(0, `rgba(198,255,94,${.2 + core * .12})`); halo.addColorStop(.3, "rgba(198,255,94,.05)"); halo.addColorStop(1, "rgba(198,255,94,0)");
      g.fillStyle = halo; g.beginPath(); g.arc(cx, cy, R * 1.25, 0, TAU); g.fill();
      g.fillStyle = "#c6ff5e"; g.beginPath(); g.arc(cx, cy, R * .055 * (1 + core * .7), 0, TAU); g.fill();
      if (core) { g.strokeStyle = `rgba(${coreRGB},${core})`; g.lineWidth = 2; g.beginPath(); g.arc(cx, cy, R * (.08 + (1 - core) * .5), 0, TAU); g.stroke(); }
      // bouclier en rotation, illuminé par les ondes d'impact
      for (const w of waves) w.t += dt;
      waves = waves.filter(w => w.t < 1.3);
      const s = Math.sin(time * .22), c = Math.cos(time * .22), tilt = .32, st = Math.sin(tilt), ct = Math.cos(tilt);
      for (const d of dots) {
        const x1 = d.x * c - d.z * s, z1 = d.x * s + d.z * c, y1 = d.y * ct - z1 * st, z = d.y * st + z1 * ct;
        const px = cx + x1 * R, py = cy + y1 * R, depth = (z + 1) / 2;
        let col = "198,255,94", al = .1 + depth * .5, rad = .6 + depth * .9;
        for (const w of waves) {
          const gap = Math.abs(Math.hypot(px - w.x, py - w.y) - w.t * R * 1.7);
          if (gap < R * .17) { const k = (1 - gap / (R * .17)) * (1 - w.t / 1.3); if (k > .12) { col = w.c; al = Math.min(1, al + k); rad += k * 1.8; } }
        }
        g.fillStyle = `rgba(${col},${al})`;
        g.beginPath(); g.arc(px, py, rad, 0, TAU); g.fill();
      }
      // requêtes
      g.lineCap = "round";
      for (const p of shots) {
        p.t += dt / p.d;
        const through = p.action === "allowed" || p.action === "flagged";
        if (!p.hit && p.t >= 1) { p.hit = true; impact(p.hx, p.hy, p.action); }
        const at = t => {
          if (t <= 1) { const e = t * t, b = Math.sin(t * Math.PI) * 26; return [p.x0 + (p.hx - p.x0) * e, p.y0 + (p.hy - p.y0) * e - b]; }
          const e = Math.min(1, (t - 1) * 2); return [p.hx + (cx - p.hx) * e, p.hy + (cy - p.hy) * e];
        };
        const end = through ? 1.5 : 1;
        if (p.t < end) {
          const [x, y] = at(p.t), [tx, ty] = at(Math.max(0, p.t - .14)), grad = g.createLinearGradient(tx, ty, x, y);
          grad.addColorStop(0, `rgba(${RGB[p.action]},0)`); grad.addColorStop(1, `rgba(${RGB[p.action]},1)`);
          g.strokeStyle = grad; g.lineWidth = 2.5; g.beginPath(); g.moveTo(tx, ty); g.lineTo(x, y); g.stroke();
          g.fillStyle = "#fff"; g.beginPath(); g.arc(x, y, 2, 0, TAU); g.fill();
        } else { if (through) pulse(p.action); p.done = true; }
      }
      shots = shots.filter(p => !p.done);
      for (const p of sparks) {
        p.t += dt; p.vx *= .965; p.vy *= .965; p.x += p.vx * dt; p.y += p.vy * dt;
        g.strokeStyle = `rgba(${p.c},${Math.max(0, 1 - p.t / p.life)})`; g.lineWidth = 1.6;
        g.beginPath(); g.moveTo(p.x, p.y); g.lineTo(p.x - p.vx * .035, p.y - p.vy * .035); g.stroke();
      }
      sparks = sparks.filter(p => p.t < p.life);
    }
    function tick(time, delta) { size(); if (W) draw(time, Math.min(.05, delta / 1000)); }
    function sync(on) {
      if (on !== undefined) canvas.dataset.on = on ? "1" : "";
      const go = Boolean(canvas.dataset.on) && !reduced.matches;
      if (go && !running) gsap.ticker.add(tick);
      if (!go && running) gsap.ticker.remove(tick);
      running = go;
      if (!go && canvas.dataset.on) { size(); if (W) draw(1, 0); }
    }
    new IntersectionObserver(es => sync(es[es.length - 1].isIntersecting)).observe(canvas);
    new ResizeObserver(() => { if (reduced.matches) sync(); }).observe(canvas);
    reduced.addEventListener("change", () => sync());
    return { emit, impact, pulse, get active() { return running; }, get geo() { return { cx, cy, R, W, H }; } };
  }

  const main = stage(document.getElementById("stage")), sim = stage(document.getElementById("simstage"));
  const $ = id => document.getElementById(id);

  // Simulateur : le paquet vole jusqu'au bouclier ; le verdict apparaît à l'impact.
  let tl;
  const REVEAL = ["#verdict", "#meter", ".cols article"];
  function launch(payload) {
    if (innerWidth <= 980) $("simstage").scrollIntoView({ block: "center", behavior: still() ? "auto" : "smooth" });
    if (tl) tl.kill();
    gsap.set(REVEAL, { opacity: 1, y: 0, scale: 1 });
    if (still()) return;
    $("chip").textContent = payload.slice(0, 48) || "(vide)";
    const { cx, cy, R, H } = sim.geo;
    if (!cx) return;
    gsap.set("#chip", { x: 12, y: H * .5 - 17, scale: 1, opacity: 1, rotation: 0 });
    tl = gsap.timeline().to("#chip", { x: Math.max(12, cx - R - $("chip").offsetWidth - 70), y: cy - 17, duration: .45, ease: "power3.out" });
  }
  function land(action) {
    if (tl) tl.kill();
    if (still() || !sim.geo.cx) { gsap.set("#chip", { opacity: 0 }); gsap.set(REVEAL, { opacity: 1, y: 0, scale: 1 }); return; }
    const { cx, cy, R } = sim.geo, w = $("chip").offsetWidth, through = action === "allowed" || action === "flagged";
    tl = gsap.timeline();
    tl.set(REVEAL, { opacity: 0 })
      .to("#chip", { x: Math.max(0, cx - R - w), y: cy - 17, scale: 1, opacity: 1, duration: .32, ease: "power3.in" })
      .add(() => sim.impact(cx - R, cy, action));
    if (through) tl.to("#chip", { x: cx - w / 2, scale: .15, opacity: 0, duration: .4, ease: "power2.in" }).add(() => sim.pulse(action));
    else tl.to("#chip", { x: "-=70", y: "+=40", rotation: -10, scale: .8, opacity: 0, duration: .5, ease: "power3.out" });
    tl.fromTo("#verdict", { opacity: 0, scale: .94 }, { opacity: 1, scale: 1, duration: .4, ease: "expo.out" }, "<.05")
      .fromTo("#meter", { opacity: 0 }, { opacity: 1, duration: .3 }, "<.1")
      .fromTo(".cols article", { opacity: 0, y: 22 }, { opacity: 1, y: 0, duration: .5, stagger: .08, ease: "expo.out" }, "<");
  }

  function count(id, n, format) {
    const e = $(id), from = e._n || 0;
    if (e._tw) e._tw.kill();
    e._n = n;
    if (still() || from === n) { e.textContent = format(n); return; }
    const o = { v: from };
    e._tw = gsap.to(o, { v: n, duration: .8, ease: "expo.out", onUpdate: () => { e.textContent = format(o.v); }, onComplete: () => { e.textContent = format(n); } });
  }
  function enter(page) {
    if (still()) return;
    const items = page.querySelectorAll("[data-in]");
    gsap.killTweensOf(items);
    gsap.fromTo(items, { opacity: 0, y: 36 }, { opacity: 1, y: 0, duration: .7, stagger: .06, ease: "expo.out", clearProps: "transform,opacity" });
    const title = page.querySelectorAll(".hero h2 span");
    if (title.length) gsap.fromTo(title, { yPercent: 110 }, { yPercent: 0, duration: 1, stagger: .1, ease: "expo.out" });
  }
  function grow(e, from, axis) { if (!still()) gsap.fromTo(e, { [axis]: from, transformOrigin: axis === "scaleX" ? "0% 50%" : "50% 100%" }, { [axis]: 1, duration: .7, ease: "expo.out" }); }
  function slide(els) { if (!still() && els.length) gsap.from(els, { x: -40, opacity: 0, duration: .5, stagger: .05, ease: "expo.out" }); }
  function drawer(e) { if (!still()) gsap.fromTo(e, { xPercent: 100 }, { xPercent: 0, duration: .45, ease: "expo.out" }); }

  // Indicateur de navigation
  function indicator(a) {
    const v = { x: a.offsetLeft, scaleX: a.offsetWidth / 100, duration: still() ? 0 : .45, ease: "expo.out" };
    gsap.to("#pill", v);
  }
  // Lumière qui suit le pointeur sur les cartes
  addEventListener("pointermove", ev => {
    const p = ev.target instanceof Element && ev.target.closest(".panel");
    if (!p) return;
    const r = p.getBoundingClientRect();
    p.style.setProperty("--mx", ev.clientX - r.left + "px"); p.style.setProperty("--my", ev.clientY - r.top + "px");
  }, { passive: true });

  return { emit: a => { for (const s of [main, sim]) if (s.active) s.emit(a); }, launch, land, count, enter, grow, slide, drawer, indicator };
})();
