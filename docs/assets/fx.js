/* Effects: network canvas, topology, globe, layer story, pointer effects. */
(() => {
const $ = (s, c = document) => c.querySelector(s);
const $$ = (s, c = document) => [...c.querySelectorAll(s)];
const root = document.documentElement;
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches || root.dataset.fx === 'off';
const fine = matchMedia('(pointer: fine)').matches;
const light = () => root.dataset.theme === 'light';

/* run a frame loop only while the element is on screen and the tab is visible */
const loop = (el, fn) => {
  let on = false, id = 0;
  const tick = t => { fn(t); if (on && !calm) id = requestAnimationFrame(tick); };
  new IntersectionObserver(([e]) => { cancelAnimationFrame(id); on = e.isIntersecting; if (on) id = requestAnimationFrame(tick); }).observe(el);
};
const fit = (cv, then) => {
  const g = cv.getContext('2d');
  const size = () => { const d = Math.min(devicePixelRatio || 1, 2), w = cv.offsetWidth, h = cv.offsetHeight; cv.width = w * d; cv.height = h * d; g.setTransform(d, 0, 0, d, 0, 0); then(w, h); };
  new ResizeObserver(size).observe(cv); size();
  return g;
};

/* effects switch */
$$('.fx-btn').forEach(b => {
  b.textContent = root.dataset.fx === 'off' ? 'Turn effects on' : 'Turn effects off';
  b.onclick = () => { try { localStorage.setItem('lac-fx', root.dataset.fx === 'off' ? 'on' : 'off'); } catch {} location.reload(); };
});
const boot = $('.boot');
if (boot) { boot.onclick = () => boot.remove(); setTimeout(() => boot.remove(), 1700); }

/* hero network with travelling packets */
const net = $('#net');
if (net) {
  let w = 0, h = 0, nodes = [], packets = [], mx = -999, my = -999;
  const g = fit(net, (W, H) => {
    w = W; h = H;
    nodes = Array.from({ length: Math.min(64, w * h / 15000 | 0) }, () => ({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random() - .5) * .22, vy: (Math.random() - .5) * .22 }));
    packets = [];
  });
  const line = (a, b, alpha, rgb) => { g.strokeStyle = `rgba(${rgb},${alpha})`; g.beginPath(); g.moveTo(a.x, a.y); g.lineTo(b.x, b.y); g.stroke(); };
  loop(net, () => {
    const wire = light() ? '37,99,190' : '98,168,255', spark = light() ? '10,140,100' : '94,230,181';
    g.clearRect(0, 0, w, h); g.lineWidth = 1;
    const near = [];
    nodes.forEach((p, i) => {
      p.x = (p.x + p.vx + w) % w; p.y = (p.y + p.vy + h) % h;
      for (let j = i + 1; j < nodes.length; j++) {
        const q = nodes[j], d = Math.hypot(p.x - q.x, p.y - q.y);
        if (d < 130) { line(p, q, (1 - d / 130) * .35, wire); near.push([p, q]); }
      }
      const m = Math.hypot(p.x - mx, p.y - my);
      if (m < 180) line(p, { x: mx, y: my }, (1 - m / 180) * .8, spark);
      g.fillStyle = `rgba(${spark},.9)`; g.beginPath(); g.arc(p.x, p.y, 1.8, 0, 7); g.fill();
    });
    if (near.length && packets.length < 16 && Math.random() < .12) { const [a, b] = near[Math.random() * near.length | 0]; packets.push({ a, b, t: 0 }); }
    g.lineWidth = 2.2; g.lineCap = 'round';
    packets = packets.filter(k => (k.t += .016) < 1);
    packets.forEach(({ a, b, t }) => {
      if (Math.hypot(a.x - b.x, a.y - b.y) > 160) return;
      const at = u => ({ x: a.x + (b.x - a.x) * u, y: a.y + (b.y - a.y) * u });
      const head = at(t), tail = at(Math.max(0, t - .3)), grad = g.createLinearGradient(tail.x, tail.y, head.x + .1, head.y);
      grad.addColorStop(0, `rgba(${spark},0)`); grad.addColorStop(1, `rgba(${spark},1)`);
      g.strokeStyle = grad; g.beginPath(); g.moveTo(tail.x, tail.y); g.lineTo(head.x, head.y); g.stroke();
      g.fillStyle = `rgba(${spark},.25)`; g.beginPath(); g.arc(head.x, head.y, 6, 0, 7); g.fill();
    });
  });
  net.parentElement.addEventListener('pointermove', e => { const r = net.getBoundingClientRect(); mx = e.clientX - r.left; my = e.clientY - r.top; });
  net.parentElement.addEventListener('pointerleave', () => mx = my = -999);
}

/* live topology */
const topo = $('#topology');
if (topo) {
  const layer = $('.packets', topo), status = $('.topo-status'), pcs = $$('.node[data-pc]', topo);
  const up = $('#w-up', topo), downs = $$('.down', topo);
  const flying = new Set();
  let run = 0;
  const send = (path, { back = false, stop = 1, color = '#2fd3a2', ms = 700 } = {}) => new Promise(done => {
    if (calm) return done();
    const dots = [5.5, 4.2, 3.2, 2.2].map((r, i) => {
      const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      c.setAttribute('r', r); c.setAttribute('fill', color); c.setAttribute('opacity', 1 - i * .23); layer.append(c); return c;
    });
    flying.add({ path, dots, back, stop, ms, t0: null, done });
  });
  loop(topo, t => flying.forEach(p => {
    p.t0 ??= t;
    const k = Math.min(1, (t - p.t0) / p.ms), len = p.path.getTotalLength();
    p.dots.forEach((d, i) => {
      const u = Math.max(0, k - i * .05) * p.stop, pt = p.path.getPointAtLength((p.back ? 1 - u : u) * len);
      d.setAttribute('cx', pt.x); d.setAttribute('cy', pt.y);
    });
    if (k === 1) { p.dots.forEach(d => d.remove()); flying.delete(p); p.done(); }
  }));
  const mark = (i, cls, text) => { pcs[i].classList.remove('ok', 'warn'); if (cls) pcs[i].classList.add(cls); $('.sub', pcs[i]).textContent = text; };
  const kind = i => pcs[i].dataset.pc;
  const flows = {
    async ping(id) {
      status.textContent = 'Discovery: probing all five addresses…';
      pcs.forEach((_, i) => mark(i, '', 'probing'));
      await send(up);
      await Promise.all(downs.map(async (d, i) => {
        await send(d);
        if (id !== run) return;
        if (kind(i) === 'off') return mark(i, '', 'no reply');
        await send(d, { back: true });
        mark(i, 'ok', 'online');
      }));
      await send(up, { back: true });
      if (id === run) status.textContent = 'Discovery done: 4 online, 1 no reply. Online does not yet mean manageable.';
    },
    async act(id) {
      status.textContent = 'Action: sending a request to the online hosts…';
      await send(up);
      await Promise.all(downs.map(async (d, i) => {
        if (kind(i) === 'off') return;
        if (kind(i) === 'blocked') { await send(d, { stop: .62, color: '#f29a23' }); if (id === run) mark(i, 'warn', 'RPC blocked'); return send(d, { back: true, color: '#f29a23' }); }
        await send(d); if (id === run) mark(i, 'ok', 'request sent'); await send(d, { back: true });
      }));
      await send(up, { back: true });
      if (id === run) status.textContent = 'Result: 3 requests sent, 1 blocked by the firewall. Each host reports separately.';
    }
  };
  $$('[data-flow]').forEach(b => b.onclick = () => {
    flows[b.dataset.flow](++run);
    if (calm) status.textContent = 'Effects are off: nodes update without moving packets.';
  });
  new IntersectionObserver(([e], o) => { if (e.isIntersecting) { o.disconnect(); flows.ping(++run); } }, { threshold: .35 }).observe(topo);
}

/* exploded layer story */
const story = $('.story');
if (story) {
  const plates = $$('.plate', story), items = $$('li', story), box = $('.plates', story);
  const update = () => {
    const r = story.getBoundingClientRect(), span = r.height - innerHeight;
    const p = span > 40 && !calm ? Math.min(1, Math.max(0, -r.top / span)) : 1;
    box.style.setProperty('--p', Math.min(1, p * 2.2));
    const at = Math.min(items.length - 1, Math.floor(p * items.length));
    items.forEach((li, i) => li.classList.toggle('on', i === at));
    plates.forEach(el => el.classList.toggle('on', +el.dataset.i === at));
  };
  addEventListener('scroll', () => requestAnimationFrame(update), { passive: true });
  addEventListener('resize', update); update();
}

/* rotating network globe behind the call to action (drag to spin) */
$$('.cta').forEach(cta => {
  const cv = document.createElement('canvas'); cv.className = 'globe'; cv.setAttribute('aria-hidden', 'true'); cta.prepend(cv);
  const N = 220, pts = Array.from({ length: N }, (_, i) => { const y = 1 - 2 * (i + .5) / N, r = Math.sqrt(1 - y * y), a = i * 2.39996; return [Math.cos(a) * r, y, Math.sin(a) * r]; });
  const arcs = Array.from({ length: 14 }, (_, i) => [pts[(i * 37) % N], pts[(i * 83 + 19) % N], i / 14]);
  let w = 0, h = 0, rot = 0, drag = null;
  const g = fit(cv, (W, H) => { w = W; h = H; });
  const draw = (t = 0) => {
    if (drag === null) rot += .0025;
    g.clearRect(0, 0, w, h);
    const R = Math.max(h * .62, 150), cs = Math.cos(rot), sn = Math.sin(rot), rgb = light() ? '15,122,90' : '94,230,181';
    const at = ([x, y, z], lift = 1) => { const X = x * cs - z * sn, Z = x * sn + z * cs; return { x: w / 2 + X * R * lift, y: h / 2 + y * R * lift, z: Z }; };
    pts.forEach(p => { const q = at(p); g.fillStyle = `rgba(${rgb},${.18 + (q.z + 1) * .32})`; g.beginPath(); g.arc(q.x, q.y, 1.1 + (q.z + 1) * .7, 0, 7); g.fill(); });
    arcs.forEach(([a, b, off]) => {
      const mix = u => { const v = a.map((c, i) => c + (b[i] - c) * u), n = Math.hypot(...v) || 1; return at(v.map(c => c / n), 1 + Math.sin(u * Math.PI) * .18); };
      g.strokeStyle = `rgba(${rgb},.22)`; g.beginPath();
      for (let u = 0; u <= 1.001; u += .05) { const q = mix(u); u ? g.lineTo(q.x, q.y) : g.moveTo(q.x, q.y); }
      g.stroke();
      const q = mix((t / 3200 + off) % 1); g.fillStyle = `rgba(${rgb},1)`; g.shadowColor = `rgb(${rgb})`; g.shadowBlur = 12; g.beginPath(); g.arc(q.x, q.y, 3, 0, 7); g.fill(); g.shadowBlur = 0;
    });
  };
  loop(cv, draw);
  cv.onpointerdown = e => { drag = e.clientX; cv.setPointerCapture(e.pointerId); };
  cv.onpointermove = e => { if (drag !== null) { rot -= (e.clientX - drag) * .006; drag = e.clientX; if (calm) draw(); } };
  cv.onpointerup = cv.onpointercancel = () => drag = null;
});

/* split headings into words for the staggered reveal */
$$('.head h2').forEach(h => {
  const words = h.textContent.trim().split(/\s+/);
  h.replaceChildren(...words.flatMap((word, i) => { const s = document.createElement('span'); s.className = 'w'; s.style.setProperty('--w', i); s.textContent = word; return i ? [' ', s] : [s]; }));
});

/* pointer: light glow, 3D tilt, magnetic buttons */
if (fine && !calm) {
  const glow = document.createElement('div'); glow.className = 'glow'; glow.setAttribute('aria-hidden', 'true'); document.body.append(glow);
  addEventListener('pointermove', e => { glow.style.opacity = 1; glow.style.translate = `${e.clientX}px ${e.clientY}px`; }, { passive: true });
  document.addEventListener('pointerleave', () => glow.style.opacity = 0);
  const rel = (el, e) => { const r = el.getBoundingClientRect(); return [(e.clientX - r.left) / r.width - .5, (e.clientY - r.top) / r.height - .5, r.width]; };
  $$('.card').forEach(c => {
    c.addEventListener('pointermove', e => { const [x, y, w] = rel(c, e), max = w > 700 ? 2.5 : 6; c.style.rotate = `${-y} ${x} 0 ${Math.hypot(x, y) * max * 1.6}deg`; });
    c.addEventListener('pointerleave', () => c.style.rotate = '');
  });
  $$('.button').forEach(b => {
    b.addEventListener('pointermove', e => { const [x, y] = rel(b, e); b.style.setProperty('--mx', `${x * 10}px`); b.style.setProperty('--my', `${y * 8}px`); });
    b.addEventListener('pointerleave', () => { b.style.removeProperty('--mx'); b.style.removeProperty('--my'); });
  });
}
})();
