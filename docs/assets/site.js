/* LAN Admin Central — interactions. No libraries. All demo data is made up. */
(() => {
const $ = (s, c = document) => c.querySelector(s);
const $$ = (s, c = document) => [...c.querySelectorAll(s)];
const root = document.documentElement;
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches || root.dataset.fx === 'off';
const wait = ms => new Promise(r => setTimeout(r, calm ? 0 : ms));

/* theme, with a circular reveal where the browser supports it */
const themeBtn = $('.theme-toggle');
const label = () => themeBtn.setAttribute('aria-label', root.dataset.theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
function toggleTheme() {
  const apply = () => {
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('lac-theme', root.dataset.theme); } catch {}
    label();
  };
  if (!document.startViewTransition || calm) return apply();
  const r = themeBtn.getBoundingClientRect();
  document.startViewTransition(apply).ready.then(() => root.animate(
    { clipPath: [`circle(0 at ${r.x + 19}px ${r.y + 19}px)`, `circle(150% at ${r.x + 19}px ${r.y + 19}px)`] },
    { duration: 650, easing: 'ease-in-out', pseudoElement: '::view-transition-new(root)' })).catch(() => {});
}
label(); themeBtn.addEventListener('click', toggleTheme);

/* menu + sliding nav highlight */
const menuBtn = $('.menu-toggle'), nav = $('.nav-links'), pill = $('.nav-pill');
menuBtn.addEventListener('click', () => menuBtn.setAttribute('aria-expanded', nav.classList.toggle('open')));
$$('a', nav).forEach(a => a.addEventListener('pointerenter', () => {
  pill.style.cssText = `width:${a.offsetWidth}px;transform:translateX(${a.offsetLeft}px);opacity:1`;
}));
nav.addEventListener('pointerleave', () => pill.style.opacity = 0);

/* scroll: progress, header, back-to-top, screenshot tilt, timeline fill */
const bar = $('.progress'), top_ = $('.top'), frame = $('.frame'), line = $('.timeline');
let queued = false;
function onScroll() {
  queued = false;
  const y = scrollY, max = root.scrollHeight - innerHeight;
  bar.style.transform = `scaleX(${max > 0 ? y / max : 0})`;
  root.classList.toggle('scrolled', y > 40);
  top_.classList.toggle('show', y > 700);
  if (frame && !calm) {
    const p = Math.min(1, Math.max(0, (innerHeight - frame.getBoundingClientRect().top) / (innerHeight * .8)));
    frame.style.setProperty('--tilt', `${(1 - p) * 14}deg`);
  }
  if (line) {
    const r = line.getBoundingClientRect(), mark = innerHeight * .65;
    line.style.setProperty('--fill', Math.min(1, Math.max(0, (mark - r.top) / r.height)));
    $$('li', line).forEach(li => li.classList.toggle('lit', li.getBoundingClientRect().top < mark));
  }
}
addEventListener('scroll', () => { if (!queued) { queued = true; requestAnimationFrame(onScroll); } }, { passive: true });
addEventListener('resize', onScroll); onScroll();
top_.addEventListener('click', () => scrollTo({ top: 0 }));

/* reveal + counters */
function count(el) {
  const end = +el.dataset.count, t0 = performance.now();
  if (calm) return;
  const step = t => { const p = Math.max(0, Math.min(1, (t - t0) / 1200)); el.textContent = Math.round(end * (1 - (1 - p) ** 3)); if (p < 1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}
const io = new IntersectionObserver(es => es.forEach(e => {
  if (!e.isIntersecting) return;
  e.target.classList.add('in');
  $$('[data-count]', e.target).forEach(count);
  io.unobserve(e.target);
}), { threshold: .08 });
$$('.reveal').forEach(el => io.observe(el));

/* cursor spotlight */
$$('.card').forEach(c => c.addEventListener('pointermove', e => {
  const r = c.getBoundingClientRect();
  c.style.setProperty('--x', `${e.clientX - r.left}px`); c.style.setProperty('--y', `${e.clientY - r.top}px`);
}));

/* subnet demo */
const demo = $('#demo');
let scan = () => {};
if (demo) {
  const grid = $('.grid', demo), log = $('.log', demo), info = $('.inspect', demo), prog = $('.scanbar i', demo);
  const ready = [1, 12, 18, 23, 34, 41, 57, 66, 78, 90, 103, 117, 131, 150, 168, 187, 201, 226, 240];
  const limited = [29, 84, 142, 213];
  const hosts = new Map(), picked = new Set();
  let busy = false;
  const name = n => n === 1 ? 'DEMO-GATEWAY' : `DEMO-PC-${String(n).padStart(3, '0')}`;
  const say = (text, cls = '') => { const li = document.createElement('li'); li.textContent = text; li.className = cls; log.append(li); log.scrollTop = log.scrollHeight; };
  const sync = () => {
    $('[data-up]', demo).textContent = hosts.size;
    $('[data-sel]', demo).textContent = picked.size;
    $$('[data-run]', demo).forEach(b => b.disabled = busy || !picked.size);
    $$('[data-scan],[data-pick]', demo).forEach(b => b.disabled = busy);
  };
  const describe = n => info.textContent = `192.0.2.${n}  ${name(n)}. ` + (limited.includes(n) ? 'Online, but remote management is blocked.' : 'Online, management signals detected.');
  const blank = () => {
    hosts.clear(); picked.clear(); grid.textContent = '';
    for (let n = 0; n < 256; n++) { const s = document.createElement('span'); s.className = 'cell'; grid.append(s); }
  };
  scan = async () => {
    if (busy) return;
    busy = true; blank(); log.textContent = ''; sync();
    say('scan 192.0.2.0/24 started');
    for (let row = 0; row < 16; row++) {
      const cells = [...grid.children].slice(row * 16, row * 16 + 16);
      cells.forEach(c => c.classList.add('probe'));
      await wait(95);
      cells.forEach((c, i) => {
        const n = row * 16 + i; c.classList.remove('probe');
        if (!ready.includes(n) && !limited.includes(n)) return;
        const b = document.createElement('button');
        b.type = 'button'; b.className = `cell ${limited.includes(n) ? 'limited' : 'ready'}`;
        b.setAttribute('aria-label', `${name(n)}, 192.0.2.${n}`); b.setAttribute('aria-pressed', 'false');
        b.onpointerenter = b.onfocus = () => describe(n);
        b.onclick = () => {
          if (busy) return;
          picked.has(n) ? picked.delete(n) : picked.add(n);
          b.classList.toggle('selected'); b.setAttribute('aria-pressed', picked.has(n)); describe(n); sync();
        };
        c.replaceWith(b); hosts.set(n, b);
      });
      prog.style.transform = `scaleX(${(row + 1) / 16})`; sync();
    }
    say(`scan finished: ${hosts.size} hosts online`, 'ok');
    busy = false; sync();
    info.textContent = 'Tap a lit square to select a host, then run an action.';
  };
  $('[data-scan]', demo).onclick = () => scan();
  $('[data-pick]', demo).onclick = () => {
    hosts.forEach((b, n) => { if (!limited.includes(n)) { picked.add(n); b.classList.add('selected'); b.setAttribute('aria-pressed', 'true'); } });
    sync();
  };
  $$('[data-run]', demo).forEach(btn => btn.onclick = async () => {
    busy = true; sync(); say(`${btn.dataset.run}: ${picked.size} selected`);
    for (const n of [...picked].sort((a, b) => a - b)) {
      await wait(130);
      const b = hosts.get(n); b.classList.remove('done'); void b.offsetWidth; b.classList.add('done');
      limited.includes(n) ? say(`.${n} ${name(n)}: blocked (RPC not reachable)`, 'warn') : say(`.${n} ${name(n)}: request sent`, 'ok');
    }
    say('saved to audit log (demo)'); busy = false; sync();
  });
  blank(); sync();
  new IntersectionObserver((e, o) => { if (e[0].isIntersecting) { o.disconnect(); setTimeout(scan, 500); } }, { threshold: .25 }).observe(demo);
}

/* tabs (arrow keys supported) */
$$('[role=tablist]').forEach(list => {
  const tabs = $$('[role=tab]', list);
  const pick = t => { tabs.forEach(x => { x.setAttribute('aria-selected', x === t); x.tabIndex = x === t ? 0 : -1; }); list.dispatchEvent(new CustomEvent('pick', { detail: t })); };
  tabs.forEach((t, i) => {
    t.onclick = () => pick(t);
    t.onkeydown = e => {
      const d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
      if (d) { e.preventDefault(); const next = tabs[(i + d + tabs.length) % tabs.length]; next.focus(); pick(next); }
    };
  });
});
const actions = $('#action-tabs');
actions?.addEventListener('pick', e => $$('.panel').forEach(p => p.hidden = p.id !== e.detail.getAttribute('aria-controls')));
const shots = $('#shot-tabs');
shots?.addEventListener('pick', async e => {
  const t = e.detail, img = $('.shot img');
  img.classList.add('out'); await wait(230);
  img.src = t.dataset.src; img.alt = t.dataset.alt;
  $('#shot-caption').textContent = t.dataset.caption; $('.frame-bar span').textContent = t.textContent;
  img.decode().catch(() => {}).finally(() => img.classList.remove('out'));
});

/* lightbox */
const zooms = $$('[data-zoom]');
if (zooms.length) {
  const box = document.createElement('dialog');
  box.className = 'lightbox'; box.setAttribute('aria-label', 'Screenshot viewer');
  box.innerHTML = '<img alt=""><div class="bar"><button class="chip" data-d="-1">Previous</button><button class="chip" data-d="0">Close</button><button class="chip" data-d="1">Next</button></div>';
  document.body.append(box);
  const list = () => shots ? $$('[role=tab]', shots).map(t => [t.dataset.src, t.dataset.alt]) : zooms.map(z => [$('img', z).getAttribute('src'), $('img', z).alt]);
  let at = 0;
  const show = i => { const l = list(); at = (i + l.length) % l.length; [$('img', box).src, $('img', box).alt] = l[at]; };
  zooms.forEach((z, i) => z.onclick = () => { show(shots ? list().findIndex(x => x[0] === $('img', z).getAttribute('src')) : i); box.showModal(); });
  box.onclick = e => { const d = e.target.dataset.d; if (e.target === box || d === '0') box.close(); else if (d) show(at + +d); };
  box.onkeydown = e => { if (e.key === 'ArrowRight') show(at + 1); if (e.key === 'ArrowLeft') show(at - 1); };
}

/* "why did it fail" layer check */
const layers = $('#layers');
if (layers) {
  let run = 0;
  const go = async blocked => {
    const id = ++run, rows = $$('.layer', layers);
    rows.forEach(r => { r.classList.remove('pass', 'fail'); r.lastElementChild.textContent = 'waiting'; });
    for (const [i, r] of rows.entries()) {
      await wait(420); if (id !== run) return;
      const bad = blocked && i === 2;
      r.classList.add(bad ? 'fail' : 'pass'); r.lastElementChild.textContent = bad ? 'blocked by firewall' : r.dataset.ok;
      if (bad) { rows.slice(i + 1).forEach(x => x.lastElementChild.textContent = 'not reached'); return; }
    }
  };
  $$('[data-layers]').forEach(b => b.onclick = () => { $$('[data-layers]').forEach(x => x.setAttribute('aria-pressed', x === b)); go(b.dataset.layers === 'blocked'); });
  new IntersectionObserver((e, o) => { if (e[0].isIntersecting) { o.disconnect(); go(true); } }, { threshold: .4 }).observe(layers);
}

/* feature filter */
$$('[data-filter]').forEach(b => b.onclick = () => {
  const apply = () => {
    $$('[data-filter]').forEach(x => x.setAttribute('aria-pressed', x === b));
    $$('[data-group]').forEach(c => { c.hidden = b.dataset.filter !== 'all' && c.dataset.group !== b.dataset.filter; c.classList.add('in'); });
  };
  document.startViewTransition && !calm ? document.startViewTransition(apply) : apply();
});

/* terminal typing + copy */
const term = $('#term');
if (term) {
  const full = term.textContent, copyLabel = $('#copy').textContent;
  $('#copy').onclick = async e => {
    const b = e.currentTarget;
    try { await navigator.clipboard.writeText('cargo build --release'); b.textContent = 'Copied'; } catch { b.textContent = 'Select and copy'; }
    setTimeout(() => b.textContent = copyLabel, 1600);
  };
  if (!calm) new IntersectionObserver(async (e, o) => {
    if (!e[0].isIntersecting) return;
    o.disconnect(); term.textContent = '';
    for (const ch of full) { term.textContent += ch; await wait(24); }
  }, { threshold: .5 }).observe(term);
}

/* command palette: Ctrl/Cmd + K */
const pal = $('.palette'), input = $('input', pal), ul = $('ul', pal);
const go = url => () => location.href = url;
const cmds = [['Overview', go('./')], ['Features', go('./features.html')], ['Screenshots', go('./screenshots.html')], ['How it works', go('./workflow.html')], ['Security', go('./security.html')],
  ['Download latest release', go('https://github.com/CodeRiper/Lan-Admin-Central/releases/latest')], ['Open GitHub repository', go('https://github.com/CodeRiper/Lan-Admin-Central')],
  ['Run the demo scan', () => { if (demo) { demo.scrollIntoView({ block: 'center' }); scan(); } else location.href = './#demo'; }], ['Switch light / dark theme', toggleTheme]];
let hits = [], sel = 0;
const paint = () => {
  hits = cmds.filter(c => c[0].toLowerCase().includes(input.value.trim().toLowerCase())); sel = Math.min(sel, Math.max(0, hits.length - 1));
  ul.replaceChildren(...hits.map((c, i) => { const li = document.createElement('li'), b = document.createElement('button'); b.type = 'button'; b.textContent = c[0]; if (i === sel) b.className = 'on'; b.onclick = () => { pal.close(); c[1](); }; li.append(b); return li; }));
  if (!hits.length) ul.innerHTML = '<li style="padding:12px">No match. Try “features” or “download”.</li>';
};
const openPal = () => { if (pal.open) return pal.close(); input.value = ''; sel = 0; paint(); pal.showModal(); input.focus(); };
$('.search-btn').onclick = openPal;
addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPal(); } });
input.oninput = () => { sel = 0; paint(); };
input.onkeydown = e => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); sel = (sel + (e.key === 'ArrowDown' ? 1 : -1) + hits.length) % (hits.length || 1); paint(); }
  if (e.key === 'Enter' && hits[sel]) { pal.close(); hits[sel][1](); }
};
pal.onclick = e => { if (e.target === pal) pal.close(); };
})();
