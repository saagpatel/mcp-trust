// The MCP boom, week by week. No libraries, no outside requests. Names from the
// registry are strangers' text: they only ever reach the page through textContent.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const fmt = (n) => n.toLocaleString('en-US');
  const make = (tag, cls, ...kids) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    e.append(...kids);
    return e;
  };
  const PAGE = 100;
  const BASE = '/boom/';
  let H, G, C, pos, view, token = 0, k = 0, selected = -1, queued = false, opener = null, timer = null;
  const files = new Map();
  const topIds = new Set();
  const canvas = $('bubbles');
  const ctx = canvas.getContext('2d');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');

  const day = (iso) =>
    new Date(iso).toLocaleDateString('en-US', { timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric' });
  const when = (f) =>
    f.partial
      ? `${day(f.t)}, ${f.t.slice(11, 16)} UTC (partial week, the time of the read)`
      : `Sunday ${day(f.t)}, 00:00 UTC`;

  function layout() {
    const peaks = C.map((a) => a.reduce((m, v) => Math.max(m, v), 0));
    const order = peaks.map((_, i) => i).filter((i) => peaks[i] > 0).sort((a, b) => peaks[b] - peaks[a]);
    const placed = [];
    pos = G.map(() => null);
    const first = Math.sqrt(peaks[order[0]]);
    const step = first / 30;
    for (const i of order) {
      const r = Math.sqrt(peaks[i]);
      let spot = null;
      for (let t = 0; t < 400000 && !spot; t++) {
        const x = step * Math.sqrt(t) * Math.cos(t * 2.39996);
        const y = step * Math.sqrt(t) * Math.sin(t * 2.39996);
        if (placed.every((p) => Math.hypot(p.x - x, p.y - y) >= p.r + r + first * 0.01)) spot = { x, y, r };
      }
      spot = spot || { x: first * 6, y: 0, r };
      placed.push(spot);
      pos[i] = spot;
    }
    const xs = placed.flatMap((p) => [p.x - p.r, p.x + p.r]);
    const ys = placed.flatMap((p) => [p.y - p.r, p.y + p.r]);
    view = { x0: Math.min(...xs), x1: Math.max(...xs), y0: Math.min(...ys), y1: Math.max(...ys) };
  }

  const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  function fit() {
    const ratio = window.devicePixelRatio || 1;
    const w = canvas.clientWidth;
    const h = Math.max(260, Math.min(w * 0.7, 560));
    canvas.style.height = `${h}px`;
    canvas.width = Math.round(w * ratio);
    canvas.height = Math.round(h * ratio);
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    draw();
  }
  const scale = () =>
    Math.min(canvas.clientWidth / (view.x1 - view.x0), parseFloat(canvas.style.height) / (view.y1 - view.y0)) * 0.96;
  const place = (p) => {
    const s = scale();
    return {
      x: canvas.clientWidth / 2 + (p.x - (view.x0 + view.x1) / 2) * s,
      y: parseFloat(canvas.style.height) / 2 + (p.y - (view.y0 + view.y1) / 2) * s,
      s,
    };
  };

  function draw() {
    if (!pos) return;
    ctx.clearRect(0, 0, canvas.clientWidth, canvas.clientHeight);
    const hues = css('--bubble-lightness');
    G.forEach((g, i) => {
      const v = C[i][k];
      if (!v || !pos[i]) return;
      const at = place(pos[i]);
      const r = Math.max(0.8, Math.sqrt(v) * at.s);
      ctx.beginPath();
      ctx.arc(at.x, at.y, r, 0, 2 * Math.PI);
      ctx.fillStyle = i === G.length - 1 ? css('--others') : `hsl(${(i * 47) % 360} 55% ${hues})`;
      ctx.fill();
      if (i === selected) {
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = css('--ink');
        ctx.stroke();
      }
    });
  }

  function numberButton(value, label, onclick) {
    const b = make('button', 'num', fmt(value));
    b.type = 'button';
    b.setAttribute('aria-label', `${fmt(value)} ${label}. Open the rows.`);
    b.addEventListener('click', () => onclick(b));
    return b;
  }

  function render() {
    queued = false;
    const f = H.frames[k];
    $('when').textContent = when(f);
    $('week').setAttribute('aria-valuetext', when(f));
    $('week').value = String(k);
    const total = $('total');
    total.replaceChildren(numberButton(H.total.c[k], 'servers listed', () => focusTable()));
    $('arrived').replaceChildren(numberButton(H.total.a[k], 'servers arrived', (b) => openRows('arrived', null, b)));
    $('left').replaceChildren(numberButton(H.total.d[k], 'servers left', (b) => openRows('left', null, b)));
    const order = G.map((_, i) => i).filter((i) => C[i][k] > 0).sort((a, b) => C[b][k] - C[a][k]);
    const body = $('top').querySelector('tbody');
    body.replaceChildren();
    for (const i of order.slice(0, 12)) {
      const name = i === G.length - 1 ? `Everyone else (${fmt(H.other_publishers)} publishers)` : G[i].id;
      const row = make('tr', i === selected ? 'sel' : '', make('th', null, name));
      row.firstChild.setAttribute('scope', 'row');
      const cells = [
        numberButton(C[i][k], `servers listed by ${name}`, (b) => openRows('present', i, b)),
        G[i].a[k] ? numberButton(G[i].a[k], `arrived for ${name}`, (b) => openRows('arrived', i, b)) : '0',
        G[i].d[k] ? numberButton(G[i].d[k], `left for ${name}`, (b) => openRows('left', i, b)) : '0',
      ];
      for (const c of cells) row.append(make('td', 'n', c));
      body.append(row);
    }
    canvas.setAttribute('aria-label', `Publisher bubbles for ${when(f)}: ${fmt(H.total.c[k])} servers.`);
    draw();
  }

  function setWeek(next) {
    k = Math.max(0, Math.min(H.frames.length - 1, next));
    if (!queued) {
      queued = true;
      requestAnimationFrame(render);
    }
  }
  window.__replay = { setWeek, render: () => render(), frames: () => H.frames.length };

  function focusTable() {
    const t = $('top');
    t.scrollIntoView({ block: 'start' });
    t.focus();
  }

  async function load(path) {
    if (!files.has(path)) {
      files.set(path, fetch(path).then((r) => {
        if (!r.ok) throw new Error(String(r.status));
        return r.json();
      }));
    }
    try {
      return await files.get(path);
    } catch (e) {
      files.delete(path);
      throw e;
    }
  }
  const pad = (n) => String(n).padStart(3, '0');
  const inGroup = (name, i) => {
    const pub = name.split('/', 1)[0];
    return i === null || (i === G.length - 1 ? !topIds.has(pub) : pub === G[i].id);
  };

  async function openRows(kind, i, button) {
    opener = button;
    const mine = ++token;
    const k0 = k;
    const panel = $('rows');
    const head = $('rows-title');
    const list = $('rows-list');
    const more = $('rows-more');
    const who = i === null ? 'everyone' : G[i].id;
    const f = H.frames[k0];
    list.replaceChildren();
    more.hidden = true;
    panel.hidden = false;
    $('rows-note').textContent = '';
    head.textContent = 'Loading rows...';
    head.focus();
    let rows;
    try {
      if (kind === 'present') {
        if (i === G.length - 1) {
          head.textContent = `${fmt(C[i][k0])} servers from ${fmt(H.other_publishers)} smaller publishers`;
          $('rows-note').textContent = 'Their names are in the weekly lists of arrivals and departures. Use the arrived and left numbers.';
          return;
        }
        const data = await load(`${BASE}rows/pub-${pad(i)}.json`);
        if (mine !== token) return;
        rows = data.servers.filter(([, b, d]) => b <= k0 && (d < 0 || d > k0)).map(([n, b]) => [n ? `${G[i].id}/${n}` : G[i].id, `first published by ${day(H.frames[b].t)}`]);
        head.textContent = `${fmt(rows.length)} servers listed by ${who}, ${when(f)}`;
      } else {
        const data = await load(`${BASE}rows/week-${pad(k0)}.json`);
        if (mine !== token) return;
        const src = kind === 'arrived' ? data.arrivals : data.departures;
        rows = src.filter((r) => inGroup(r[0], i)).map((r) => (kind === 'arrived' ? [r[0], `first published ${r[1]}, ${r[2]} version(s)`] : [r[0], `marked deleted ${r[1]} (${r[2]} time)`]));
        head.textContent = `${fmt(rows.length)} servers ${kind === 'arrived' ? 'arrived' : 'left'}, ${who}, in the week before ${when(f)}`;
      }
    } catch (e) {
      if (mine !== token) return;
      head.textContent = 'These rows could not be loaded.';
      return;
    }
    let shown = 0;
    const next = () => {
      for (const [name, note] of rows.slice(shown, shown + PAGE)) list.append(make('li', null, make('span', 'name', name), ` ${note}`));
      shown = Math.min(rows.length, shown + PAGE);
      more.hidden = shown >= rows.length;
      more.textContent = `Show ${Math.min(PAGE, rows.length - shown)} more`;
    };
    more.onclick = next;
    if (!rows.length) $('rows-note').textContent = 'No rows for this number.';
    next();
  }

  function closeRows() {
    token++;
    $('rows').hidden = true;
    if (opener && document.contains(opener)) opener.focus();
    opener = null;
  }

  function stop() {
    clearInterval(timer);
    timer = null;
    $('play').textContent = 'Play';
    $('play').setAttribute('aria-pressed', 'false');
  }

  function init(history) {
    H = history;
    G = H.groups;
    const n = H.frames.length;
    C = G.map((g) => {
      const out = new Int32Array(n);
      let run = 0;
      for (let j = 0; j < n; j++) out[j] = run += g.a[j] - g.d[j];
      return out;
    });
    G.forEach((g, i) => i < G.length - 1 && topIds.add(g.id));
    k = n - 1;
    const week = $('week');
    week.max = String(n - 1);
    week.disabled = false;
    week.addEventListener('input', () => { stop(); setWeek(Number(week.value)); });
    $('prev').addEventListener('click', () => { stop(); setWeek(k - 1); });
    $('next').addEventListener('click', () => { stop(); setWeek(k + 1); });
    const play = $('play');
    play.hidden = reduced.matches;
    play.addEventListener('click', () => {
      if (timer) return stop();
      if (k >= n - 1) setWeek(0);
      play.textContent = 'Pause';
      play.setAttribute('aria-pressed', 'true');
      timer = setInterval(() => (k >= n - 1 ? stop() : setWeek(k + 1)), 160);
    });
    reduced.addEventListener('change', () => { play.hidden = reduced.matches; if (reduced.matches) stop(); });
    $('rows-close').addEventListener('click', closeRows);
    $('rows').addEventListener('keydown', (e) => e.key === 'Escape' && closeRows());
    canvas.addEventListener('click', (e) => {
      const box = canvas.getBoundingClientRect();
      const x = e.clientX - box.left, y = e.clientY - box.top;
      let best = -1, bestD = Infinity;
      G.forEach((_, i) => {
        if (!C[i][k] || !pos[i]) return;
        const at = place(pos[i]);
        const d = Math.hypot(at.x - x, at.y - y) - Math.max(0.8, Math.sqrt(C[i][k]) * at.s);
        if (d < 0 && d < bestD) { best = i; bestD = d; }
      });
      if (best >= 0) { selected = best; render(); openRows('present', best, canvas); }
    });
    matchMedia('(prefers-color-scheme: dark)').addEventListener('change', draw);
    new ResizeObserver(() => fit()).observe(canvas);
    layout();
    const a = H.frames[0], z = H.frames[n - 1];
    $('span').textContent = `From ${fmt(H.total.c[0])} servers on ${day(a.t)} to ${fmt(H.total.c[n - 1])} on ${day(z.t)}.`;
    $('ready').hidden = false;
    fit();
    render();
  }

  fetch(`${BASE}history.json`)
    .then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
    .then(init)
    .catch(() => { $('error').hidden = false; });
})();
