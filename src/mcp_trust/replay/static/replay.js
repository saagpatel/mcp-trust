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
  let table = [];
  const files = new Map();
  const topIds = new Set();
  // Control and format characters (right-to-left marks and the like) would reorder or hide text:
  // show each one as <U+XXXX> instead.
  const visible = (s) =>
    String(s).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);
  const nameEl = (text) => {
    const e = make('span', 'name', visible(text));
    e.title = visible(text);
    return e;
  };
  const clip = (s, n = 80) => (s.length > n ? `${s.slice(0, n)}…` : s);
  let lastCell = null;
  let lastOrder = [];
  const isInt = (v) => Number.isInteger(v);
  const intArray = (a, n) => Array.isArray(a) && a.length === n && a.every(isInt);
  function check(h) {
    if (!h || h.schema !== 2 || !Array.isArray(h.frames) || h.frames.length < 1) return false;
    const n = h.frames.length;
    if (!h.frames.every((f) => f && typeof f.t === 'string' && !Number.isNaN(Date.parse(f.t)))) return false;
    if (!h.total || !intArray(h.total.c, n) || !intArray(h.total.a, n) || !intArray(h.total.d, n)) return false;
    if (!intArray(h.publishers, n) || !intArray(h.other_publishers, n)) return false;
    if (!Array.isArray(h.groups) || h.groups.length < 1) return false;
    return h.groups.every((g) => g && typeof g.id === 'string' && intArray(g.a, n) && intArray(g.d, n));
  }
  const canvas = $('bubbles');
  const ctx = canvas.getContext('2d');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');

  const day = (iso) =>
    new Date(iso).toLocaleDateString('en-US', { timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric' });
  const when = (f) =>
    f.partial
      ? `${day(f.t)}, ${f.t.slice(11, 16)} (partial week, the time of the read)`
      : `Sunday ${day(f.t)}, 00:00`;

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

  function buildTable() {
    const body = $('top').querySelector('tbody');
    table = G.map((g, i) => {
      const last = i === G.length - 1;
      const th = make('th', null);
      th.setAttribute('scope', 'row');
      const label = last ? make('span', 'name full', '') : nameEl(g.id);
      th.append(label);
      const cells = ['c', 'a', 'd'].map((kind) => {
        const button = make('button', 'num', '0');
        button.type = 'button';
        const zero = make('span', 'zero', '0');
        const td = make('td', 'n', button, zero);
        return { kind, button, zero, td, shown: -1 };
      });
      cells.forEach((c) => { c.button.dataset.cell = `${i}:${c.kind}`; });
      const tr = make('tr', '', th, ...cells.map((c) => c.td));
      cells[0].button.addEventListener('click', () => openRows('present', i, cells[0].button));
      cells[1].button.addEventListener('click', () => openRows('arrived', i, cells[1].button));
      cells[2].button.addEventListener('click', () => openRows('left', i, cells[2].button));
      body.append(tr);
      return { tr, label, cells, last, name: last ? '' : visible(g.id), shown: '' };
    });
  }

  function updateTable() {
    const had = $('top').contains(document.activeElement);
    const keep = (had && document.activeElement.dataset && document.activeElement.dataset.cell) || lastCell;
    const wording = { c: 'servers listed by', a: 'servers arrived for', d: 'servers left for' };
    const order = [];
    G.forEach((g, i) => {
      const t = table[i];
      const values = { c: C[i][k], a: g.a[k], d: g.d[k] };
      const live = values.c > 0 || values.a > 0 || values.d > 0;
      t.tr.hidden = !live;
      if (!live) return;
      order.push(i);
      const label = t.last ? `Other publishers (${fmt(H.other_publishers[k])}), together` : t.name;
      if (t.shown !== label) {
        t.shown = label;
        if (t.last) {
          t.label.textContent = label;
          t.label.title = label;
        }
      }
      t.tr.className = i === selected ? 'sel' : '';
      for (const cell of t.cells) {
        const v = values[cell.kind];
        if (cell.shown !== v) {
          cell.shown = v;
          cell.button.textContent = fmt(v);
          cell.button.setAttribute('aria-label', `${fmt(v)} ${wording[cell.kind]} ${label}. Open the rows.`);
        }
        cell.button.hidden = v === 0;
        cell.zero.hidden = v !== 0;
      }
    });
    order.sort((x, y) => C[y][k] - C[x][k] || x - y);
    const same = order.length === lastOrder.length && order.every((v, n) => v === lastOrder[n]);
    if (!same) $('top').querySelector('tbody').append(...order.map((i) => table[i].tr));
    lastOrder = order;
    const now = document.activeElement;
    // A hidden row or button gives up focus only at the next style pass, so check it by hand.
    if (had && (!$('top').contains(now) || now.hidden || now.closest('tr')?.hidden)) {
      const [row] = (keep || '').split(':').map(Number);
      const same = keep ? document.querySelector(`#top button[data-cell="${keep}"]`) : null;
      const sameRow = table[row] && table[row].tr.hidden === false ? table[row].tr.querySelector('button:not([hidden])') : null;
      const again = same && !same.hidden && !same.closest('tr').hidden ? same : sameRow;
      if (again) again.focus({ preventScroll: true });
      else focusTable();
    }
  }

  function render() {
    queued = false;
    const f = H.frames[k];
    $('when').textContent = when(f);
    $('week').setAttribute('aria-valuetext', when(f));
    $('week').value = String(k);
    $('total').replaceChildren(numberButton(H.total.c[k], 'servers listed', () => focusTable()));
    $('arrived').replaceChildren(numberButton(H.total.a[k], 'servers arrived', (b) => openRows('arrived', null, b)));
    $('left').replaceChildren(numberButton(H.total.d[k], 'servers left', (b) => openRows('left', null, b)));
    updateTable();
    canvas.setAttribute('aria-label', `Publisher bubbles for ${when(f)}: ${fmt(H.total.c[k])} servers. The same numbers are in the table below.`);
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
    t.focus({ preventScroll: true });
    t.scrollIntoView({ block: 'nearest' });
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
    const who = i === null ? 'everyone' : i === G.length - 1 ? 'the other publishers' : clip(visible(G[i].id));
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
          head.textContent = `${fmt(C[i][k0])} servers from ${fmt(H.other_publishers[k0])} other publishers, ${when(f)}`;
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
      for (const [name, note] of rows.slice(shown, shown + PAGE)) list.append(make('li', null, nameEl(name), ` ${note}`));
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
    if (opener && opener !== canvas && document.contains(opener) && !opener.hidden && !opener.closest('[hidden]')) opener.focus();
    else focusTable();
    opener = null;
  }

  function stop() {
    clearInterval(timer);
    timer = null;
    $('play').textContent = 'Play';
    $('play').setAttribute('aria-pressed', 'false');
  }

  function init(history) {
    $('loading').hidden = true;
    if (!check(history)) {
      $('error').textContent = 'The history file is not in the expected shape, so nothing is shown.';
      $('error').hidden = false;
      return;
    }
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
    $('top').addEventListener('focusin', (e) => { const b = e.target.closest && e.target.closest('button'); if (b && b.dataset.cell) lastCell = b.dataset.cell; });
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
    buildTable();
    layout();
    const a = H.frames[0], z = H.frames[n - 1];
    $('span').textContent = `From ${fmt(H.total.c[0])} servers on ${day(a.t)} to ${fmt(H.total.c[n - 1])} on ${day(z.t)}.`;
    if (z.partial && n > 1) {
      const hours = Math.round((Date.parse(z.t) - Date.parse(H.frames[n - 2].t)) / 3600000);
      $('last-step').textContent = `The last step ends at the moment of the read and covers only ${Math.floor(hours / 24)} days and ${hours % 24} hours.`;
    }
    $('ready').hidden = false;
    fit();
    render();
  }

  fetch(`${BASE}history.json`)
    .then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
    .then(init)
    .catch(() => { $('loading').hidden = true; $('error').textContent = 'The history file could not be loaded.'; $('error').hidden = false; });
})();
