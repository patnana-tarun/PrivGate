// app.js - PrivGate live dashboard.
// Polls /api/stats and /api/recent every 500 ms and the simulator's /raw
// (URL from /api/config) every 1 s. Every network or data error is caught:
// the page never throws and keeps showing the last good state, marked stale.
// All data is inserted with textContent (never innerHTML).
'use strict';

(() => {
  const STATS_MS = 500;
  const RAW_MS = 1000;
  const FETCH_TIMEOUT_MS = 2000;
  const STALL_MS = 4000;          // stats unchanged this long = gateway stalled
  const FEED_ITEMS = 8;
  const AI_ITEMS = 7;
  const SPARK_POINTS = 240;       // 2 min at 500 ms
  const MASK_TYPES = ['password', 'token', 'email', 'phone', 'card', 'vin', 'gps', 'id', 'ai'];
  const MASK_LABELS = { password: 'Password', token: 'Token', email: 'Email', phone: 'Phone',
    card: 'Card', vin: 'VIN', gps: 'GPS', id: 'ID', ai: 'AI' };

  const $ = (id) => document.getElementById(id);
  const fmtInt = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
  const fmt1 = new Intl.NumberFormat('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 });

  // ?theme=dark|light forces a theme (handy for recording the video).
  try {
    const theme = new URLSearchParams(location.search).get('theme');
    if (theme === 'dark' || theme === 'light') document.documentElement.dataset.theme = theme;
  } catch (e) { /* ignore */ }

  const state = {
    rawUrl: null,
    stats: null,
    lastChange: 0,
    lastSig: '',
    prevSample: null,
    rates: { pkts: 0, bytes: 0, masked: 0 },
    restarts: null,
    pid: null,
    uptime: null,
    p99: [],
    policyBusy: false,
    rawNodes: new Map(),
    cleanNodes: new Map(),
    aiNodes: new Map(),
  };

  // ------------------------------------------------------------ helpers
  function num(v, fallback = 0) {
    const n = typeof v === 'number' ? v : Number(v);
    return Number.isFinite(n) ? n : fallback;
  }
  function str(v, fallback = '') {
    return typeof v === 'string' ? v : (v === undefined || v === null ? fallback : String(v));
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function setText(id, text) {
    const e = typeof id === 'string' ? $(id) : id;
    if (e && e.textContent !== text) e.textContent = text;
  }
  async function getJson(url, timeoutMs = FETCH_TIMEOUT_MS, options = {}) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const resp = await fetch(url, { cache: 'no-store', signal: ctl.signal, ...options });
      let body = null;
      try { body = await resp.json(); } catch (e) { body = null; }
      return { ok: resp.ok, status: resp.status, body };
    } finally {
      clearTimeout(timer);
    }
  }
  function fmtUptime(s) {
    s = Math.max(0, Math.floor(num(s)));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
    const two = (x) => String(x).padStart(2, '0');
    return h > 0 ? `${h}:${two(m)}:${two(sec)}` : `${m}:${two(sec)}`;
  }
  function fmtTime(t) {
    const d = new Date(num(t) * 1000);
    if (!Number.isFinite(d.getTime()) || num(t) <= 0) return '';
    const two = (x) => String(x).padStart(2, '0');
    return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, '0')}`;
  }
  function fmtMicros(v) {
    v = num(v, NaN);
    if (!Number.isFinite(v)) return '–';
    return v >= 100 ? fmtInt.format(v) : fmt1.format(v);
  }
  function fmtCompact(v) {
    v = num(v);
    if (v >= 1e9) return fmt1.format(v / 1e9) + ' G';
    if (v >= 1e7) return fmt1.format(v / 1e6) + ' M';
    return fmtInt.format(v);
  }

  // Shared tooltip (bars, sparkline).
  const tip = $('tip');
  function showTip(text, x, y) {
    if (!tip) return;
    tip.textContent = text;
    tip.hidden = false;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.min(window.innerWidth - w - 8, Math.max(8, x + 12)) + 'px';
    tip.style.top = Math.max(8, y - h - 10) + 'px';
  }
  function hideTip() { if (tip) tip.hidden = true; }

  // ---------------------------------------------------- payload marking
  // Clean side: runs of 2+ '*' (and a masked VIN tail such as ZQX***...).
  const MASK_RE = /\*{2,}/g;
  // Raw side fallback when the simulator does not list its secrets.
  const RAW_RES = [
    /"(?:password|passwd|pass|pwd|token|access_token|refresh_token|secret|api_key|apikey|session|vin|email|phone|card|card_number|lat|lon|lng|gps|driver_id|user_id|username|user|client_id)"\s*:\s*"?([^",}\]]+)"?/gi,
    /\b(?:password|passwd|pwd|token|session|username|user|client_id)=([^&\s.]+)/gi,
    /\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+\/=-]{6,})/g,
    /(?:Cookie|Set-Cookie):\s*([^\s.][^.]*)/gi,
    /\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g,
    /\b([A-HJ-NPR-Z0-9]{17})\b/g,
  ];

  // Ranges [start, end) to highlight in text.
  function rawRanges(text, secrets) {
    const ranges = [];
    if (Array.isArray(secrets) && secrets.length) {
      for (const s of secrets) {
        const needle = str(s);
        if (needle.length < 2) continue;
        let i = text.indexOf(needle);
        while (i >= 0) { ranges.push([i, i + needle.length]); i = text.indexOf(needle, i + needle.length); }
      }
    } else {
      for (const re of RAW_RES) {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(text)) !== null) {
          if (m[0].length === 0) { re.lastIndex++; continue; }
          const g = m[1] !== undefined ? m[1] : m[0];
          const start = m.index + m[0].indexOf(g);
          if (g.length >= 2) ranges.push([start, start + g.length]);
        }
      }
    }
    return mergeRanges(ranges);
  }
  function cleanRanges(text) {
    const ranges = [];
    MASK_RE.lastIndex = 0;
    let m;
    while ((m = MASK_RE.exec(text)) !== null) ranges.push([m.index, m.index + m[0].length]);
    return ranges;
  }
  function mergeRanges(ranges) {
    ranges.sort((a, b) => a[0] - b[0]);
    const out = [];
    for (const r of ranges) {
      const last = out[out.length - 1];
      if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]);
      else out.push([r[0], r[1]]);
    }
    return out;
  }
  function markedText(container, text, ranges, cls) {
    let pos = 0;
    for (const [a, b] of ranges) {
      if (a > pos) container.appendChild(document.createTextNode(text.slice(pos, a)));
      container.appendChild(el('mark', cls, text.slice(a, b)));
      pos = b;
    }
    if (pos < text.length) container.appendChild(document.createTextNode(text.slice(pos)));
  }

  // ------------------------------------------------------------- feeds
  function itemKey(it) {
    return `${num(it.t)}|${str(it.src)}|${str(it.dst)}|${num(it.len)}|${str(it.text).slice(0, 40)}`;
  }
  function buildMsg(it, side) {
    const li = el('li', 'msg fresh');
    const meta = el('div', 'meta');
    meta.appendChild(el('span', 'proto', str(it.proto, '?').slice(0, 8).toUpperCase()));
    const route = `${str(it.src, '?')} → ${str(it.dst, '?')}`;
    meta.appendChild(el('span', 'route', route));
    const text = str(it.text !== undefined ? it.text : (it.payload !== undefined ? it.payload : it.raw));
    let ranges;
    if (side === 'raw') {
      ranges = rawRanges(text, it.secrets);
      if (ranges.length) meta.appendChild(el('span', 'badge badge-leak', `${ranges.length} exposed`));
    } else {
      ranges = cleanRanges(text);
      const masks = num(it.masks, ranges.length);
      if (masks > 0) meta.appendChild(el('span', 'badge badge-mask', `${masks} masked`));
      if (num(it.ai) > 0) meta.appendChild(el('span', 'badge badge-ai', `AI ${num(it.ai)}`));
    }
    meta.appendChild(el('span', 'time', fmtTime(it.t)));
    li.appendChild(meta);
    const pre = el('pre', 'payload');
    markedText(pre, text, ranges, side === 'raw' ? 'leak' : 'mask');
    li.appendChild(pre);
    li.dataset.count = String(ranges.length);
    li.addEventListener('animationend', () => li.classList.remove('fresh'), { once: true });
    return li;
  }
  function renderFeed(listId, items, cache, side) {
    const list = $(listId);
    if (!list) return 0;
    const shown = items.slice(-FEED_ITEMS).reverse();       // newest first
    const keys = shown.map(itemKey);
    const next = new Map();
    const firstRender = cache.size === 0 && list.childElementCount === 0;
    const nodes = keys.map((k, i) => {
      let node = cache.get(k);
      if (!node) {
        node = buildMsg(shown[i], side);
        if (firstRender) node.classList.remove('fresh');
      }
      next.set(k, node);
      return node;
    });
    const same = nodes.length === list.children.length && nodes.every((n, i) => list.children[i] === n);
    if (!same) list.replaceChildren(...nodes);
    cache.clear();
    for (const [k, v] of next) cache.set(k, v);
    return nodes.reduce((sum, n) => sum + num(n.dataset.count), 0);
  }
  function showEmpty(id, title, detail) {
    const box = $(id);
    if (!box) return;
    if (title === null) { box.hidden = true; return; }
    box.replaceChildren(el('b', null, title), document.createTextNode(detail));
    box.hidden = false;
  }

  // -------------------------------------------------------------- stats
  function setKpi(id, value, sub, cls) {
    const tile = $(id);
    if (!tile) return;
    setText(tile.querySelector('.k-value'), value);
    if (sub !== undefined) setText(tile.querySelector('.k-sub'), sub);
    tile.classList.remove('warn', 'bad');
    if (cls) tile.classList.add(cls);
  }
  function flash(node) {
    if (!node) return;
    node.classList.remove('flash');
    void node.offsetWidth;                                   // restart animation
    node.classList.add('flash');
  }

  let bannerTimer = null;
  function announceRestart(count) {
    const banner = $('restart-banner');
    if (banner) {
      banner.textContent = `Gateway restarted by the supervisor (restart #${count}). ` +
        'The crash wrote no raw data; capture resumed.';
      banner.hidden = false;
      clearTimeout(bannerTimer);
      bannerTimer = setTimeout(() => { banner.hidden = true; }, 8000);
    }
    flash($('status'));
    flash($('k-restarts'));
  }

  function setStatus(kind, text) {
    const pill = $('status');
    if (pill && pill.dataset.state !== kind) pill.dataset.state = kind;
    setText('status-text', text);
    const main = $('main');
    if (main) main.classList.toggle('stale', kind !== 'live');
  }

  function updateRates(s, now) {
    const sample = { t: now, pkts: num(s.pkts), bytes: num(s.bytes), masked: num(s.masked_total) };
    const prev = state.prevSample;
    if (prev && now - prev.t >= 900) {
      const dt = (now - prev.t) / 1000;
      const rate = (a, b) => Math.max(0, (a - b) / dt);
      const ema = (old, v) => (old === 0 ? v : old * 0.6 + v * 0.4);
      state.rates.pkts = ema(state.rates.pkts, rate(sample.pkts, prev.pkts));
      state.rates.bytes = ema(state.rates.bytes, rate(sample.bytes, prev.bytes));
      state.rates.masked = ema(state.rates.masked, rate(sample.masked, prev.masked));
      state.prevSample = sample;
      state.ratesReady = true;
      if (sample.pkts < prev.pkts) state.rates = { pkts: 0, bytes: 0, masked: 0 };
    } else if (!prev) {
      state.prevSample = sample;
    }
  }

  function renderStats(s, now) {
    // Restart detection: counter went up, or pid changed, or uptime fell back.
    const restarts = num(s.restarts);
    const pid = num(s.pid, null);
    const uptime = num(s.uptime_s, null);
    if (state.restarts !== null &&
        (restarts > state.restarts || (pid !== null && state.pid !== null && pid !== state.pid) ||
         (uptime !== null && state.uptime !== null && uptime + 2 < state.uptime))) {
      announceRestart(Math.max(restarts, state.restarts + (restarts > state.restarts ? 0 : 1)));
    }
    state.restarts = restarts;
    state.pid = pid;
    state.uptime = uptime;

    const sig = `${num(s.t)}|${num(s.uptime_s)}|${num(s.pkts)}|${num(s.masked_total)}`;
    if (sig !== state.lastSig) { state.lastSig = sig; state.lastChange = now; }
    if (now - state.lastChange > STALL_MS) setStatus('stalled', 'Gateway stalled');
    else setStatus('live', s.mode === 'replay' ? 'Live · replay' : 'Live');

    setText('uptime', uptime === null ? '–' : fmtUptime(uptime));
    setText('restarts-pill', fmtInt.format(restarts));
    const mock = s.mock === true;
    const mockBanner = $('mock-banner');
    if (mockBanner && mockBanner.hidden === mock) mockBanner.hidden = !mock;

    updateRates(s, now);
    const r = state.rates;
    const rate = (text) => (state.ratesReady ? text : '…');
    setKpi('k-pkts', fmtCompact(s.pkts), `${rate(fmtInt.format(r.pkts) + ' /s')}${s.iface ? ' · ' + str(s.iface) : ''}`);
    setKpi('k-mb', `${fmt1.format(num(s.bytes) / 1e6)} MB`, rate(`${fmt1.format(r.bytes * 8 / 1e6)} Mbit/s`));
    setKpi('k-masked', fmtCompact(s.masked_total), rate(`+${fmtInt.format(r.masked)} /s`));
    const masked = s.masked && typeof s.masked === 'object' ? s.masked : {};
    setKpi('k-ai', fmtInt.format(num(masked.ai)), `${fmtInt.format(num(s.ai_flagged))} flagged only`);
    const dB = num(s.drops_bpf), dR = num(s.drops_ring);
    setKpi('k-drops', fmtInt.format(dB + dR), `bpf ${fmtInt.format(dB)} · ring ${fmtInt.format(dR)}`,
      dB + dR > 0 ? 'warn' : null);
    const rej = s.rejects && typeof s.rejects === 'object' ? s.rejects : {};
    const rejTotal = Object.values(rej).reduce((a, v) => a + num(v), 0);
    setKpi('k-rejects', fmtInt.format(rejTotal), `${fmtInt.format(num(s.wiped))} payloads wiped`);
    setKpi('k-restarts', fmtInt.format(restarts), undefined, restarts > 0 ? 'warn' : null);
    const files = s.files && typeof s.files === 'object' ? s.files : {};
    setKpi('k-files', fmtInt.format(num(files.written)), str(files.current, '–'));

    renderMasks(masked);
    renderPolicy(str(s.policy));

    const lat = s.lat_us && typeof s.lat_us === 'object' ? s.lat_us : {};
    const ml = s.ml_ns && typeof s.ml_ns === 'object' ? s.ml_ns : {};
    const hasLat = num(lat.n, 1) > 0;
    setText('lat-p50', hasLat ? fmtMicros(lat.p50) : '–');
    setText('lat-p99', hasLat ? fmtMicros(lat.p99) : '–');
    setText('lat-max', hasLat ? fmtMicros(lat.max) : '–');
    const hasMl = num(ml.n, 1) > 0;
    setText('ml-p50', hasMl ? fmtInt.format(num(ml.p50)) : '–');
    setText('ml-p99', hasMl ? fmtInt.format(num(ml.p99)) : '–');
    setText('model', str(s.model, '–'));
    setText('ml-scored', fmtInt.format(num(s.ml_scored)));
    if (hasLat && Number.isFinite(num(lat.p99, NaN))) {
      state.p99.push({ t: now, v: num(lat.p99) });
      if (state.p99.length > SPARK_POINTS) state.p99.shift();
      renderSpark();
    }
  }

  // ------------------------------------------------------ masks chart
  const barRows = {};
  function buildMasks() {
    const chart = $('masks-chart');
    if (!chart) return;
    for (const type of MASK_TYPES) {
      const row = el('div', 'bar-row' + (type === 'ai' ? ' ai' : ''));
      row.setAttribute('role', 'row');
      const label = el('span', 'bar-label', MASK_LABELS[type]);
      label.setAttribute('role', 'rowheader');
      const track = el('span', 'bar-track');
      track.setAttribute('aria-hidden', 'true');
      const fill = el('span', 'bar-fill');
      track.appendChild(fill);
      const value = el('span', 'bar-value', '–');
      value.setAttribute('role', 'cell');
      row.append(label, track, value);
      row.addEventListener('mousemove', (ev) => showTip(row.dataset.tip || '', ev.clientX, ev.clientY));
      row.addEventListener('mouseleave', hideTip);
      chart.appendChild(row);
      barRows[type] = { row, fill, value };
    }
  }
  function renderMasks(masked) {
    const values = MASK_TYPES.map((t) => num(masked[t]));
    const max = Math.max(1, ...values);
    const total = values.reduce((a, b) => a + b, 0);
    MASK_TYPES.forEach((type, i) => {
      const r = barRows[type];
      if (!r) return;
      const v = values[i];
      const w = `${(v / max * 100).toFixed(1)}%`;
      if (r.fill.style.width !== w) r.fill.style.width = w;
      setText(r.value, fmtCompact(v));
      const share = total > 0 ? Math.round(v / total * 100) : 0;
      r.row.dataset.tip = `${MASK_LABELS[type]}: ${fmtInt.format(v)} masked (${share}% of all masks)`;
    });
  }

  // ------------------------------------------------------- sparkline
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const spark = { svg: $('spark'), area: null, line: null, cross: null, grid: null };
  function buildSpark() {
    if (!spark.svg) return;
    const mk = (tag, cls) => { const e = document.createElementNS(SVG_NS, tag); e.setAttribute('class', cls); spark.svg.appendChild(e); return e; };
    spark.grid = mk('line', 'spark-grid');
    spark.grid.setAttribute('x1', '0'); spark.grid.setAttribute('x2', '300');
    spark.grid.setAttribute('y1', '63.5'); spark.grid.setAttribute('y2', '63.5');
    spark.area = mk('path', 'spark-area');
    spark.line = mk('path', 'spark-line');
    spark.cross = mk('line', 'spark-cross');
    spark.cross.setAttribute('y1', '0'); spark.cross.setAttribute('y2', '64');
    spark.cross.style.display = 'none';
    spark.svg.addEventListener('mousemove', (ev) => {
      const pts = state.p99;
      if (pts.length < 2) return;
      const box = spark.svg.getBoundingClientRect();
      const frac = Math.min(1, Math.max(0, (ev.clientX - box.left) / box.width));
      const idx = Math.round(frac * (SPARK_POINTS - 1)) - (SPARK_POINTS - pts.length);
      if (idx < 0) { hideTip(); spark.cross.style.display = 'none'; return; }
      const p = pts[Math.min(idx, pts.length - 1)];
      const x = ((SPARK_POINTS - pts.length + Math.min(idx, pts.length - 1)) / (SPARK_POINTS - 1) * 300).toFixed(1);
      spark.cross.setAttribute('x1', x); spark.cross.setAttribute('x2', x);
      spark.cross.style.display = '';
      const ago = Math.round((performance.now() - p.t) / 1000);
      showTip(`p99 ${fmtMicros(p.v)} µs · ${ago} s ago`, ev.clientX, ev.clientY);
    });
    spark.svg.addEventListener('mouseleave', () => { hideTip(); spark.cross.style.display = 'none'; });
  }
  function renderSpark() {
    const pts = state.p99;
    if (!spark.line || pts.length < 2) return;
    const max = Math.max(1, ...pts.map((p) => p.v)) * 1.15;
    const off = SPARK_POINTS - pts.length;
    let d = '';
    pts.forEach((p, i) => {
      const x = ((off + i) / (SPARK_POINTS - 1) * 300).toFixed(1);
      const y = (62 - p.v / max * 58).toFixed(1);
      d += (i ? 'L' : 'M') + x + ' ' + y;
    });
    const x0 = (off / (SPARK_POINTS - 1) * 300).toFixed(1);
    spark.line.setAttribute('d', d);
    spark.area.setAttribute('d', `${d}L300 64L${x0} 64Z`);
    const vals = pts.map((p) => p.v);
    setText('spark-range', `min ${fmtMicros(Math.min(...vals))} · max ${fmtMicros(Math.max(...vals))}`);
  }

  // ----------------------------------------------------------- AI list
  function renderAi(catches) {
    const list = $('ai-list');
    if (!list) return;
    const shown = catches.slice(-AI_ITEMS).reverse();
    const next = new Map();
    const first = state.aiNodes.size === 0 && list.childElementCount === 0;
    const nodes = shown.map((c) => {
      const key = `${num(c.t)}|${str(c.key)}|${num(c.len)}`;
      let li = state.aiNodes.get(key);
      if (!li) {
        li = el('li', first ? 'ai-item' : 'ai-item fresh');
        li.appendChild(el('span', 'ai-key', str(c.key, '?')));
        li.appendChild(el('span', 'ai-len', `${fmtInt.format(num(c.len))} ch`));
        const score = Math.min(1, Math.max(0, num(c.score)));
        const sc = el('span', 'score');
        const track = el('span', 'score-track');
        const fill = el('span', 'score-fill');
        fill.style.width = `${(score * 100).toFixed(0)}%`;
        track.appendChild(fill);
        sc.append(track, el('span', null, score.toFixed(2)));
        sc.title = `model score ${score.toFixed(2)}`;
        li.appendChild(sc);
        const masked = num(c.masked) > 0;
        li.appendChild(el('span', `ai-state ${masked ? 'masked' : 'flagged'}`, masked ? 'MASKED' : 'FLAGGED'));
        li.addEventListener('animationend', () => li.classList.remove('fresh'), { once: true });
      }
      next.set(key, li);
      return li;
    });
    const same = nodes.length === list.children.length && nodes.every((n, i) => list.children[i] === n);
    if (!same) list.replaceChildren(...nodes);
    state.aiNodes = next;
    const empty = $('ai-empty');
    if (empty) empty.hidden = nodes.length > 0;
  }

  // ------------------------------------------------------------ policy
  const policyButtons = Array.from(document.querySelectorAll('[data-policy]'));
  function renderPolicy(name) {
    for (const b of policyButtons) {
      const on = b.dataset.policy === name;
      if (b.getAttribute('aria-pressed') !== String(on)) b.setAttribute('aria-pressed', String(on));
    }
  }
  let msgTimer = null;
  function policyMessage(text, isError) {
    const m = $('policy-msg');
    if (!m) return;
    m.textContent = text;
    m.classList.toggle('error', !!isError);
    clearTimeout(msgTimer);
    msgTimer = setTimeout(() => { m.textContent = ''; }, isError ? 6000 : 3000);
  }
  async function setPolicy(name, button) {
    if (state.policyBusy) return;
    state.policyBusy = true;
    button.classList.add('pending');
    try {
      const r = await getJson('/api/policy', FETCH_TIMEOUT_MS, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ policy: name }),
      });
      if (r.ok && r.body && r.body.policy === name) {
        renderPolicy(name);
        policyMessage(`switched to ${name}`, false);
      } else {
        policyMessage((r.body && r.body.error) || `failed (HTTP ${r.status})`, true);
      }
    } catch (e) {
      policyMessage('dashboard server not reachable', true);
    } finally {
      button.classList.remove('pending');
      state.policyBusy = false;
    }
  }
  for (const b of policyButtons) b.addEventListener('click', () => setPolicy(b.dataset.policy, b));

  // ----------------------------------------------------------- polling
  async function pollStats() {
    const now = performance.now();
    try {
      const [st, rc] = await Promise.all([getJson('/api/stats'), getJson('/api/recent').catch(() => null)]);
      if (st.ok && st.body && typeof st.body === 'object') {
        state.stats = st.body;
        renderStats(st.body, now);
      } else if (st.status === 503) {
        setStatus('down', 'Gateway down');
        state.lastSig = '';
      } else {
        setStatus('down', `Gateway error ${st.status}`);
      }
      if (rc && rc.ok && rc.body && typeof rc.body === 'object') {
        const items = Array.isArray(rc.body.items) ? rc.body.items.filter((x) => x && typeof x === 'object') : [];
        const count = renderFeed('clean-feed', items, state.cleanNodes, 'clean');
        setText('clean-count', fmtInt.format(count));
        showEmpty('clean-empty', items.length ? null : 'No clean messages yet',
          ' Start the simulator: stored messages appear here after masking.');
        renderAi(Array.isArray(rc.body.ai_catches) ? rc.body.ai_catches.filter((x) => x && typeof x === 'object') : []);
      } else if (rc && rc.status === 503 && state.cleanNodes.size === 0) {
        showEmpty('clean-empty', 'Gateway not running', ' privgw has not published /dev/privgw/recent.');
      }
    } catch (e) {
      setStatus('offline', 'Dashboard offline');
    }
    setTimeout(pollStats, STATS_MS);
  }

  async function pollRaw() {
    if (!state.rawUrl) {
      try {
        const cfg = await getJson('/api/config');
        if (cfg.ok && cfg.body && typeof cfg.body.raw_url === 'string') {
          state.rawUrl = cfg.body.raw_url;
          setText('raw-source', state.rawUrl);
          if (typeof cfg.body.dev === 'string') setText('dev-dir', cfg.body.dev);
        }
      } catch (e) { /* retry below */ }
      if (!state.rawUrl) { setTimeout(pollRaw, RAW_MS); return; }
    }
    try {
      const r = await getJson(state.rawUrl, 1500, { mode: 'cors', credentials: 'omit' });
      const body = r.body;
      const items = Array.isArray(body) ? body : (body && Array.isArray(body.items) ? body.items : null);
      if (!r.ok || !items) throw new Error('bad answer');
      const clean = items.filter((x) => x && typeof x === 'object');
      clean.sort((a, b) => num(a.t) - num(b.t));
      setText('raw-source', state.rawUrl);
      const count = renderFeed('raw-feed', clean, state.rawNodes, 'raw');
      setText('raw-count', fmtInt.format(count));
      showEmpty('raw-empty', clean.length ? null : 'Simulator idle', ' No raw messages sent yet.');
    } catch (e) {
      if (state.rawNodes.size === 0) {
        showEmpty('raw-empty', 'Simulator not reachable',
          ` The raw view comes from the laptop (${state.rawUrl}). Start tools/vehicle_sim.py there.`);
      } else {
        setText('raw-source', `${state.rawUrl} (not reachable, showing last data)`);
      }
    }
    setTimeout(pollRaw, RAW_MS);
  }

  buildMasks();
  buildSpark();
  pollStats();
  pollRaw();
})();
