// app.js - PrivGate live dashboard.
// Polls /api/stats and /api/recent every 500 ms and the simulator's /raw
// (URL from /api/config) every 1 s. Raw and clean messages are paired into
// one row each (same src, dst and length, times close together), so a row
// shows one message as sent and as stored. Every network or data error is
// caught: the page never throws and keeps showing the last good state,
// marked stale. All data is inserted with textContent (never innerHTML).
'use strict';

(() => {
  const STATS_MS = 500;
  const RAW_MS = 1000;
  const FETCH_TIMEOUT_MS = 2000;
  const STALL_MS = 4000;          // stats unchanged this long = gateway stalled
  const TAPE_ROWS = 9;
  const AI_ITEMS = 6;
  const SPARK_POINTS = 240;       // 2 min at 500 ms
  const MASK_TYPES = ['password', 'token', 'email', 'phone', 'card', 'vin', 'gps', 'id', 'ai'];
  const MASK_LABELS = { password: 'Password', token: 'Token', email: 'Email', phone: 'Phone',
    card: 'Card', vin: 'VIN', gps: 'GPS', id: 'Driver ID', ai: 'Model' };
  const POLICY_NOTES = {
    lenient: 'Lenient: the model only flags. VINs keep the maker code, GPS keeps 3 decimals.',
    standard: 'Standard: the model masks above its threshold. VINs keep the maker code, GPS keeps 2 decimals.',
    strict: 'Strict: lower model threshold. VINs and GPS fully masked, TLS payloads dropped.',
  };
  const POLICY_NAMES = { lenient: 'Lenient', standard: 'Standard', strict: 'Strict' };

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
    rawItems: [],
    rawOk: false,
    cleanItems: [],
    cleanOk: false,
    gatewayDown: false,
    lastChange: 0,
    lastSig: '',
    prevSample: null,
    rates: { pkts: 0, bytes: 0, masked: 0 },
    ratesReady: false,
    restarts: null,
    pid: null,
    uptime: null,
    policy: '',
    p99: [],
    policyBusy: false,
    rows: new Map(),      // 'r'+rawKey or 'c'+cleanKey -> row entry
    showAll: false,       // also show stored frames the simulator did not send
    rawHist: new Map(),   // itemKey -> raw item, last HISTORY
    cleanHist: new Map(), // itemKey -> clean item, last HISTORY
    policySince: 0,       // gateway time of the last policy change seen
    itemPolicy: false,    // the gateway tags each recent item with its policy
    hiddenCount: 0,
    tapeFilled: false,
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
  function plural(n, one, many) { return `${fmtInt.format(n)} ${n === 1 ? one : many}`; }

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
    /\b(?:Bearer|Basic)\s+([A-Za-z0-9_~+\/=-]{6,}(?:\.[A-Za-z0-9_~+\/=-]+)*)/g,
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
  // Digits PrivGate set to 0 to cut precision (GPS), found by comparing a
  // stored copy with its raw message.
  function coarseRanges(rawText, cleanText) {
    const out = [];
    const n = Math.min(rawText.length, cleanText.length);
    let start = -1;
    for (let i = 0; i <= n; i++) {
      const hit = i < n && cleanText[i] === '0' && rawText[i] !== '0';
      if (hit && start < 0) start = i;
      if (!hit && start >= 0) {
        // extend over trailing zeros that happened to be zero already
        let end = i;
        while (end < n && cleanText[end] === '0' && /\d/.test(rawText[end])) end++;
        out.push([start, end, 'coarse']);
        start = -1; i = end;
      }
    }
    return out;
  }
  function markedText(container, text, ranges, cls) {
    let pos = 0;
    for (const [a, b, own] of ranges) {
      if (a > pos) container.appendChild(document.createTextNode(text.slice(pos, a)));
      const kind = own || cls;
      const mark = el('mark', kind, text.slice(a, b));
      if (kind === 'redact') mark.title = `${b - a} characters masked`;
      if (kind === 'coarse') mark.title = 'Precision removed';
      container.appendChild(mark);
      pos = b;
    }
    if (pos < text.length) container.appendChild(document.createTextNode(text.slice(pos)));
  }
  function payloadOf(it) {
    return str(it.text !== undefined ? it.text : (it.payload !== undefined ? it.payload : it.raw));
  }

  // ------------------------------------------------------------- tape
  function itemKey(it) {
    return `${num(it.t)}|${str(it.src)}|${str(it.dst)}|${num(it.len)}|${payloadOf(it).slice(0, 40)}`;
  }

  // PrivGate masks in place with the same length, so a stored copy matches
  // its raw message character for character everywhere outside the masks.
  // The simulator's items have no src and the laptop and Pi clocks may
  // differ, so pairing uses dst and len when both sides have them, then
  // this text check; time only breaks ties.
  function sameMessage(raw, clean) {
    // proto is not compared: the gateway names a payload by its content
    // (JSON over UDP is "JSON"), the simulator by its transport.
    for (const f of ['dst', 'src', 'len']) {
      if (raw[f] === undefined || clean[f] === undefined) continue;
      if (str(raw[f]) !== str(clean[f])) return false;
    }
    const a = payloadOf(raw), b = payloadOf(clean);
    if (!a || !b) return false;
    const n = Math.min(a.length, b.length);
    if (a.length !== b.length && n < 200) return false;   // only truncation may differ
    // '*' is a mask; GPS precision is cut by writing '0' over digits.
    for (let i = 0; i < n; i++) {
      if (b[i] === a[i] || b[i] === '*') continue;
      if (b[i] === '0' && a[i] >= '0' && a[i] <= '9') continue;
      return false;
    }
    return true;
  }

  // Frames that belong to the demo itself (this dashboard, the simulator's
  // /raw view) are captured too when they cross the bench link.
  function ownPorts() {
    const ports = new Set();
    try { ports.add(location.port || (location.protocol === 'https:' ? '443' : '80')); } catch (e) { /* ignore */ }
    try { if (state.rawUrl) { const u = new URL(state.rawUrl); ports.add(u.port || '80'); } } catch (e) { /* ignore */ }
    return ports;
  }
  function isDemoTraffic(it) {
    const ports = ownPorts();
    const port = (s) => { const m = /:(\d+)$/.exec(str(s)); return m ? m[1] : ''; };
    return ports.has(port(it.src)) || ports.has(port(it.dst));
  }

  // The gateway keeps only its last 20 frames and the simulator its last 20
  // messages, sampled at different moments. The page keeps its own rolling
  // history of both, so a message and its stored copy can meet.
  const HISTORY = 400;
  const PAIR_SLACK_S = 2;      // seconds a pair may stray from the usual clock offset
  function remember(map, items) {
    for (const it of items) {
      const k = itemKey(it);
      if (!map.has(k)) map.set(k, it);
    }
    while (map.size > HISTORY) map.delete(map.keys().next().value);
  }
  const bucketOf = (it) => (it.dst !== undefined && it.len !== undefined ? `${str(it.dst)}|${num(it.len)}` : '*');

  // Pair raw (simulator) and clean (gateway) items. All rows, newest first.
  function pairItems() {
    const raws = Array.from(state.rawHist.values());
    const cleans = Array.from(state.cleanHist.values());
    const buckets = new Map();
    raws.forEach((it, i) => {
      const k = bucketOf(it);
      if (!buckets.has(k)) buckets.set(k, []);
      buckets.get(k).push({ it, i });
    });
    const used = new Set();
    const rows = [];
    let hidden = 0;
    const simUp = state.rawOk || raws.length > 0;
    // Every candidate pair, then the closest in time first. Masked messages
    // of the same shape look alike (two logins with equally long fields), so
    // a stored frame whose own raw copy was never fetched must not take a
    // later one. The laptop and the Pi keep their own clocks: the offset is
    // taken from frames that have exactly one candidate.
    const pairs = [];
    const lone = [];
    cleans.forEach((c, ci) => {
      const cands = (buckets.get(bucketOf(c)) || []).concat(buckets.get('*') || []);
      let n = 0;
      for (const r of cands) {
        if (!sameMessage(r.it, c)) continue;
        const dt = num(c.t) - num(r.it.t);
        pairs.push({ ci, r, dt });
        n++;
      }
      if (n === 1) lone.push(pairs[pairs.length - 1].dt);
    });
    lone.sort((a, b) => a - b);
    const offset = lone.length ? lone[lone.length >> 1] : 0;
    const strict = lone.length >= 5;
    pairs.sort((a, b) => Math.abs(a.dt - offset) - Math.abs(b.dt - offset));
    const match = new Map();
    for (const p of pairs) {
      if (match.has(p.ci) || used.has(p.r.i)) continue;
      if (strict && Math.abs(p.dt - offset) > PAIR_SLACK_S) break;
      match.set(p.ci, p.r);
      used.add(p.r.i);
    }
    cleans.forEach((c, ci) => {
      const best = match.get(ci);
      if (!best && !state.showAll && (isDemoTraffic(c) || simUp)) { hidden++; return; }
      rows.push({ raw: best ? best.it : null, clean: c, t: best ? num(best.it.t) : num(c.t) });
    });
    // Unpaired raw messages are shown only when there is nothing stored to
    // compare with (gateway down or idle) or when every frame is asked for.
    // Otherwise they are either not reported by the gateway yet (they pair
    // a moment later) or were sent as several TCP segments.
    if (state.showAll || cleans.length === 0) {
      for (const r of raws.map((it, i) => ({ it, i }))) {
        if (!used.has(r.i)) rows.push({ raw: r.it, clean: null, t: num(r.it.t) });
      }
    }
    rows.sort((x, y) => y.t - x.t);
    state.hiddenCount = hidden;
    return rows;
  }

  // Leak check. When the simulator lists its canaries (exact value, offset,
  // kept ranges, lowest policy that must mask it), each one is compared with
  // the stored copy at the same offset, character by character, with the
  // rules of tools/check_leaks.py: any letter or digit other than '0'
  // outside the kept ranges that is still there is a leak. Canaries the
  // current policy does not have to mask are counted apart. Without that
  // list, values found by key patterns are searched for verbatim.
  const POLICY_LEVEL = { lenient: 0, standard: 1, strict: 2 };
  function survived(canary, stored) {
    const secret = str(canary.secret), start = num(canary.start, -1);
    if (start < 0 || start + secret.length > stored.length) return null;      // not in view
    const kept = new Set();
    for (const k of Array.isArray(canary.keep) ? canary.keep : []) {
      for (let i = num(k[0]); i < num(k[1]); i++) kept.add(i);
    }
    for (let i = 0; i < secret.length; i++) {
      const ch = secret[i];
      if (kept.has(i) || ch === '0' || !/[A-Za-z0-9]/.test(ch)) continue;
      if (stored[start + i] === ch) return true;
    }
    return false;
  }
  function leakCheck(rows) {
    let checked = 0, leaked = 0, allowed = 0, messages = 0;
    const current = POLICY_LEVEL[state.policy] ?? 1;
    for (const p of rows) {
      if (!p.raw || !p.clean) continue;
      messages++;
      // Each stored copy is judged by the policy it was masked under (newer
      // gateways put it in every recent item); otherwise by the current one.
      const level = POLICY_LEVEL[str(p.clean.policy)] ?? current;
      const text = payloadOf(p.raw), stored = payloadOf(p.clean);
      if (Array.isArray(p.raw.canaries)) {
        for (const c of p.raw.canaries) {
          if (!c || typeof c !== 'object') continue;
          const hit = survived(c, stored);
          if (hit === null) continue;
          if ((POLICY_LEVEL[str(c.policy_min, 'lenient')] ?? 0) > level) { allowed++; continue; }
          checked++;
          if (hit) leaked++;
        }
        continue;
      }
      for (const [a, b] of rawRanges(text, p.raw.secrets)) {
        const value = text.slice(a, b);
        if (value.length < 4) continue;
        checked++;
        if (stored.includes(value)) leaked++;
      }
    }
    return { checked, leaked, allowed, messages };
  }


  function buildRawCell(it, partner) {
    const cell = el('div', 'cell cell-raw');
    const meta = el('div', 'meta');
    meta.appendChild(el('span', 'time', fmtTime(it.t)));
    meta.appendChild(el('span', 'proto', str(it.proto, '?').slice(0, 8).toUpperCase()));
    meta.appendChild(el('span', 'route', it.src ? `${str(it.src)} → ${str(it.dst, '?')}` : `to ${str(it.dst, '?')}`));
    cell.appendChild(meta);
    const text = payloadOf(it);
    // Highlight what an independent reading finds (the simulator's list of
    // secrets, or the key patterns) plus the bytes PrivGate masked in the
    // paired stored copy: masks keep the length, so they line up exactly.
    const ranges = mergeRanges(rawRanges(text, it.secrets).concat(partner ? cleanRanges(payloadOf(partner)).filter(([a, b]) => b <= text.length) : []));
    const pre = el('pre', 'payload');
    markedText(pre, text, ranges, 'exposed');
    cell.appendChild(pre);
    cell.dataset.count = String(ranges.length);
    return cell;
  }
  function buildCleanCell(it, withRoute, partner) {
    const cell = el('div', 'cell cell-clean');
    const meta = el('div', 'meta');
    if (withRoute) {
      meta.appendChild(el('span', 'time', fmtTime(it.t)));
      meta.appendChild(el('span', 'proto', str(it.proto, '?').slice(0, 8).toUpperCase()));
      meta.appendChild(el('span', 'route', `${str(it.src, '?')} → ${str(it.dst, '?')}`));
    } else {
      meta.appendChild(el('span', 'time', fmtTime(it.t)));
    }
    if (num(it.ai) > 0) meta.appendChild(el('span', 'by-model', `${num(it.ai)} by the model`));
    meta.appendChild(el('span', 'len', `${fmtInt.format(num(it.len))} bytes`));
    cell.appendChild(meta);
    const text = payloadOf(it);
    const ranges = cleanRanges(text);
    const shown = partner ? ranges.concat(coarseRanges(payloadOf(partner), text)).sort((x, y) => x[0] - y[0]) : ranges;
    const pre = el('pre', 'payload');
    markedText(pre, text, shown, 'redact');
    cell.appendChild(pre);
    cell.dataset.count = String(num(it.masks, ranges.length));
    return cell;
  }
  function missingCell(side, text) {
    const cell = el('div', `cell cell-${side} cell-missing`, text);
    cell.dataset.count = '0';
    return cell;
  }
  function gateCell(entry) {
    const g = entry.gate;
    const n = entry.clean ? num(entry.clean.masks, cleanRanges(payloadOf(entry.clean)).length) : null;
    setText(g, n === null ? '' : String(n));
    g.classList.toggle('zero', n === 0);
    g.title = n === null ? 'Not stored yet' : plural(n, 'value masked', 'values masked');
    g.setAttribute('aria-label', g.title);
  }
  function rawPlaceholder() {
    if (state.link === 'can') return 'Raw CAN frames stay on the bus';
    if (!state.rawUrl || !state.rawOk) return 'Simulator not reachable';
    return 'Not sent by the simulator';
  }

  function renderTape() {
    const list = $('tape');
    if (!list) return;
    const allRows = pairItems();
    const pairs = allRows.slice(0, TAPE_ROWS);
    const newestClean = Array.from(state.cleanHist.values()).reduce((m, c) => Math.max(m, num(c.t)), 0);
    const next = new Map();
    const nodes = [];
    let exposed = 0, masked = 0;
    for (const p of pairs) {
      const rk = p.raw ? 'r' + itemKey(p.raw) : null;
      const ck = p.clean ? 'c' + itemKey(p.clean) : null;
      let entry = (rk && state.rows.get(rk)) || (ck && state.rows.get(ck)) || null;
      if (!entry) {
        const li = el('li', state.tapeFilled ? 'pair fresh' : 'pair');
        li.addEventListener('animationend', (ev) => {
          if (ev.target.classList && ev.target.classList.contains('gate')) li.classList.remove('fresh');
        });
        entry = { li, raw: null, clean: null, rawCell: null, cleanCell: null, gate: el('div', 'gate'), rawMissing: '' };
      }
      // Raw side: build once it exists; until then a placeholder that may change.
      if (p.raw && (!entry.raw || (p.clean && !entry.rawPaired))) {
        entry.raw = p.raw;
        entry.rawPaired = !!p.clean;
        entry.rawCell = buildRawCell(p.raw, p.clean);
      } else if (!entry.raw) {
        const why = rawPlaceholder();
        if (why !== entry.rawMissing) { entry.rawMissing = why; entry.rawCell = missingCell('raw', why); }
      }
      if (p.clean && (!entry.clean || (p.raw && !entry.cleanPaired))) {
        const isNew = !entry.clean;
        entry.clean = p.clean;
        entry.cleanPaired = !!p.raw;
        entry.cleanCell = buildCleanCell(p.clean, !p.raw, p.raw);
        if (isNew && state.tapeFilled && entry.li.isConnected) entry.li.classList.add('fresh');
      } else if (!entry.clean) {
        const why = state.gatewayDown ? 'Gateway down' :
          (num(p.t) > newestClean ? 'Waiting for the gateway' : 'Not in the gateway’s recent list');
        if (!entry.cleanCell || entry.cleanCell.textContent !== why) entry.cleanCell = missingCell('clean', why);
      }
      gateCell(entry);
      const kids = [entry.rawCell, entry.gate, entry.cleanCell];
      if (kids.some((k, i) => entry.li.children[i] !== k) || entry.li.children.length !== 3) entry.li.replaceChildren(...kids);
      if (rk) next.set(rk, entry);
      if (ck) next.set(ck, entry);
      exposed += num(entry.rawCell.dataset.count);
      masked += num(entry.cleanCell.dataset.count);
      nodes.push(entry.li);
    }
    const same = nodes.length === list.children.length && nodes.every((n, i) => list.children[i] === n);
    if (!same) list.replaceChildren(...nodes);
    state.rows = next;
    if (nodes.length) state.tapeFilled = true;
    setText('raw-count', fmtInt.format(exposed));
    setText('clean-count', fmtInt.format(masked));
    renderVerdict(leakCheck(allRows));
    const hiddenNote = $('hidden-note');
    if (hiddenNote) {
      setText(hiddenNote, state.showAll ? 'Showing every stored frame.' :
        (state.hiddenCount ? `${plural(state.hiddenCount, 'other stored frame', 'other stored frames')} hidden (replies, this dashboard).` : ''));
    }

    let title = null, detail = '';
    if (!nodes.length) {
      if (state.gatewayDown && !state.rawOk) {
        title = 'Gateway down and simulator not reachable';
        detail = ' Start privgw on the Pi and tools/vehicle_sim.py on the laptop.';
      } else if (state.gatewayDown) {
        title = 'Gateway not running';
        detail = ' privgw has not published /dev/privgw/recent. Start it with privgw-sup on the Pi.';
      } else if (!state.rawOk && state.rawUrl) {
        title = 'Simulator not reachable';
        detail = ` The left column comes from ${state.rawUrl}. Start tools/vehicle_sim.py on the laptop.`;
      } else {
        title = 'No messages yet';
        detail = ' Start the simulator. Each message appears here as sent and as stored.';
      }
    }
    const box = $('tape-empty');
    if (box) {
      if (title === null) box.hidden = true;
      else { box.replaceChildren(el('b', null, title), document.createTextNode(detail)); box.hidden = false; }
    }
  }

  function renderVerdict(v) {
    const box = $('verdict');
    if (!box) return;
    let kind, big, text;
    if (v.messages === 0) {
      kind = 'idle'; big = '–';
      text = 'Leak check starts when a message appears on both sides.';
    } else if (v.leaked === 0) {
      kind = 'pass'; big = '0';
      text = `of ${plural(v.checked, 'personal value', 'personal values')} from the last ${plural(v.messages, 'message', 'messages')} compared reached the stored copy.`;
      if (v.allowed) text += ` ${fmtInt.format(v.allowed)} more ${v.allowed === 1 ? 'is' : 'are'} only masked by a stricter policy.`;
    } else {
      kind = 'fail'; big = fmtInt.format(v.leaked);
      text = `of ${plural(v.checked, 'personal value', 'personal values')} from the last ${plural(v.messages, 'message', 'messages')} compared ` +
        'are still in the stored copy.';
    }
    if (box.dataset.kind !== kind) box.dataset.kind = kind;
    setText('verdict-num', big);
    setText('verdict-text', text);
  }

  // -------------------------------------------------------------- stats
  function setFact(rowId, cls) {
    const row = $(rowId);
    if (!row) return;
    row.classList.toggle('warn', cls === 'warn');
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
      banner.replaceChildren(
        el('b', null, `Gateway restarted by the supervisor (restart ${count}).`),
        document.createTextNode(' Capture resumed. The crash wrote no raw data.'));
      banner.hidden = false;
      clearTimeout(bannerTimer);
      bannerTimer = setTimeout(() => { banner.hidden = true; }, 8000);
    }
    flash($('status'));
    flash($('f-restarts'));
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
    else setStatus('live', s.mode === 'replay' ? 'Live, replay' : 'Live');

    setText('uptime', uptime === null ? '–' : fmtUptime(uptime));
    setText('restarts-pill', fmtInt.format(restarts));
    const mock = s.mock === true;
    const mockBanner = $('mock-banner');
    if (mockBanner && mockBanner.hidden === mock) mockBanner.hidden = !mock;

    updateRates(s, now);
    const r = state.rates;
    renderCan(s);
    const iface = s.iface ? ` on ${str(s.iface)}` : '';
    setText('pkts', fmtCompact(s.pkts));
    setText('pkts-rate', state.ratesReady ? `${fmtInt.format(r.pkts)} per second${iface}` : `Measuring rate${iface}`);
    setText('mb', `${fmt1.format(num(s.bytes) / 1e6)} MB`);
    setText('mb-rate', state.ratesReady ? `${fmt1.format(r.bytes * 8 / 1e6)} Mbit/s` : '');
    const dB = num(s.drops_bpf), dR = num(s.drops_ring);
    setText('drops', fmtInt.format(dB + dR));
    setText('drops-sub', `bpf ${fmtInt.format(dB)}, ring ${fmtInt.format(dR)}`);
    setFact('f-drops', dB + dR > 0 ? 'warn' : null);
    const rej = s.rejects && typeof s.rejects === 'object' ? s.rejects : {};
    const rejTotal = Object.values(rej).reduce((a, v) => a + num(v), 0);
    setText('rejects', fmtInt.format(rejTotal));
    setText('rejects-sub', `${plural(num(s.wiped), 'payload', 'payloads')} wiped`);
    setText('restarts', fmtInt.format(restarts));
    setFact('f-restarts', restarts > 0 ? 'warn' : null);
    const files = s.files && typeof s.files === 'object' ? s.files : {};
    setText('files', fmtInt.format(num(files.written)));
    setText('file-current', str(files.current, ''));
    const fc = $('file-current');
    if (fc) fc.title = files.current ? `Writing ${str(files.current)}` : '';

    const masked = s.masked && typeof s.masked === 'object' ? s.masked : {};
    setText('masked', fmtCompact(s.masked_total));
    setText('masked-rate', state.ratesReady ? `${fmtInt.format(r.masked)} per second` : 'Measuring rate');
    renderMasks(masked);
    const aiMasked = num(masked.ai), aiFlagged = num(s.ai_flagged);
    setText('ai-total', fmtInt.format(aiMasked + aiFlagged));
    setText('ai-sub', `${fmtInt.format(aiMasked)} masked, ${fmtInt.format(aiFlagged)} flagged only. Values are never shown.`);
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
    setText('ml-scored', fmtCompact(s.ml_scored));
    if (hasLat && Number.isFinite(num(lat.p99, NaN))) {
      state.p99.push({ t: now, v: num(lat.p99) });
      if (state.p99.length > SPARK_POINTS) state.p99.shift();
      renderSpark();
    }
  }

  // ------------------------------------------------------------ CAN
  // privgw --can: "link":"can" and a "can" object (docs/INTERFACES.md).
  // The CAN card takes the model card's place: the model scores text
  // values, CAN frames are masked by protocol and per-id rules.
  function renderCan(s) {
    const link = s.link === 'can' ? 'can' : 'ethernet';
    if (link !== state.link) {
      state.link = link;
      document.body.classList.toggle('link-can', link === 'can');
      setText('pkts-unit', link === 'can' ? 'CAN frames' : 'packets');
    }
    if (link !== 'can') return;
    const c = s.can && typeof s.can === 'object' ? s.can : {};
    const k = c.kinds && typeof c.kinds === 'object' ? c.kinds : {};
    const lo = num(c.listen_only, -1);
    const mode = lo === 1 ? 'listen-only, never transmits' : (lo === 0 ? 'normal mode, ACKs frames' : 'replay');
    setText('can-ids', fmtInt.format(num(c.ids_seen)));
    setText('can-sub', `${mode}; ${fmtInt.format(num(c.ext))} 29-bit, ${fmtInt.format(num(c.fd))} FD`);
    setText('can-isotp', fmtInt.format(num(c.isotp_msgs)));
    setText('can-isotp-sub', `ISO-TP messages, ${fmtInt.format(num(k.isotp))} frames`);
    setText('can-j1939', fmtInt.format(num(k.j1939)));
    setText('can-j1939-sub', `frames, ${plural(num(c.j1939_tp), 'transport session', 'transport sessions')}`);
    const wiped = num(c.isotp_errors) + num(c.unknown_wiped) + num(c.malformed);
    setText('can-wiped', fmtInt.format(wiped));
    setText('can-wiped-sub', `${fmtInt.format(num(c.isotp_errors))} broken ISO-TP, ` +
      `${fmtInt.format(num(c.unknown_wiped))} unknown id, ${fmtInt.format(num(c.malformed))} malformed`);
    setFact('f-can-wiped', num(c.malformed) + num(c.error_frames) > 0 ? 'warn' : null);
    setText('can-bytes', fmtCompact(c.masked_bytes));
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
      r.row.dataset.tip = `${MASK_LABELS[type]}: ${fmtInt.format(v)} masked, ${share}% of all masks`;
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
      showTip(`p99 ${fmtMicros(p.v)} µs, ${ago} s ago`, ev.clientX, ev.clientY);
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
    setText('spark-range', `${fmtMicros(Math.min(...vals))} to ${fmtMicros(Math.max(...vals))} µs`);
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
        const key = str(c.key).trim();
        li.appendChild(el('span', key ? 'ai-key' : 'ai-key no-key', key || 'value without a key name'));
        li.appendChild(el('span', 'ai-len', `${fmtInt.format(num(c.len))} chars`));
        const score = Math.min(1, Math.max(0, num(c.score)));
        const sc = el('span', 'score');
        const track = el('span', 'score-track');
        const fill = el('span', 'score-fill');
        fill.style.width = `${(score * 100).toFixed(0)}%`;
        track.appendChild(fill);
        sc.append(track, el('span', null, score.toFixed(2)));
        sc.title = `Model score ${score.toFixed(2)}`;
        li.appendChild(sc);
        const masked = num(c.masked) > 0;
        li.appendChild(el('span', `ai-state ${masked ? 'masked' : 'flagged'}`, masked ? 'Masked' : 'Flagged'));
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
  let noteTimer = null;
  function renderPolicy(name) {
    for (const b of policyButtons) {
      const on = b.dataset.policy === name;
      if (b.getAttribute('aria-pressed') !== String(on)) b.setAttribute('aria-pressed', String(on));
    }
    if (state.policy && name && name !== state.policy && !state.itemPolicy) {
      // Stored copies made under the old policy would be judged by the new one.
      const newest = Array.from(state.cleanHist.values()).reduce((m, c) => Math.max(m, num(c.t)), 0);
      state.policySince = Math.max(state.policySince, newest);
      state.rawHist.clear(); state.cleanHist.clear(); state.rows = new Map(); state.tapeFilled = false;
    }
    state.policy = name;
    if (!noteTimer) {
      const note = $('policy-note');
      if (note) {
        note.classList.remove('error', 'done');
        setText(note, POLICY_NOTES[name] || '');
      }
    }
  }
  function policyMessage(text, kind) {
    const note = $('policy-note');
    if (!note) return;
    note.textContent = text;
    note.classList.toggle('error', kind === 'error');
    note.classList.toggle('done', kind === 'done');
    clearTimeout(noteTimer);
    noteTimer = setTimeout(() => { noteTimer = null; renderPolicy(state.policy); }, kind === 'error' ? 6000 : 2500);
  }
  async function setPolicy(name, button) {
    if (state.policyBusy || name === state.policy) return;
    state.policyBusy = true;
    button.classList.add('pending');
    try {
      const r = await getJson('/api/policy', FETCH_TIMEOUT_MS, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ policy: name }),
      });
      if (r.ok && r.body && r.body.policy === name) {
        renderPolicy(name);
        policyMessage(`Policy set to ${POLICY_NAMES[name]}. New messages use it from now on.`, 'done');
      } else {
        policyMessage(`Policy not changed: ${(r.body && r.body.error) || `HTTP ${r.status}`}.`, 'error');
      }
    } catch (e) {
      policyMessage('Policy not changed: the dashboard server is not reachable.', 'error');
    } finally {
      button.classList.remove('pending');
      state.policyBusy = false;
    }
  }
  for (const b of policyButtons) {
    b.title = POLICY_NOTES[b.dataset.policy] || '';
    b.addEventListener('click', () => setPolicy(b.dataset.policy, b));
  }

  // ----------------------------------------------------------- polling
  async function pollStats() {
    const now = performance.now();
    try {
      const [st, rc] = await Promise.all([getJson('/api/stats'), getJson('/api/recent').catch(() => null)]);
      if (st.ok && st.body && typeof st.body === 'object') {
        state.gatewayDown = false;
        renderStats(st.body, now);
      } else if (st.status === 503) {
        state.gatewayDown = true;
        setStatus('down', 'Gateway down');
        state.lastSig = '';
      } else {
        setStatus('down', `Gateway error ${st.status}`);
      }
      if (rc && rc.ok && rc.body && typeof rc.body === 'object') {
        state.cleanItems = Array.isArray(rc.body.items) ? rc.body.items.filter((x) => x && typeof x === 'object') : [];
        if (state.cleanItems.some((c) => typeof c.policy === 'string')) state.itemPolicy = true;
        remember(state.cleanHist, state.cleanItems.filter((c) => num(c.t) > state.policySince));
        state.cleanOk = true;
        renderAi(Array.isArray(rc.body.ai_catches) ? rc.body.ai_catches.filter((x) => x && typeof x === 'object') : []);
      } else if (rc && rc.status === 503) {
        state.gatewayDown = true;
      }
    } catch (e) {
      setStatus('offline', 'Dashboard offline');
    }
    renderTape();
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
    const source = $('raw-source');
    try {
      const r = await getJson(state.rawUrl, 1500, { mode: 'cors', credentials: 'omit' });
      const body = r.body;
      const items = Array.isArray(body) ? body : (body && Array.isArray(body.items) ? body.items : null);
      if (!r.ok || !items) throw new Error('bad answer');
      state.rawItems = items.filter((x) => x && typeof x === 'object');
      remember(state.rawHist, state.rawItems);
      state.rawOk = true;
      setText('raw-source', state.rawUrl);
      if (source && source.parentElement) source.parentElement.classList.remove('error');
    } catch (e) {
      state.rawOk = false;
      setText('raw-source', state.rawItems.length ? `${state.rawUrl} is not reachable, showing the last data` : `${state.rawUrl} is not reachable`);
      if (source && source.parentElement) source.parentElement.classList.add('error');
    }
    renderTape();
    setTimeout(pollRaw, RAW_MS);
  }

  const showAll = $('show-all');
  if (showAll) {
    showAll.checked = false;
    showAll.addEventListener('change', () => { state.showAll = showAll.checked; state.rows = new Map(); state.tapeFilled = false; renderTape(); });
  }

  buildMasks();
  buildSpark();
  pollStats();
  pollRaw();
})();
