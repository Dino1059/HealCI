'use strict';
// All data shown here can originate from scanned (untrusted) websites: it is only ever inserted with textContent.
const $ = (s, r = document) => r.querySelector(s);
const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_COLOR = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)', info: 'var(--sev-info)' };
const NS = 'http://www.w3.org/2000/svg';
const state = { tab: 'overview', targetsProfile: 'passive', selected: new Set() };

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, '');
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
function s(tag, attrs, ...kids) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  for (const c of kids.flat(Infinity)) if (c != null) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
const fmt = n => n == null ? 'n/a' : n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e3 ? (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + 'K' : String(Math.round(n * 100) / 100);
const pct = (a, b) => b ? (100 * a / b).toFixed(1) + '%' : 'n/a';
const when = t => t ? t.replace('T', ' ').replace(/\+00:00$/, 'Z').slice(0, 19) : '';
const mb = b => (b / 1e6).toFixed(b > 1e7 ? 0 : 1) + ' MB';

function qs(extra = {}) {
  const p = new URLSearchParams({ origin: $('#f-origin').value, run: $('#f-run').value, ...extra });
  for (const [k, v] of [...p]) if (!v) p.delete(k);
  return p.toString();
}
async function api(path, extra) {
  const r = await fetch(path + (path.includes('?') ? '&' : '?') + qs(extra));
  if (!r.ok) throw new Error(path + ' ' + r.status);
  return r.json();
}

// ---- tooltip -------------------------------------------------------------------------------------------
const tip = $('#tip');
function tipShow(ev, strong, span) {
  tip.replaceChildren(h('strong', {}, strong), h('span', {}, span || ''));
  tip.hidden = false;
  const x = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8), y = Math.min(ev.clientY + 14, innerHeight - tip.offsetHeight - 8);
  tip.style.left = x + 'px'; tip.style.top = y + 'px';
}
const tipHide = () => { tip.hidden = true; };
function hoverable(node, strong, span) {
  node.setAttribute('tabindex', '0');
  node.addEventListener('pointermove', e => tipShow(e, strong, span));
  node.addEventListener('pointerleave', tipHide);
  node.addEventListener('focus', () => { const r = node.getBoundingClientRect(); tipShow({ clientX: r.right, clientY: r.top }, strong, span); });
  node.addEventListener('blur', tipHide);
}

// ---- chart components ------------------------------------------------------------------------------------
function chartCard({ title, sub, cls = 'col-6', draw, head, rows, legend }) {
  const body = h('div', {});
  let showTable = false;
  const render = () => {
    body.replaceChildren(showTable ? tableOf(head, rows) : draw());
  };
  const btn = h('button', { class: 'ghost twin', 'aria-pressed': 'false', onclick: () => { showTable = !showTable; btn.setAttribute('aria-pressed', showTable); btn.textContent = showTable ? 'Chart' : 'Table'; render(); } }, 'Table');
  render();
  return h('section', { class: 'card ' + cls }, h('header', {}, h('div', {}, h('h2', {}, title), sub && h('div', { class: 'sub' }, sub)), btn), body,
    legend && h('div', { class: 'legend' }, legend.map(l => h('span', {}, h('i', { style: `background:${l.color}` }), l.label))));
}
const isNum = v => typeof v === 'number' || /^-?[\d.,]+(%|K|M| MB)?$/.test(String(v));
function tableOf(head, rows) {
  const num = head.map((_, i) => rows.length > 0 && rows.every(r => isNum(r[i])));
  return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, head.map((c, i) => h('th', { class: num[i] ? 'num' : '' }, c)))),
    h('tbody', {}, rows.map(r => h('tr', {}, r.map((c, i) => h('td', { class: num[i] ? 'num' : '' }, c)))))));
}
function roundedEnd(x, y, w, hgt, r = 4) {           // square at the baseline (left), 4px rounded data-end (right)
  if (w <= r * 2) return `M${x},${y}h${Math.max(w, 1)}v${hgt}h${-Math.max(w, 1)}z`;
  return `M${x},${y}h${w - r}a${r},${r} 0 0 1 ${r},${r}v${hgt - 2 * r}a${r},${r} 0 0 1 ${-r},${r}h${-(w - r)}z`;
}
function barsH(rows, { padL = 150, label = 'bar chart', suffix = '', whisk } = {}) {
  const W = 560, rowH = 30, barH = 14, padR = 64, H = rows.length * rowH + 6;
  const max = Math.max(...rows.map(r => whisk ? Math.max(r.hi ?? r.value, r.value) : r.value), 1e-9);
  const sc = v => (W - padL - padR) * v / max;
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': label });
  rows.forEach((r, i) => {
    const y = i * rowH + 3, by = y + (rowH - barH) / 2, w = sc(r.value);
    const g = s('g', {});
    g.append(s('text', { x: padL - 10, y: y + rowH / 2 + 4, 'text-anchor': 'end', class: 'lbl' }, r.label));
    if (r.value > 0) g.append(s('path', { d: roundedEnd(padL, by, w, barH), fill: r.color || 'var(--series1)', class: 'bar' }));
    g.append(s('line', { x1: padL, x2: padL, y1: by - 2, y2: by + barH + 2, stroke: 'var(--axis)' }));
    if (whisk && r.lo != null) {
      g.append(s('line', { x1: padL + sc(r.lo), x2: padL + sc(r.hi), y1: by + barH / 2, y2: by + barH / 2, stroke: 'var(--ink)', 'stroke-width': 1.5 }));
      for (const v of [r.lo, r.hi]) g.append(s('line', { x1: padL + sc(v), x2: padL + sc(v), y1: by + 3, y2: by + barH - 3, stroke: 'var(--ink)', 'stroke-width': 1.5 }));
    }
    const tipX = padL + sc(whisk && r.hi != null ? r.hi : r.value) + 8;
    const shown = suffix === '%' ? r.value.toFixed(1) + '%' : fmt(r.value) + suffix;
    g.append(s('text', { x: tipX, y: y + rowH / 2 + 4, class: 'val' }, shown));
    const hit = s('rect', { x: 0, y, width: W, height: rowH, class: 'hit' });
    hoverable(hit, r.tipValue ?? shown, r.tip || r.label);
    g.append(hit);
    svg.append(g);
  });
  return svg;
}
function columns(rows, { marks = [], label = 'column chart' } = {}) {
  const W = 560, H = 190, padL = 38, padB = 24, padT = 14, n = rows.length;
  const max = Math.max(...rows.map(r => r.value), 1), top = Math.ceil(max / (10 ** (String(Math.ceil(max)).length - 1))) * 10 ** (String(Math.ceil(max)).length - 1);
  const bw = Math.min(24, (W - padL) / n * 0.6), step = (W - padL - 6) / n, y = v => padT + (H - padT - padB) * (1 - v / top);
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': label });
  for (const t of [0, top / 2, top]) {
    svg.append(s('line', { x1: padL, x2: W, y1: y(t), y2: y(t), stroke: t === 0 ? 'var(--axis)' : 'var(--grid)' }), s('text', { x: padL - 6, y: y(t) + 4, 'text-anchor': 'end', class: 'axis-text' }, fmt(t)));
  }
  rows.forEach((r, i) => {
    const cx = padL + step * i + step / 2, x = cx - bw / 2;
    if (r.value > 0) svg.append(s('path', { d: `M${x},${y(0)}v${-(y(0) - y(r.value)) + 4}a4,4 0 0 1 4,-4h${bw - 8}a4,4 0 0 1 4,4v${y(0) - y(r.value) - 4}z`, fill: 'var(--series1)' }));
    if (i % Math.ceil(n / 8) === 0 || i === n - 1) svg.append(s('text', { x: cx, y: H - 7, 'text-anchor': 'middle', class: 'axis-text' }, r.label));
    const hit = s('rect', { x: padL + step * i, y: padT, width: step, height: H - padT - padB, class: 'hit' });
    hoverable(hit, fmt(r.value) + ' CVEs', r.label + (r.note ? ' | ' + r.note : ''));
    svg.append(hit);
  });
  for (const m of marks) {
    const i = rows.findIndex(r => r.label === m.at); if (i < 0) continue;
    const x = padL + step * i;
    svg.append(s('line', { x1: x, x2: x, y1: padT, y2: H - padB, stroke: 'var(--ink2)' }), s('text', { x: x + 5, y: padT + 8, class: 'lbl' }, m.text));
  }
  return svg;
}
function calibration(rows) {
  const W = 360, H = 260, pad = 36, x = v => pad + (W - pad - 10) * v, y = v => H - pad - (H - pad - 10) * v;
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': 'critic calibration' });
  for (const t of [0, .5, 1]) svg.append(s('line', { x1: pad, x2: W - 10, y1: y(t), y2: y(t), stroke: t === 0 ? 'var(--axis)' : 'var(--grid)' }), s('text', { x: pad - 6, y: y(t) + 4, 'text-anchor': 'end', class: 'axis-text' }, t), s('text', { x: x(t), y: H - 16, 'text-anchor': 'middle', class: 'axis-text' }, t));
  svg.append(s('line', { x1: x(0), y1: y(0), x2: x(1), y2: y(1), stroke: 'var(--muted)', 'stroke-width': 1 }), s('text', { x: x(1) - 4, y: y(1) + 14, 'text-anchor': 'end', class: 'axis-text' }, 'perfect calibration'));
  svg.append(s('text', { x: W / 2, y: H - 2, 'text-anchor': 'middle', class: 'axis-text' }, 'critic score'), s('text', { x: 4, y: 12, class: 'axis-text' }, 'verified rate'));
  for (const r of rows) {
    const cx = x((r.b + .5) / 10), cy = y(r.rate);
    svg.append(s('circle', { cx, cy, r: 6, fill: 'var(--series1)', stroke: 'var(--surface)', 'stroke-width': 2 }));
    const hit = s('circle', { cx, cy, r: 14, class: 'hit' });
    hoverable(hit, (100 * r.rate).toFixed(0) + '% verified', `${r.n} candidates scored ${(r.b / 10).toFixed(1)}-${((r.b + 1) / 10).toFixed(1)}`);
    svg.append(hit);
  }
  return svg;
}

// ---- small pieces ------------------------------------------------------------------------------------------
const sevTag = sv => h('span', { class: 'sev' }, h('span', { class: 'dot', style: `background:${SEV_COLOR[sv]}` }), sv);
const stat = (label, value, note) => h('div', { class: 'card stat col-3' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), note && h('div', { class: 'note' }, note));
const verdictPill = (k, v) => h('span', { class: 'pill ' + v.status, title: v.detail }, (v.status === 'pass' ? '✓ ' : v.status === 'fail' ? '✕ ' : v.status === 'na' ? '– ' : '· ') + k + ' ' + v.status);
const empty = msg => h('div', { class: 'empty' }, msg);

// ---- views -----------------------------------------------------------------------------------------------------
async function viewOverview() {
  const d = await api('/api/overview');
  const total = SEV.reduce((a, k) => a + d.severity[k], 0);
  const fixed = d.status.mitigated || 0;
  const openCH = d.sev_status.filter(r => ['critical', 'high'].includes(r.severity) && r.status !== 'mitigated').reduce((a, r) => a + r.n, 0);
  const kb = d.kb;
  const byFix = SEV.map(k => ({ k, fixed: d.sev_status.filter(r => r.severity === k && r.status === 'mitigated').reduce((a, r) => a + r.n, 0), n: d.severity[k] }));
  const el = h('div', { class: 'grid' },
    h('section', { class: 'card col-6' }, h('div', { class: 'label sub' }, 'Critical and high findings with no verified fix'), h('div', { class: 'hero' }, fmt(openCH)),
      h('div', { class: 'sub' }, `${fmt(total)} findings across ${fmt(d.n_targets)} sites in this scope`)),
    stat('Verified fixes', pct(fixed, total), `${fmt(fixed)} of ${fmt(total)} findings have a patch that passed the verifiers`),
    stat('Knowledge base', kb ? fmt(kb.cves) + ' CVEs' : 'none', kb ? `${fmt(kb.kev)} KEV | ${fmt(kb.osv)} OSV | snapshot ${kb.snapshot}` : 'run healci kb-collect'),
    chartCard({ title: 'Findings by severity', sub: 'SR1 severity after exploitation and evidence context', cls: 'col-6',
      draw: () => barsH(SEV.map(k => ({ label: k[0].toUpperCase() + k.slice(1), value: d.severity[k], color: SEV_COLOR[k] })), { padL: 90, label: 'findings by severity' }),
      head: ['Severity', 'Findings'], rows: SEV.map(k => [k, d.severity[k]]) }),
    chartCard({ title: 'Verified fix coverage', sub: 'Share of findings per severity with a verified patch', cls: 'col-6',
      draw: () => barsH(byFix.map(r => ({ label: r.k[0].toUpperCase() + r.k.slice(1), value: r.n ? 100 * r.fixed / r.n : 0, tipValue: `${r.fixed} of ${r.n}`, tip: 'verified fixes' })), { padL: 90, suffix: '%', label: 'verified fix coverage by severity' }),
      head: ['Severity', 'Fixed', 'Findings'], rows: byFix.map(r => [r.k, r.fixed, r.n]) }),
    chartCard({ title: 'Most frequent rules', sub: 'Top 12 by number of findings', cls: 'col-6',
      draw: () => barsH(d.rules.map(r => ({ label: r.rule_id, value: r.n })), { padL: 170, label: 'findings by rule' }),
      head: ['Rule', 'Findings'], rows: d.rules.map(r => [r.rule_id, r.n]) }),
    chartCard({ title: 'CVEs in the knowledge base', sub: 'By publication year; the T0 line is the cutoff agents are allowed to know', cls: 'col-6',
      draw: () => columns(d.cve_years.map(r => ({ label: r.y, value: r.n, note: `${r.kev || 0} in KEV` })), { marks: kb ? [{ at: kb.meta.t0_cutoff.slice(0, 4), text: 'T0' }] : [], label: 'CVEs per year' }),
      head: ['Year', 'CVEs', 'In KEV'], rows: d.cve_years.map(r => [r.y, r.n, r.kev || 0]) }),
    h('section', { class: 'card col-12' }, h('header', {}, h('div', {}, h('h2', {}, 'Recent scan runs'))),
      d.runs.length ? tableOf(['Run', 'Started', 'Profile', 'Origin', 'Targets', 'Findings'], d.runs.slice(0, 10).map(r => [r.run_id, when(r.started_at), r.profile, r.origin, r.targets, r.findings])) : empty('No runs yet. Use Targets & scan, or `healci lab-run`.')));
  return el;
}

async function viewFindings() {
  const d = await api('/api/findings', { severity: $('#f-sev').value, status: $('#f-status').value, q: $('#f-q').value });
  const rows = d.map(f => h('tr', { class: 'click', tabindex: 0, onclick: () => openDrawer(f.finding_id), onkeydown: e => { if (e.key === 'Enter') openDrawer(f.finding_id); } },
    h('td', {}, sevTag(f.severity)), h('td', {}, h('div', {}, f.title), h('div', { class: 'muted' }, (f.excerpt || '').slice(0, 110)), h('div', { class: 'muted mono' }, f.rule_id)),
    h('td', {}, f.host || f.target_id), h('td', {}, f.action || ''), h('td', {}, f.status === 'mitigated' ? '✓ verified fix' : f.status),
    h('td', {}, f.kev ? 'KEV' : '')));
  return h('section', { class: 'card' }, h('header', {}, h('div', {}, h('h2', {}, 'Findings'), h('div', { class: 'sub' }, `${d.length} shown (max 300). Select a row for evidence, assessment, patches and verdicts.`))),
    d.length ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['Severity', 'Finding', 'Site', 'Action', 'Status', ''].map(c => h('th', {}, c)))), h('tbody', {}, rows))) : empty('No findings in this scope.'));
}

async function openDrawer(fid) {
  const d = await (await fetch('/api/finding/' + fid)).json();
  const f = d.finding, a = d.assessment, dr = $('#drawer');
  const ft = f.features || {};
  const close = h('button', { class: 'ghost', onclick: () => { dr.hidden = true; }, style: 'float:right' }, 'Close');
  const lab = async v => { await fetch(`/api/finding/${fid}/label`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ label: v }) }); openDrawer(fid); };
  const props = d.proposals.map(p => {
    const v = p.verdict;
    return h('div', { class: 'prop' },
      h('div', { class: 'row' }, h('strong', {}, `Round ${p.round} | ${p.action_class} | ${p.kind}`), p.critic && h('span', { class: 'pill' }, `critic ${p.critic.score}`),
        h('span', { class: 'muted' }, `${p.actor.name}`)),
      h('div', {}, p.rationale),
      p.ops.length ? h('pre', { class: 'mono' }, JSON.stringify(p.ops, null, 1)) : null,
      v ? h('div', { class: 'row' }, ['V1', 'V2', 'V3', 'V4', 'V5'].map(k => verdictPill(k, v.verifiers[k])), h('strong', {}, v.verified ? 'verified' : 'not verified')) : h('div', { class: 'muted' }, 'not sent to the verifiers'),
      v && ['V1', 'V2', 'V3', 'V4'].filter(k => ['fail', 'na'].includes(v.verifiers[k].status)).map(k => h('div', { class: 'muted' }, `${k}: ${v.verifiers[k].detail}`)),
      ['nginx', 'apache', 'text'].filter(k => p.rendered[k]).map(k => h('div', {}, h('div', { class: 'muted' }, k), h('pre', { class: 'mono' }, p.rendered[k]))));
  });
  dr.replaceChildren(...[close, h('h2', {}, f.title), h('div', { class: 'row' }, a ? sevTag(a.severity) : null, h('span', { class: 'basis' }, f.data_origin), h('span', { class: 'mono muted' }, f.rule_id)),
    h('dl', { class: 'kv' }, h('dt', {}, 'Site'), h('dd', {}, d.target ? d.target.host : f.target_id), h('dt', {}, 'Evidence'), h('dd', {}, f.evidence.excerpt),
      h('dt', {}, 'Confidence'), h('dd', {}, f.confidence), f.cwe.length ? [h('dt', {}, 'CWE'), h('dd', {}, f.cwe.join(', '))] : null,
      f.cve.length ? [h('dt', {}, 'CVEs'), h('dd', {}, f.cve.slice(0, 12).join(', ') + (f.cve.length > 12 ? ` (+${f.cve.length - 12})` : ''))] : null,
      ft.fixed_version ? [h('dt', {}, 'Fixed in'), h('dd', {}, ft.fixed_version)] : null, h('dt', {}, 'Status'), h('dd', {}, f.status)),
    a ? [h('h3', {}, 'Severity assessment'), h('div', {}, a.rationale), h('div', { class: 'muted' }, `producer: ${a.producer.name} (${a.producer.kind}); KEV: ${a.kev}; EPSS: ${a.epss ?? 'n/a'}`)] : null,
    h('h3', {}, `Proposed patches (${d.proposals.length})`), props.length ? props : empty('No proposal was generated.'),
    d.trajectory ? [h('h3', {}, 'Agent trajectory'), h('div', {}, `outcome ${d.trajectory.outcome}; ${d.trajectory.n_attempts} candidates, ${d.trajectory.n_verifier_calls} verifier calls, ${d.trajectory.wall_s}s`)] : null,
    h('h3', {}, 'Analyst review'), h('div', { class: 'row' }, h('button', { class: 'ghost', onclick: () => lab('true_positive') }, 'Mark true positive'), h('button', { class: 'ghost', onclick: () => lab('false_positive') }, 'Mark false positive'), d.label && h('strong', {}, d.label)),
    h('div', { class: 'muted' }, 'Labels feed the validator dataset (ds_validator) after the next build-datasets.')].flat(Infinity).filter(Boolean));
  dr.hidden = false;
}

async function viewTargets() {
  const d = await (await fetch('/api/targets?profile=' + state.targetsProfile)).json();
  const sel = state.selected;
  const gates = Object.entries(d.gates).map(([k, v]) => h('span', { class: 'pill ' + (v ? 'pass' : 'fail') }, (v ? '✓ ' : '✕ ') + k));
  const job = h('div', { id: 'job', class: 'sub' });
  const btn = h('button', { class: 'btn', onclick: async () => {
    btn.disabled = true;
    const r = await fetch('/api/scan', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target_ids: [...sel], profile: state.targetsProfile }) });
    const j = await r.json();
    job.textContent = r.ok ? `Scan started (job ${j.id}), ${j.targets.length} target(s)` : (j.error + ' ' + JSON.stringify(j.refused || ''));
    if (r.ok) pollJob(j.id, job);
    btn.disabled = false;
  } }, 'Scan selected');
  const rows = d.targets.map(t => {
    const cb = h('input', { type: 'checkbox', disabled: !t.allowed, 'aria-label': 'select ' + t.host, onchange: e => { e.target.checked ? sel.add(t.id) : sel.delete(t.id); } });
    cb.checked = sel.has(t.id);
    return h('tr', {}, h('td', {}, cb), h('td', {}, h('div', {}, t.host), h('div', { class: 'muted' }, t.org.sector || '')), h('td', {}, h('span', { class: 'basis' }, t.basis)),
      h('td', {}, t.max_profile), h('td', {}, t.allowed ? h('span', { class: 'pill pass' }, '✓ allowed') : h('span', { class: 'pill fail', title: t.reason }, '✕ refused: ' + t.reason)),
      h('td', { class: 'num' }, t.findings || ''));
  });
  const prof = h('select', { onchange: e => { state.targetsProfile = e.target.value; sel.clear(); render(); } },
    ['passive', 'active_light'].map(p => h('option', { value: p, selected: p === state.targetsProfile }, p)));

  // Manual scan from an uploaded capture bundle (.zip) — same offline path as `healci scan-zip`.
  const ufile = h('input', { type: 'file', accept: '.zip,application/zip', 'aria-label': 'capture bundle (.zip)' });
  const uprof = h('select', {}, ['active_light', 'passive'].map(p => h('option', { value: p, selected: p === 'active_light' }, p)));
  const ujob = h('div', { class: 'sub' });
  const ubtn = h('button', { class: 'btn', onclick: async () => {
    const f = ufile.files && ufile.files[0];
    if (!f) { ujob.textContent = 'Choose a .zip capture bundle first.'; return; }
    ubtn.disabled = true;
    ujob.textContent = `Uploading ${f.name}…`;
    const fd = new FormData();
    fd.append('file', f);
    fd.append('profile', uprof.value);
    const r = await fetch('/api/scan-zip', { method: 'POST', body: fd });
    const j = await r.json();
    ujob.textContent = r.ok ? `Scan started (job ${j.id}) from ${f.name}` : ('Error: ' + (j.error || r.status));
    if (r.ok) pollJob(j.id, ujob);
    ubtn.disabled = false;
  } }, 'Upload & scan');
  const uploadCard = h('section', { class: 'card col-12' },
    h('header', {}, h('div', {}, h('h2', {}, 'Manual scan — upload a capture bundle (.zip)'),
      h('div', { class: 'sub' }, 'Run a full scan, heal and report offline from a capture .zip, using the trained models. The scope guard still applies to the bundle’s declared authorization. Format: docs/MANUAL_SCAN.md; sample: samples/php-shop-demo.capture.zip.'))),
    h('div', { style: 'display:flex;gap:10px;align-items:center;flex-wrap:wrap' }, ufile, h('label', { class: 'sub' }, 'Profile '), uprof, ubtn), ujob);

  return h('div', { class: 'grid' },
    h('section', { class: 'card col-12' }, h('header', {}, h('div', {}, h('h2', {}, 'Scope guard'), h('div', { class: 'sub' },
      'Nothing is scanned unless it is in the registry with a recorded basis. Sites without owner consent are limited to browser-equivalent requests and need the three process gates below. Government, military and education domains are always refused.'))),
      h('div', { class: 'row', style: 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, 'Process gates for non-consented sites:', gates, h('span', { class: 'muted' }, `${d.rate_limit_s}s minimum between requests to one host`))),
    uploadCard,
    h('section', { class: 'card col-12' }, h('header', {}, h('div', {}, h('h2', {}, 'Registry'), h('div', { class: 'sub' }, `${d.targets.length} registered targets (+ ${fmt(d.synthetic_sites)} synthetic lab sites kept out of this list). Add SME targets in targets/sme_vn.csv; see docs/ETHICS_AND_SCOPE.md.`)),
      h('div', { style: 'display:flex;gap:10px;align-items:center' }, h('label', { class: 'sub' }, 'Profile '), prof, btn)), job,
      h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['', 'Site', 'Authorization', 'Max profile', 'Guard decision', 'Findings'].map(c => h('th', {}, c)))), h('tbody', {}, rows)))));
}
async function pollJob(id, el) {
  const j = (await (await fetch('/api/jobs')).json()).find(x => x.id === id);
  if (!j) return;
  if (j.status === 'running') { el.textContent = `Scan running (job ${id})...`; setTimeout(() => pollJob(id, el), 2000); return; }
  el.textContent = j.status === 'done' ? `Scan done: ${j.counts.findings} findings, run ${j.run_id}` : `Scan failed: ${j.error}`;
  if (j.status === 'done') { await loadRuns(); render(); }
}

async function viewPipeline() {
  const [p, o] = await Promise.all([fetch('/api/pipeline').then(r => r.json()), api('/api/overview')]);
  const yrs = o.cve_years;
  return h('div', { class: 'grid' },
    h('section', { class: 'card col-12' }, h('header', {}, h('div', {}, h('h2', {}, 'Raw sources (immutable, hashed)'), h('div', { class: 'sub' }, 'Layer 1 of the data pipeline: downloads are written once with SHA-256 in a manifest.'))),
      p.sources.length ? tableOf(['Source', 'Snapshot', 'Files', 'Size', 'Records', 'Newest window', 'Fetched'], p.sources.map(r => [r.source, r.snapshot, r.files, mb(r.bytes), r.records ?? '', r.last_window ?? '', when(r.fetched_at)])) : empty('Nothing collected yet.')),
    chartCard({ title: 'Collection coverage', sub: 'CVEs per publication year in the normalised KB (layer 2)', cls: 'col-6',
      draw: () => columns(yrs.map(r => ({ label: r.y, value: r.n, note: `${r.kev || 0} in KEV` })), { marks: o.kb ? [{ at: o.kb.meta.t0_cutoff.slice(0, 4), text: 'T0' }] : [] }),
      head: ['Year', 'CVEs'], rows: yrs.map(r => [r.y, r.n]) }),
    h('section', { class: 'card col-6' }, h('header', {}, h('h2', {}, 'Operational store')), tableOf(['Table', 'Rows'], Object.entries(p.store_counts).map(([k, v]) => [k, v])),
      p.analyst_labels.length ? h('div', { class: 'sub' }, 'Analyst labels: ' + p.analyst_labels.map(l => `${l.label} ${l.n}`).join(', ')) : null),
    h('section', { class: 'card col-12' }, h('header', {}, h('div', {}, h('h2', {}, 'Datasets'), h('div', { class: 'sub' }, 'Layers 3-4: versioned, split (temporal or by site), schema-validated. Datacard in data/datasets/<version>/DATACARD.md.'))),
      p.datasets.length ? p.datasets.map(dv => tableOf([`Dataset ${dv.version}`, 'train', 'val', 'test', 'split rule'], dv.datasets.map(c => [c.name, c.files.train.n, c.files.val.n, c.files.test.n, c.split_rule])))
      : empty('No datasets built. Run healci build-datasets.')),
    h('section', { class: 'card col-12' }, h('header', {}, h('h2', {}, 'Pipeline events')),
      h('div', { class: 'events' }, p.events.length ? p.events.map(e => h('div', {}, h('span', { class: 'muted' }, when(e.ts)), h('span', {}, e.source + ' ' + e.event), h('span', { class: 'muted' }, JSON.stringify(e.detail).slice(0, 140)))) : empty('No events.'))));
}

async function viewAgents() {
  const [a, p] = await Promise.all([api('/api/agents'), fetch('/api/pipeline').then(r => r.json())]);
  const oc = Object.fromEntries(a.outcomes.map(r => [r.outcome, r.n])), total = Object.values(oc).reduce((x, y) => x + y, 0);
  const names = { verified_fix: 'Verified fix', advice_only: 'Advice only', unresolved: 'Unresolved', escalated: 'Escalated to a human' };
  const ex = a.experiments;
  const modelRows = p.models.map(m => {
    const mt = m.metrics, t = mt.test || mt.comp_vuln?.model || {};
    const key = mt.test ? (mt.test.qwk != null ? `QWK ${mt.test.qwk.toFixed(3)}, macro-F1 ${mt.test.macro_f1.toFixed(3)}` : `AUROC ${(mt.test.auroc ?? NaN).toFixed(3)}`) : mt.comp_vuln ? `AUROC ${(mt.comp_vuln.model.auroc ?? NaN).toFixed(3)} (heuristic ${(mt.comp_vuln.heuristic.auroc ?? NaN).toFixed(3)})` : '';
    const beat = mt.beats_baselines ?? mt.beats_cvss_baseline ?? mt.beats_heuristic_on_comp_vuln ?? mt.beats_random_selection;
    return [m.name, m.version, key, beat == null ? '' : beat ? '✓ beats baseline' : '✕ does not beat baseline', mt.test_n ?? ''];
  });
  return h('div', { class: 'grid' },
    chartCard({ title: 'Trajectory outcomes', sub: `${fmt(total)} findings processed by the orchestrator`, cls: 'col-6',
      draw: () => barsH(Object.keys(names).map(k => ({ label: names[k], value: oc[k] || 0, tip: pct(oc[k] || 0, total) })), { padL: 160 }),
      head: ['Outcome', 'Findings'], rows: Object.keys(names).map(k => [names[k], oc[k] || 0]) }),
    chartCard({ title: 'First failing verifier', sub: 'Why candidate patches were rejected', cls: 'col-6',
      draw: () => barsH(Object.entries(a.first_fail).map(([k, v]) => ({ label: k, value: v })), { padL: 120 }),
      head: ['Verifier', 'Rejected candidates'], rows: Object.entries(a.first_fail) }),
    chartCard({ title: 'Rounds needed for verified fixes', sub: 'Actor-critic retries until the verifiers accept', cls: 'col-6',
      draw: () => barsH(a.rounds_to_fix.map(r => ({ label: r.r + (r.r === 1 ? ' round' : ' rounds'), value: r.n })), { padL: 90 }),
      head: ['Rounds', 'Findings'], rows: a.rounds_to_fix.map(r => [r.r, r.n]) }),
    chartCard({ title: 'Critic calibration', sub: 'Do critic scores match how often patches verify?', cls: 'col-6',
      draw: () => a.critic_calibration.length ? calibration(a.critic_calibration) : empty('No learned-critic scores yet. Train the critic and run lab-run.'),
      head: ['Score bin', 'Candidates', 'Verified rate'], rows: a.critic_calibration.map(r => [(r.b / 10).toFixed(1), r.n, r.rate.toFixed(2)]) }),
    ex ? chartCard({ title: 'Experiment: agent designs compared', sub: `${ex.n_sites} held-out synthetic sites, seed ${ex.seed}; whiskers are 95% Wilson intervals`, cls: 'col-12',
      draw: () => barsH(ex.designs.map(d => ({ label: d.name, value: 100 * d.rate, lo: 100 * d.lo, hi: 100 * d.hi, tipValue: `${(100 * d.rate).toFixed(1)}% verified`, tip: `${d.ok} of ${d.n} findings; ${d.calls.toFixed(2)} verifier calls and ${d.cands.toFixed(2)} candidates per finding` })), { padL: 300, suffix: '%', whisk: true }),
      head: ['Design', 'Verified-fix rate', 'Findings', 'Verifier calls / finding', 'Candidates / finding'], rows: ex.designs.map(d => [d.name, (100 * d.rate).toFixed(1) + '%', d.n, d.calls.toFixed(2), d.cands.toFixed(2)]) })
      : h('section', { class: 'card col-12' }, h('h2', {}, 'Experiments'), empty('Run `healci experiments` to compare single-shot, multi-agent and critic-guided designs.')),
    h('section', { class: 'card col-12' }, h('header', {}, h('div', {}, h('h2', {}, 'Trained models'), h('div', { class: 'sub' }, 'Each model is compared with a baseline on held-out data; the agents only use a model that beats it.'))),
      modelRows.length ? tableOf(['Model', 'Version', 'Held-out result', 'Gate', 'Test n'], modelRows) : empty('No models trained yet. Run healci train.')));
}

// ---- shell ---------------------------------------------------------------------------------------------------------
const VIEWS = { overview: viewOverview, findings: viewFindings, targets: viewTargets, pipeline: viewPipeline, agents: viewAgents };
async function render() {
  const view = $('#view');
  view.classList.add('loading');
  document.querySelectorAll('.only-findings').forEach(e => { e.style.display = state.tab === 'findings' ? '' : 'none'; });
  document.querySelectorAll('#tabs button').forEach(b => b.setAttribute('aria-selected', b.dataset.tab === state.tab));
  try {
    const node = await VIEWS[state.tab]();
    view.replaceChildren(node);
  } catch (e) { view.replaceChildren(h('div', { class: 'card' }, 'Could not load: ' + e.message)); }
  view.classList.remove('loading');
  const o = $('#f-origin').value;
  const banner = $('#banner');
  banner.hidden = !['all', 'lab_synthetic'].includes(o);
  banner.textContent = 'This scope includes synthetic lab data: sites generated with assumed priors to build and test the pipeline. They are not findings about real websites.';
}
async function loadRuns() {
  const o = await fetch('/api/overview').then(r => r.json());
  const sel = $('#f-run'), cur = sel.value;
  sel.replaceChildren(h('option', { value: '' }, 'All runs'), ...o.runs.map(r => h('option', { value: r.run_id }, `${r.run_id} (${r.findings ?? 0})`)));
  sel.value = cur;
  const k = o.kb;
  $('#kbchip').textContent = k ? `KB ${k.snapshot} | T0 ${k.meta.t0_cutoff} | EPSS ${(k.meta.epss_score_date || '').slice(0, 10)}` : 'no KB';
}
function setTab(t) { state.tab = VIEWS[t] ? t : 'overview'; $('#drawer').hidden = true; render(); }
document.querySelectorAll('#tabs button').forEach(b => b.addEventListener('click', () => { location.hash = b.dataset.tab; }));
addEventListener('hashchange', () => setTab(location.hash.slice(1)));
['f-origin', 'f-run', 'f-sev', 'f-status'].forEach(id => $('#' + id).addEventListener('change', render));
let qt; $('#f-q').addEventListener('input', () => { clearTimeout(qt); qt = setTimeout(render, 250); });
addEventListener('keydown', e => { if (e.key === 'Escape') { $('#drawer').hidden = true; tipHide(); } });
$('#theme').addEventListener('click', () => {
  const dark = document.documentElement.dataset.theme === 'dark' || (!document.documentElement.dataset.theme && matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'light' : 'dark';
  try { localStorage.setItem('healci-theme', document.documentElement.dataset.theme); } catch (e) { /* storage may be blocked */ }
});
try { const t = localStorage.getItem('healci-theme'); if (t) document.documentElement.dataset.theme = t; } catch (e) { /* ignore */ }
loadRuns().then(() => setTab(location.hash.slice(1) || 'overview'));
