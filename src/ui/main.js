import { FAMILIES } from '../lib/generate.js';
import { makeZip } from './zip.js';

const $ = (s, r = document) => r.querySelector(s);
const el = (tag, props = {}, ...kids) => {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids.filter((k) => k != null));
  return e;
};

const state = { family: 'ed25519', param: null, result: null, busy: false };
const workerSrc = $('#worker-src').textContent;
let worker = null;

// ---------------------------------------------------------------- algorithm picker
function renderFamilies() {
  const host = $('#families');
  host.replaceChildren();
  for (const group of ['Classical', 'Post-quantum']) {
    const g = el('div', { className: 'fgroup' }, el('div', { className: 'fgroup-title', textContent: group }));
    const row = el('div', { className: 'chips', role: 'radiogroup', ariaLabel: group + ' algorithms' });
    for (const f of FAMILIES.filter((x) => x.group === group)) {
      const b = el('button', { type: 'button', className: 'chip' + (f.id === state.family ? ' on' : ''), role: 'radio', ariaChecked: String(f.id === state.family) , textContent: f.name });
      b.onclick = () => { state.family = f.id; state.param = null; renderFamilies(); renderParams(); renderOptions(); };
      row.append(b);
    }
    g.append(row);
    host.append(g);
  }
}

const fam = () => FAMILIES.find((f) => f.id === state.family);

function renderParams() {
  const f = fam();
  $('#blurb').textContent = f.blurb;
  $('#pq-note').hidden = !f.pq;
  const wrap = $('#param-wrap');
  wrap.hidden = !f.params;
  if (!f.params) return;
  $('#param-label').textContent = f.paramLabel;
  const sel = $('#param');
  sel.replaceChildren();
  const groups = {};
  for (const p of f.params) {
    const o = el('option', { value: p.v, textContent: p.l });
    if (p.g) (groups[p.g] ??= el('optgroup', { label: p.g })).append(o);
    else sel.append(o);
  }
  sel.append(...Object.values(groups));
  state.param = state.param ?? f.def;
  sel.value = state.param;
  sel.onchange = () => (state.param = sel.value);
}

function renderOptions() {
  const f = fam();
  $('#ssh-opt').hidden = !f.ssh;
  $('#cert-card').classList.toggle('disabled', !f.cert);
  $('#cert-toggle').disabled = !f.cert;
  $('#cert-na').hidden = f.cert;
  $('#cert-fields').hidden = !f.cert || !$('#cert-toggle').checked;
}

// ---------------------------------------------------------------- generation
function setBusy(b, msg) {
  state.busy = b;
  const btn = $('#go');
  btn.disabled = b;
  btn.textContent = b ? 'Generating…' : 'Generate keys';
  $('#status').textContent = msg || '';
}

function request() {
  const f = fam();
  const v = (id) => $(id).value.trim();
  const base = v('#basename') || 'key';
  return {
    family: f.id, param: state.param ?? undefined, baseName: base, comment: v('#comment'),
    cert: {
      enabled: f.cert && $('#cert-toggle').checked,
      subject: { CN: v('#cn'), O: v('#org'), OU: v('#ou'), C: v('#country') },
      days: Math.max(1, Math.min(36500, parseInt($('#days').value, 10) || 365)),
      san: $('#san').value.split(/[\s,;]+/).filter(Boolean),
      isCA: $('#isca').checked,
    },
  };
}

function runWorker(req) {
  return new Promise((resolve, reject) => {
    worker?.terminate();
    worker = new Worker(URL.createObjectURL(new Blob([workerSrc], { type: 'text/javascript' })));
    worker.onmessage = (e) => (e.data.ok ? resolve(e.data.result) : reject(new Error(e.data.error)));
    worker.onerror = (e) => reject(new Error(e.message || 'Worker failed'));
    worker.postMessage(req);
  });
}

async function generate() {
  if (state.busy) return;
  const req = request();
  if (req.cert.enabled && !req.cert.subject.CN) { $('#cn').focus(); $('#cn').setCustomValidity('Enter a common name'); $('#cn').reportValidity(); return; }
  setBusy(true, 'Working locally in a background thread…');
  try {
    state.result = await runWorker(req);
    renderResults();
    setBusy(false);
    $('#results').scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (err) {
    setBusy(false, '');
    $('#results').replaceChildren(el('div', { className: 'error', textContent: 'Generation failed: ' + err.message }));
  }
}

// ---------------------------------------------------------------- results
const GROUPS = { private: ['Private key', 'Keep secret. Anyone with this can impersonate you.'], public: ['Public key', 'Safe to share.'], ssh: ['SSH', 'OpenSSH formats.'], cert: ['Certificate', 'Self-signed X.509.'] };

function download(name, blob) {
  const a = el('a', { href: URL.createObjectURL(blob), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}
const dlFile = (f) => download(f.filename, new Blob([f.text], { type: f.mime }));

function flash(btn, text) {
  const old = btn.textContent; btn.textContent = text; btn.classList.add('ok');
  setTimeout(() => { btn.textContent = old; btn.classList.remove('ok'); }, 1200);
}

function fileCard(f) {
  const pre = el('pre', { className: 'preview', tabIndex: 0 });
  pre.textContent = f.text;
  const copy = el('button', { type: 'button', className: 'btn small', textContent: 'Copy' });
  copy.onclick = async () => { try { await navigator.clipboard.writeText(f.text); flash(copy, 'Copied'); } catch { flash(copy, 'Select & copy'); } };
  const dl = el('button', { type: 'button', className: 'btn small primary', textContent: 'Download' });
  dl.onclick = () => dlFile(f);
  return el('article', { className: 'file' + (f.secret ? ' secret' : '') },
    el('div', { className: 'file-head' },
      el('div', {}, el('div', { className: 'file-title' }, f.sub), el('div', { className: 'file-name', textContent: f.filename })),
      el('div', { className: 'file-actions' }, copy, dl)),
    f.hint ? el('p', { className: 'hint', textContent: f.hint }) : null,
    el('details', {}, el('summary', { textContent: 'Show contents' }), pre));
}

const fmtBytes = (n) => (n >= 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B');

function renderResults() {
  const { summary: s, files } = state.result;
  const stat = (k, v, mono) => el('div', { className: 'stat' }, el('div', { className: 'k', textContent: k }), el('div', { className: 'v' + (mono ? ' mono' : ''), textContent: v }));
  const stats = el('div', { className: 'stats' },
    stat('Algorithm', s.name + (s.pq ? ' · post-quantum' : '')),
    stat('Public key', fmtBytes(s.pubBytes)),
    stat('Security', `~${s.secBits}-bit`),
    stat('Generated in', s.ms + ' ms'),
  );
  const nodes = [
    el('div', { className: 'res-head' }, el('h2', { textContent: 'Your keys' }),
      (() => { const b = el('button', { type: 'button', className: 'btn', textContent: 'Download all (.zip)' });
        b.onclick = () => { const enc = new TextEncoder(); download(`${files[0].filename.split('.')[0]}-keys.zip`, makeZip(files.map((f) => ({ name: f.filename, data: enc.encode(f.text), mode: f.secret ? 0o600 : 0o644 })))); };
        return b; })()),
    stats,
  ];
  if (s.fingerprint) nodes.push(el('div', { className: 'fp' }, el('span', { textContent: 'SSH fingerprint ' }), el('code', { textContent: s.fingerprint })));
  if (s.cert) nodes.push(el('div', { className: 'fp' }, el('span', { textContent: 'Valid ' }), el('code', { textContent: `${s.cert.notBefore.slice(0, 10)} → ${s.cert.notAfter.slice(0, 10)}` }), el('span', { textContent: '  serial ' }), el('code', { textContent: s.cert.serial })));
  nodes.push(el('div', { className: 'notice', textContent: 'These keys exist only in this tab. Nothing was uploaded; reloading or closing the page discards them, so download what you need.' }));
  for (const g of ['ssh', 'private', 'public', 'cert']) {
    const list = files.filter((f) => f.group === g);
    if (!list.length) continue;
    nodes.push(el('section', { className: 'group' }, el('h3', { textContent: GROUPS[g][0] }), el('p', { className: 'sub', textContent: GROUPS[g][1] }), ...list.map(fileCard)));
  }
  if (s.pq) nodes.push(el('p', { className: 'foot', textContent: 'Post-quantum key and certificate encodings follow NIST FIPS 203/204/205 and the IETF LAMPS drafts/RFCs. OpenSSL 3.5+ reads them; OpenSSH and browsers do not accept PQ signature keys yet.' }));
  $('#results').replaceChildren(...nodes);
}

// ---------------------------------------------------------------- init
$('#cert-toggle').onchange = renderOptions;
$('#cn').oninput = (e) => e.target.setCustomValidity('');
$('#go').onclick = generate;
$('#form').onsubmit = (e) => { e.preventDefault(); generate(); };
renderFamilies(); renderParams(); renderOptions();
