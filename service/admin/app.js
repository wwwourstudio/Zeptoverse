// The admin console: polls GET /v1/admin/status with the admin token, and can promote a standby
// (POST /v1/promote). Everything shown is built with textContent: nothing from the server is
// ever parsed as HTML. The token lives in sessionStorage: this tab only, gone when it closes.
const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const e = Object.assign(document.createElement(tag), props);
  for (const k of kids) e.append(k);
  return e;
};
const text = (t, cls) => el('span', { textContent: String(t), className: cls ?? '' });
const code = (t) => el('code', { textContent: String(t) });
const rows = (dl, pairs) => $(dl).replaceChildren(...pairs.filter(Boolean).flatMap(([k, v]) => [el('dt', { textContent: k }), el('dd', {}, v instanceof Node ? v : text(v))]));
const n = (x) => Number(x).toLocaleString();
const ago = (s) => (s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} days`);
const bytes = (b) => (b < 1024 ? `${b} B` : b < 1 << 20 ? `${(b / 1024).toFixed(1)} KB` : b < 1 << 30 ? `${(b / (1 << 20)).toFixed(1)} MB` : `${(b / (1 << 30)).toFixed(2)} GB`);
const table = (head, body, empty) => body.length
  ? el('table', {}, el('thead', {}, el('tr', {}, ...head.map((h) => el('th', { textContent: h })))),
      el('tbody', {}, ...body.map((r) => el('tr', {}, ...r.map((c) => el('td', {}, c instanceof Node ? c : text(c)))))))
  : el('p', { className: 'empty', textContent: empty });
const copyable = (value) => {
  const b = el('button', { className: 'ghost small', textContent: 'Copy', type: 'button' });
  b.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(value); b.textContent = 'Copied'; } catch { b.textContent = 'Select it'; }
    setTimeout(() => { b.textContent = 'Copy'; }, 1500);
  });
  return el('span', {}, code(value), b);
};

let token = sessionStorage.getItem('zv-admin') ?? '';
let last = null, timer = null, lastAt = 0;

async function api(path, init = {}) {
  const r = await fetch(path, { ...init, cache: 'no-store', headers: { ...init.headers, authorization: `Bearer ${token}` } });
  const body = await r.json().catch(() => ({}));
  if (r.status === 401) throw Object.assign(new Error('That token was refused.'), { auth: true });
  if (!r.ok) throw new Error(body.error ?? `HTTP ${r.status}`);
  return body;
}

function lockUp(message) {
  token = ''; sessionStorage.removeItem('zv-admin');
  clearTimeout(timer);
  $('dash').hidden = true; $('lock').hidden = true; $('role').hidden = true; $('fp').textContent = ''; $('updated').textContent = '';
  $('login').hidden = false;
  $('login-err').hidden = !message; $('login-err').textContent = message ?? '';
  $('token').value = ''; $('token').focus();
}

function summary(ev) {
  switch (ev.t) {
    case 'submit': return `${ev.payer} → ${ev.payee}: ${n(ev.amount)} (nonce ${ev.nonce})`;
    case 'settle': return `transfer ${ev.id} settled`;
    case 'cancel': return `transfer ${ev.id} cancelled`;
    case 'tick': return `clock → ${ev.time}`;
    case 'advise': return `transfer ${ev.id} held ${ev.extra} more ticks`;
    case 'open': return `account ${ev.id} opened (approver ${ev.approver})`;
    case 'freeze': return `account ${ev.key} frozen (${ev.approvals?.length ?? 0} approvals)`;
    case 'release': return `account ${ev.key} released (${ev.approvals?.length ?? 0} approvals)`;
    default: return ev.t;
  }
}

function render(s) {
  const standby = s.standby;
  const role = !s.ok ? 'stopped' : s.role;
  $('role').hidden = false;
  $('role').className = `pill ${role}`;
  $('role').textContent = standby?.stopped ? 'STANDBY · STOPPED' : s.role.toUpperCase();
  $('fp').textContent = `deployment ${s.fingerprint}`;

  rows('health', [
    ['Status', s.ok ? text('healthy', 'good') : text('needs attention', 'bad')],
    ['Role', s.role === 'leader' ? 'leader: accepts events' : 'standby: copies the leader, refuses events'],
    ['Events on disk', n(s.seq)],
    ['Checkpoint', copyable(s.checkpoint)],
    ['Up for', ago(s.uptimeSecs)],
    ['Version', s.version],
  ]);

  $('standby-card').hidden = !standby;
  if (standby) {
    rows('standby', [
      ['Leader', code(standby.leader)],
      ['Copying', standby.stopped ? text('stopped for good', 'bad') : standby.following ? text('yes, live', 'good') : 'catching up / reconnecting'],
      ['Leader is at', n(standby.leaderSeq)],
      ['Behind by', standby.lag === 0 ? text('0 events', 'good') : `${n(standby.lag)} events`],
      standby.error && ['Last problem', text(standby.error, standby.stopped ? 'bad' : '')],
    ]);
  }
  const copy = s.lastCopyRequest;
  $('repl-card').hidden = !!standby;
  rows('repl', [
    ['Serves its log', s.settings.replication ? 'yes (--replication-token)' : 'no: no standby can copy it'],
    s.settings.replication && ['Last standby request', copy
      ? `${ago(copy.secondsAgo)} ago, for the events after ${n(copy.after)}`
      : 'none since this server started'],
  ]);

  const L = s.ledger;
  rows('ledger', [
    ['Clock', L.now],
    ['Supply', n(L.supply)],
    ['Accounts', n(L.accounts)],
    ['Queued transfers', n(L.queued)],
    ['Settled so far', n(L.settled)],
    ['Held now', L.held.length ? text(n(L.held.length), 'bad') : '0'],
    ['Frozen accounts', n(L.frozenCount)],
  ]);
  const g = s.log;
  rows('log', g ? [
    ['File', s.settings.logFile ?? '—'],
    ['On disk', `events ${n(g.firstOnDisk)}–${n(s.seq)}, ${bytes(g.bytes)}`],
    ['Sealed segments', g.segments ? `${g.segments} (the active file starts at event ${n(g.activeFrom)})` : 'none (never rotated)'],
    ['Snapshot', g.snapshot != null ? `at event ${n(g.snapshot)}` : 'none yet'],
    ['Rotation snapshot', g.baseSnapshot != null ? `at event ${n(g.baseSnapshot)}` : 'none'],
  ] : [['Files', 'could not be read']]);
  const st = s.settings;
  rows('settings', [
    ['HTTPS', st.https ? (st.pqOnly ? 'yes, post-quantum only' : 'yes, post-quantum preferred') : 'no (plain HTTP: put TLS in front)'],
    ['Advisor', st.advisor ? 'on: risky transfers are held' : 'off'],
    ['Snapshot every', st.snapshotEvery ? `${n(st.snapshotEvery)} events` : 'off'],
    ['Rotate every', st.rotateEvery ? `${n(st.rotateEvery)} events` : 'off'],
    ['Keep settled', st.keepSettled ? `${n(st.keepSettled)} in memory` : 'all'],
    ['Browser origins', st.corsOrigins.length ? st.corsOrigins.join(', ') : 'none'],
  ]);

  $('held-n').textContent = L.held.length ? `(${L.held.length})` : '';
  $('held').replaceChildren(table(['Transfer', 'Payer', 'Payee', 'Amount', 'Queued at', 'Held until'],
    L.held.map((h) => [h.id, h.payer, h.payee, n(h.amount), h.submittedAt, h.heldUntil]), 'Nothing is held.'));
  $('frozen-n').textContent = L.frozenCount ? `(${L.frozenCount})` : '';
  $('frozen').replaceChildren(table(['Account', 'Until'],
    [...L.frozen.map((k) => [k, 'released by two approvers']), ...L.tempFrozen.map((t) => [t.id, `clock ${t.until}`])], 'No account is frozen.'));
  $('recent').replaceChildren(table(['#', 'Event', 'What', 'Hash'],
    s.recent.map((r) => [n(r.seq), r.event.t, summary(r.event), code(String(r.hash).slice(0, 16) + '…')]), 'No events yet.'));
}

async function refresh() {
  clearTimeout(timer);
  try {
    last = await api('/v1/admin/status');
    lastAt = Date.now();
    $('login').hidden = true; $('dash').hidden = false; $('lock').hidden = false;
    render(last);
  } catch (e) {
    if (e.auth) return lockUp(e.message);
    $('updated').textContent = `can't reach the server: ${e.message}`;
  }
  timer = setTimeout(refresh, 2000);
}
setInterval(() => { if (lastAt && token) $('updated').textContent = `updated ${Math.round((Date.now() - lastAt) / 1000)} s ago`; }, 1000);

$('login-form').addEventListener('submit', (e) => {
  e.preventDefault();
  token = $('token').value.trim();
  sessionStorage.setItem('zv-admin', token);
  refresh();
});
$('lock').addEventListener('click', () => lockUp());

const dlg = $('promote-dlg');
$('promote').addEventListener('click', () => {
  $('dlg-leader').textContent = last?.standby?.leader ?? '';
  $('dlg-seq').textContent = n((last?.seq ?? 0) + 1);
  $('dlg-fenced').checked = false; $('dlg-go').disabled = true; $('dlg-err').hidden = true;
  dlg.showModal();
});
$('dlg-fenced').addEventListener('change', () => { $('dlg-go').disabled = !$('dlg-fenced').checked; });
$('dlg-go').addEventListener('click', async (e) => {
  e.preventDefault();
  $('dlg-go').disabled = true;
  try {
    const r = await api('/v1/promote', { method: 'POST' });
    dlg.close();
    $('updated').textContent = `promoted at event ${n(r.seq)}`;
    refresh();
  } catch (err) {
    if (err.auth) { dlg.close(); return lockUp(err.message); }
    $('dlg-err').hidden = false; $('dlg-err').textContent = err.message;
  }
});

if (token) refresh(); else lockUp();
