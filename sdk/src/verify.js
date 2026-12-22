// ---- sdk/src/verify.js: the offline verify page (sdk/dist/verify.html) ----
// Runs in the same module as the SDK bundle above it. Everything shown is built with textContent:
// nothing from a file is ever parsed as HTML.
{
  const $ = (id) => document.getElementById(id);
  const el = (tag, props = {}, ...kids) => {
    const e = Object.assign(document.createElement(tag), props);
    for (const k of kids) e.append(k);
    return e;
  };
  const list = (pairs) => el('dl', {}, ...pairs.flatMap(([k, v]) => [el('dt', { textContent: k }), el('dd', {}, v instanceof Node ? v : el('span', { textContent: String(v) }))]));
  const code = (t) => el('code', { textContent: t });
  const show = (box, ok, verdict, ...body) => {
    box.hidden = false;
    box.className = 'out ' + (ok ? 'ok' : 'bad');
    box.replaceChildren(el('p', { className: 'verdict', textContent: verdict }), ...body);
  };
  const plural = (n, w) => `${n.toLocaleString()} ${w}${n === 1 ? '' : 's'}`;

  $('ver').textContent = version;
  $('core').textContent = coreSha256;

  let deployment = null;
  let logFiles = [];
  const refresh = () => {
    $('log-go').disabled = !(deployment && logFiles.length);
    $('ev-go').disabled = !(deployment && $('ev').value.trim());
  };

  // Drop zones: a file dropped anywhere on a card goes to its input.
  for (const [zone, input] of [['dep-drop', 'dep-file'], ['log-drop', 'log-files']]) {
    const z = $(zone);
    z.addEventListener('dragover', (e) => { e.preventDefault(); z.classList.add('over'); });
    z.addEventListener('dragleave', () => z.classList.remove('over'));
    z.addEventListener('drop', (e) => {
      e.preventDefault(); z.classList.remove('over');
      const inp = $(input); inp.files = e.dataTransfer.files; inp.dispatchEvent(new Event('change'));
    });
  }
  // A file dropped outside a drop zone would otherwise make the browser open it, leaving the page.
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());

  $('dep-file').addEventListener('change', async () => {
    const f = $('dep-file').files[0];
    if (!f) return;
    try {
      const d = JSON.parse(await f.text());
      const core = await loadCore();
      const info = coreCall(core, 'zv_load_deployment', d);
      deployment = d;
      show($('dep-out'), true, `Deployment ${info.fingerprint}`, list([
        ['File', f.name],
        ['Fingerprint', code(info.fingerprint)],
        ['Accounts', `${info.accounts.length} at genesis: ${info.accounts.join(', ')}`],
        ['Approvers', info.approvers.join(', ')],
        ['Clock key', info.clock],
        ['Advisor', info.advisor ? `${info.advisor} (may hold a transfer up to ${info.maxAdvice} ticks)` : 'none'],
      ]));
    } catch (e) {
      deployment = null;
      show($('dep-out'), false, 'Not a valid deployment', el('p', { textContent: `${f.name}: ${e.message}` }));
    }
    refresh();
  });

  $('log-files').addEventListener('change', () => {
    logFiles = [...$('log-files').files];
    $('log-list').replaceChildren(...logFiles.map((f) => el('li', { textContent: `${f.name} — ${(f.size / 1024).toFixed(1)} KB` })));
    $('log-out').hidden = true;
    refresh();
  });
  $('ev').addEventListener('input', refresh);

  $('log-go').addEventListener('click', async () => {
    const btn = $('log-go'), bar = $('log-progress');
    btn.disabled = true; bar.hidden = false; bar.removeAttribute('value');
    $('log-out').hidden = true;
    const checkpoints = $('cps').value.split('\n').map((s) => s.trim()).filter(Boolean);
    const t0 = performance.now();
    try {
      const r = await verifyLog({ deployment, files: logFiles, checkpoints,
        onProgress: ({ events }) => { bar.title = `${events.toLocaleString()} events checked`; } });
      const secs = ((performance.now() - t0) / 1000).toFixed(1);
      const warn = r.warnings.map((w) => el('p', { className: 'warn', textContent: '⚠ ' + w }));
      if (!r.valid) {
        const where = r.file ? `${r.file}, line ${r.line}` : 'end of the log';
        show($('log-out'), false, '✗ This log does not verify', list([
          ['Problem', r.error],
          ['Where', where],
          ['Verified up to', r.seq ? `event ${r.seq} (everything before the problem is genuine)` : 'nothing'],
        ]), ...warn);
        return;
      }
      const kinds = Object.entries(r.events).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n.toLocaleString()} ${k}`).join(' · ') || 'none';
      const held = r.held.length
        ? el('table', {}, el('tr', {}, ...['Transfer', 'Payer', 'Payee', 'Amount', 'Held until'].map((h) => el('th', { textContent: h }))),
            ...r.held.map((h) => el('tr', {}, ...[h.id, h.payer, h.payee, h.amount, h.heldUntil].map((v) => el('td', { textContent: v })))))
        : 'none';
      show($('log-out'), true, `✓ This log is genuine: ${plural(r.seq, 'event')}, every one allowed by the proved rules`, list([
        ['Checkpoint', code(r.checkpoint)],
        ['Compare with', 'the ledger\'s /health "checkpoint" (or one you kept): the same value means the same history, event for event'],
        ['Your checkpoints', checkpoints.length ? `${r.checkpointsMatched.length} of ${checkpoints.length} found, all matching` : 'none given'],
        ['Events', kinds],
        ['Clock', r.now],
        ['Supply', r.supply],
        ['Accounts', r.accounts],
        ['Queued transfers', r.queued],
        ['Settled', r.settled],
        ['Frozen accounts', r.frozen.length ? r.frozen.join(', ') : 'none'],
        ['Held by the advisor', held],
        ['Deployment', code(r.fingerprint)],
        ['Took', `${secs} s`],
      ]), ...warn);
    } catch (e) {
      show($('log-out'), false, '✗ Could not verify', el('p', { textContent: e.message }));
    } finally {
      bar.hidden = true; refresh();
    }
  });

  $('ev-go').addEventListener('click', async () => {
    const text = $('ev').value.trim();
    try {
      const payer = $('ev-payer').value.trim() || undefined, epoch = $('ev-epoch').value.trim() || undefined;
      const r = await verifyEvent({ deployment, event: text, payer, epoch });
      const rows = [];
      if (r.line) rows.push(['Log line', `event ${r.line.seq}: its hash matches its content`], ['Hash', code(r.line.hash)]);
      if (r.signer) rows.push(['Signed by', r.signer]);
      if (r.approvers) rows.push(['Valid approvals from', r.approvers.join(', ') || 'none']);
      if (r.note) rows.push(['Note', r.note]);
      show($('ev-out'), r.valid, r.valid ? '✓ The signatures are genuine' : '✗ The signatures do not verify', list(rows));
    } catch (e) {
      show($('ev-out'), false, '✗ Could not verify', el('p', { textContent: e.message }));
    }
  });
}
