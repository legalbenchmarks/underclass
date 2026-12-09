const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const vm = require('node:vm');

const html = readFileSync(new URL('../src/ui.html', `file://${__filename}`), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const createElement = () => {
  const node = {};
  Object.defineProperty(node, 'textContent', { set(v) { node.innerHTML = String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } });
  return node;
};
const context = vm.createContext({ addEventListener() {}, setInterval() {}, document: { createElement, getElementById() { return { addEventListener() {}, showModal() {}, classList: { add() {}, remove() {} } }; }, addEventListener() {} } });
// Execute the dashboard's actual script, including its startup calls with a minimal DOM.
context.localStorage = { getItem() { return ''; } };
context.fetch = async () => ({ status: 200, json: async () => ({}) });
vm.runInContext(script, context);
const remaining = (account, seconds) => context.formatRemaining(account, seconds).split('<br>')[0];
const codex = (primary, secondary) => ({
  backend: 'codex', usage: { rate_limit: { primary_window: primary, secondary_window: secondary } },
});

test('Claude shows percent left for both windows, including under one percent used', () => {
  const account = { backend: 'claude', observation: {
    five_hour: { utilization: 0.02 }, seven_day: { utilization: 0.84 },
  } };
  assert.equal(remaining(account, 18000), '98% left');
  assert.equal(remaining(account, 604800), '16% left');
  account.observation.five_hour.utilization = 0.005;
  assert.equal(remaining(account, 18000), '100% left');
});

test('Codex windows match duration, even when weekly is the primary or only window', () => {
  const weekly = { limit_window_seconds: 604800, used_percent: 8 };
  const session = { limit_window_seconds: 18000, used_percent: 25 };
  for (const account of [codex(session, weekly), codex(weekly, session)]) {
    assert.equal(remaining(account, 18000), '75% left');
    assert.equal(remaining(account, 604800), '92% left');
  }
  assert.equal(remaining(codex(weekly, null), 18000), '—');
  assert.equal(remaining(codex(weekly, null), 604800), '92% left');
});

test('unknown quota stays unknown; exhausted and out-of-range values stay within 0 to 100', () => {
  for (const account of [{ backend: 'claude' }, { backend: 'codex' }, { backend: 'copilot' }]) {
    assert.equal(remaining(account, 18000), '—');
    assert.equal(remaining(account, 604800), '—');
  }
  for (const used of [null, undefined, '25', NaN, Infinity]) {
    assert.equal(remaining(codex({ limit_window_seconds: 18000, used_percent: used }), 18000), '—');
  }
  for (const [used, expected] of [[100, '0% left'], [120, '0% left'], [-2, '100% left'], [0, '100% left']]) {
    assert.equal(remaining(codex({ limit_window_seconds: 18000, used_percent: used }), 18000), expected);
    assert.equal(remaining({ backend: 'claude', observation: { five_hour: { utilization: used / 100 } } }, 18000), expected);
  }
});

test('Accounts table has shared duration headings instead of provider-specific quota columns', () => {
  const table = html.match(/<table id="accounts">([\s\S]*?)<\/table>/)[1];
  assert.match(table, /<th>5h<\/th><th>1 week<\/th>/);
  assert.doesNotMatch(table, /Codex usage|<th>quota<\/th>|<th>renews in<\/th>/);
});

test('both providers show separate renewal countdowns even when healthy', () => {
  const now = 1800000000000;
  const sessionReset = now + 2 * 3600000 + 15 * 60000;
  const weekReset = now + 3 * 86400000 + 4 * 3600000;
  const accounts = [
    { backend: 'claude', status: 'healthy', observation: {
      five_hour: { utilization: 0.02, resets_at_ms: sessionReset },
      seven_day: { utilization: 0.84, resets_at_ms: weekReset },
    } },
    codex(
      { limit_window_seconds: 604800, used_percent: 84, reset_at: weekReset / 1000 },
      { limit_window_seconds: 18000, used_percent: 2, reset_at: sessionReset / 1000 },
    ),
  ];
  for (const account of accounts) {
    assert.equal(context.formatRemaining(account, 18000, now), '98% left<br><span class="muted">Renews in 2h 15m</span>');
    assert.equal(context.formatRemaining(account, 604800, now), '16% left<br><span class="muted">Renews in 3d 4h</span>');
  }
});

test('renewals distinguish unknown deadlines and elapsed data without negative countdowns', () => {
  const now = 1800000000000;
  for (const deadline of [null, undefined, 0, NaN, Infinity, '1800000000000']) {
    assert.equal(context.formatRenewal(deadline, now), 'Renewal unknown');
  }
  assert.equal(context.formatRenewal(now, now), 'Awaiting renewal update');
  assert.equal(context.formatRenewal(now - 3600000, now), 'Awaiting renewal update');
  assert.equal(context.formatRenewal(now + 1000, now), 'Renews in 1m');
  assert.equal(context.formatRenewal(now + 60000, now), 'Renews in 1m');
  assert.equal(context.formatRenewal(now + 3600000, now), 'Renews in 1h 0m');
  assert.equal(context.formatRenewal(now + 86400000, now), 'Renews in 1d 0h');
  assert.equal(context.formatRemaining(codex(null, null), 18000, now), '—');
  assert.match(context.formatRemaining(codex({ limit_window_seconds: 18000, used_percent: 2 }), 18000, now), /98% left.*Renewal unknown/);
});

test('Accounts sort by backend, then label regardless of case', () => {
  const rows = [
    { backend: 'codex', label: 'b@x' }, { backend: 'claude', label: 'Z@x' },
    { backend: 'claude', label: 'a@x' }, { backend: 'codex', label: 'A@x' },
  ];
  rows.sort(context.accountOrder);
  assert.deepEqual(rows.map(r => `${r.backend}/${r.label}`), ['claude/a@x', 'claude/Z@x', 'codex/A@x', 'codex/b@x']);
});

test('Plans show their current name with the list price on hover', () => {
  assert.match(context.formatPlan({ backend: 'claude', plan: 'ultra' }), /data-tip="Ultra: \$200 \/ month[^"]*">Ultra</);
  assert.match(context.formatPlan({ backend: 'codex', plan: 'prolite' }), /data-tip="Pro Lite: \$100 \/ month">Pro Lite</);
  assert.match(context.formatPlan({ backend: 'codex', plan: 'promax' }), />Pro \(Max\)</);
  assert.equal(context.formatPlan({ backend: 'copilot', plan: 'individual' }), 'individual');
  assert.equal(context.formatPlan({ backend: 'claude' }), '—');
});

test('Model-scoped weekly windows show model, percent left and renewal; absent is empty', () => {
  const now = Date.UTC(2026, 10, 28, 0, 0);
  const account = { backend: 'claude', observation: { scoped: [
    { model: 'Fable', utilization: 0.4, resets_at_ms: now + 3 * 86400000 },
  ] } };
  assert.equal(context.formatScoped(account, now), 'Fable week: 60% left, renews in 3d 0h');
  assert.equal(context.formatScoped({ backend: 'codex' }, now), '');
  assert.equal(context.formatResets({ backend: 'claude', observation: { reset_credits: null } }), '—');
  assert.equal(context.formatResets({ backend: 'claude', observation: { reset_credits: 2 } }), '2 available');
});

test('OpenCode Go shows rolling as 5h and weekly as 1 week, with the month in the tooltip', () => {
  const now = 1800000000000;
  const account = { backend: 'opencode', plan: 'go-plus', observation: {
    rolling: { status: 'ok', percent: 0, resets_at_ms: now + 2 * 3600000 + 15 * 60000 },
    weekly: { status: 'ok', percent: 16, resets_at_ms: now + 3 * 86400000 + 4 * 3600000 },
    monthly: { status: 'ok', percent: 50, resets_at_ms: now + 16 * 86400000 },
  } };
  assert.equal(context.formatRemaining(account, 18000, now), '100% left<br><span class="muted">Renews in 2h 15m</span>');
  assert.equal(context.formatRemaining(account, 604800, now), '84% left<br><span class="muted">Renews in 3d 4h</span>');
  assert.equal(context.formatMonthly(account, now), 'Month: 50% left, renews in 16d 0h');
  assert.match(context.formatPlan(account), /data-tip="Go Plus: \$40 \/ month">Go Plus</);
  assert.match(context.formatPlan({ backend: 'opencode', plan: 'go' }), /data-tip="Go: \$10 \/ month">Go</);
  assert.equal(remaining({ backend: 'opencode' }, 18000), '—');
  assert.equal(remaining({ backend: 'opencode', observation: { weekly: { percent: null } } }, 604800), '—');
  assert.equal(context.formatMonthly({ backend: 'opencode' }, now), '');
  assert.equal(context.formatMonthly({ backend: 'claude', observation: { monthly: { percent: 1 } } }, now), '');
  assert.equal(remaining({ backend: 'opencode', observation: { rolling: { percent: 120 } } }, 18000), '0% left');
});

test('the Add account dialog offers OpenCode Go by API key with a password field', () => {
  const dialog = html.match(/<dialog id="flowDialog">([\s\S]*?)<\/dialog>/)[1];
  assert.match(dialog, /<option value="opencode">OpenCode Go \(API key\)<\/option>/);
  assert.match(dialog, /<input id="flowKey" type="password"/);
  assert.match(html, /<select id="catalogBackend"[\s\S]*?<option value="opencode">opencode<\/option>/);
});

test('esc makes text safe inside quoted attributes', () => {
  assert.equal(context.esc(`a"b'c<d>&`), 'a&quot;b&#39;c&lt;d&gt;&amp;');
  assert.doesNotMatch(context.formatPlan({ backend: 'claude', plan: 'x" onmouseover="alert(1)' }), /" onmouseover="/);
});

test('every backend shows its monochrome mark before its name, unknown ones only their id', () => {
  for (const [id, name] of [['codex', 'Codex'], ['copilot', 'Copilot'], ['claude', 'Claude'], ['antigravity', 'Antigravity'], ['opencode', 'OpenCode Go']]) {
    const chip = context.backendChip(id);
    assert.match(chip, /^<span class="backend-chip" title="[a-z]+"><svg[^>]*viewBox="0 0 24 24"/, id);
    assert.ok(chip.endsWith(`</svg>${name}</span>`), id);
  }
  assert.equal(context.backendChip('<x>'), '<span class="backend-chip" title="&lt;x&gt;">&lt;x&gt;</span>');
  assert.equal(context.backendChip(null), '—');
  assert.equal(context.backendChip(undefined), '—');
});

test('Antigravity quota collapses to one line when every model shares it', () => {
  const now = Date.UTC(2026, 10, 29);
  const resets = now + 3 * 3600 * 1000;
  const shared = { backend: 'antigravity', observation: { models: [
    { id: 'gemini-4-neon-high', remaining: 0.99, resets_at_ms: resets },
    { id: 'gemini-4-neon-low', remaining: 0.99, resets_at_ms: resets },
    { id: 'gemini-3-flash', remaining: 0.99, resets_at_ms: resets },
  ] } };
  assert.equal(context.formatModelQuota(shared, now), 'All Gemini models: 99% left, renews in 3h 0m');
  const split = { backend: 'antigravity', observation: { models: [
    { id: 'gemini-4-neon-high', remaining: 0.4, resets_at_ms: resets },
    { id: 'gemini-4-neon-xhigh', remaining: 0.4, resets_at_ms: resets },
    { id: 'gemini-4-hydrogen-tiered-high', remaining: 1, resets_at_ms: resets },
  ] } };
  assert.equal(context.formatModelQuota(split, now),
    'gemini-4-neon: 40% left, renews in 3h 0m\ngemini-4-hydrogen: 100% left, renews in 3h 0m');
  assert.equal(context.formatModelQuota({ backend: 'codex' }, now), '');
});

test('Play and pause buttons open a confirmation modal before changing account status', async () => {
  const dialogHtml = html.match(/<dialog id="confirmDialog">([\s\S]*?)<\/dialog>/)[1];
  assert.match(dialogHtml, /id="confirmTitle"/);
  assert.match(dialogHtml, /id="confirmBody"/);
  assert.match(dialogHtml, /id="confirmOk"[^>]*onclick="submitConfirm\(\)"/);
  assert.match(dialogHtml, /onclick="closeConfirm\(\)">Cancel</);

  const pauseCopy = context.acctConfirmCopy({ label: 'a@x', backend: 'codex' }, 'disable');
  assert.equal(pauseCopy.title, 'Pause account');
  assert.match(pauseCopy.body, /a@x \(Codex\)/);
  assert.equal(pauseCopy.okLabel, 'Pause');

  const playCopy = context.acctConfirmCopy({ label: 'a@x', backend: 'claude' }, 'enable');
  assert.equal(playCopy.title, 'Enable account');
  assert.match(playCopy.body, /a@x \(Claude\)/);
  assert.equal(playCopy.okLabel, 'Enable');

  const els = new Map();
  let shown = 0;
  let closed = 0;
  const origGet = context.document.getElementById;
  const origFetch = context.fetch;
  const calls = [];
  context.document.getElementById = (id) => {
    if (!els.has(id)) {
      els.set(id, { textContent: '', showModal() { shown += 1; }, close() { closed += 1; }, addEventListener() {}, classList: { add() {}, remove() {} } });
    }
    return els.get(id);
  };
  context.fetch = async (path, opts) => {
    calls.push({ path, method: opts && opts.method });
    return { status: 200, json: async () => ({ accounts: [], requests: [], catalog: {} }) };
  };
  try {
    context.acct('acc-1', 'disable');
    assert.equal(shown, 1);
    assert.equal(calls.length, 0);
    assert.equal(els.get('confirmTitle').textContent, 'Pause account');
    context.closeConfirm();
    assert.equal(closed, 1);
    await context.submitConfirm();
    assert.equal(calls.length, 0);

    context.acct('acc-1', 'enable');
    assert.equal(shown, 2);
    assert.equal(els.get('confirmTitle').textContent, 'Enable account');
    await context.submitConfirm();
    assert.equal(calls[0].path, '/admin/api/accounts/acc-1/enable');
    assert.equal(calls[0].method, 'POST');
  } finally {
    context.document.getElementById = origGet;
    context.fetch = origFetch;
  }
});
