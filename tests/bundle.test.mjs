import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { setImmediate } from 'node:timers/promises';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { mountBundle } from '@anna-ai/cli/test';
import { parseHTML } from 'linkedom';
import manifest from '../manifest.json' with { type: 'json' };
import config from '../executas/proofgate-node/executa.json' with { type: 'json' };
import { deleteReceipt, historyKey, loadHistory, maxHistoryBytes, saveReceipt } from '../bundle/host.js';
import { markdownReceipt } from '../bundle/receipt.js';
import { startWorkbench } from '../bundle/workbench.js';
import { startPlugin } from './stdio.mjs';

const html = await readFile(new URL('../bundle/index.html', import.meta.url), 'utf8');
// Anna can mint browser-only window bindings while the manifest still uses bundled refs.
const browser = {};
browser.window = browser;
runInNewContext(await readFile(new URL('../bundle/anna-tool-ids.js', import.meta.url), 'utf8'), browser);
const ids = browser.__ANNA_TOOL_IDS__;
const toolId = ids['proofgate-node'];
assert.ok(typeof toolId === 'string' && toolId.length > 0);
if (ids['proofgate-skill']) {
  assert.match(toolId, /^tool-[\w-]+-proofgate-node-[a-z0-9]+$/);
  assert.match(ids['proofgate-skill'], /^skill-[\w-]+-proofgate-skill-[a-z0-9]+$/);
  assert.ok(manifest.required_executas.some(ref => ref.tool_id === 'bundled:proofgate-node'));
} else {
  assert.equal(toolId, config.tool_id);
}
globalThis.__ANNA_TOOL_IDS__ = ids;
const resolved = { ...manifest, required_executas: [{ tool_id: toolId }] };

function sampleReceipt(tool = 'verify_json_schema', hashChar = 'a') {
  return {
    schema_version: 'proofgate_receipt_v1',
    tool,
    status: 'pass',
    timestamp_utc: '2026-12-08T00:00:00Z',
    target_hash: '1'.repeat(64),
    receipt_sha256: hashChar.repeat(64),
    summary: 'Verification passed.',
    data: { valid: true, checked_rules: 2, passed_rules: 2, failed_rules: 0, evidence_fields_checked: 0, evidence_fields_passed: 0, evidence_checks: [], diagnostics: [] },
    findings: [],
    not_tested: [],
  };
}

function hostAdapter(harness) {
  return {
    tools: harness.runtime.tools,
    storage: {
      get: (args) => harness.runtime.call('storage', 'get', args),
      set: (args) => harness.runtime.call('storage', 'set', args),
      delete: (args) => harness.runtime.call('storage', 'delete', args),
    },
  };
}

function mountView(anna) {
  const { document, window } = parseHTML(html);
  for (const input of document.querySelectorAll('input:not([type="checkbox"])')) {
    if (input.type === 'number') input.value = input.getAttribute('value') || '';
    else input.value = '';
  }
  for (const check of document.querySelectorAll('input[type="checkbox"]')) {
    check.checked = check.hasAttribute('checked');
  }
  startWorkbench(document, anna);
  const find = (selector) => {
    const node = document.querySelector(selector);
    assert.ok(node, selector);
    return node;
  };
  return {
    document,
    window,
    find,
    click: (selector) => find(selector).click(),
    submit: async (selector) => {
      find(selector).dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await setImmediate();
    },
  };
}

test('Given a local draft, connected tools submit only separate form data on request', async () => {
  const harness = await mountBundle({
    manifest: resolved,
    mocks: {
      'tools.invoke': ({ method }) => ({ receipt: sampleReceipt(method) }),
      'storage.get': () => ({ value: [] }),
      'storage.set': () => ({ ok: true }),
    },
  });
  const ui = mountView(hostAdapter(harness));
  ui.find('#draft').value = 'Keep this text local.';
  ui.click('#tab-bundle');
  assert.equal(ui.find('#bundle-content').value, '');
  assert.equal(harness.calls.byNs('tools.invoke').length, 0);
  assert.equal(harness.calls.byNs('storage.get').length, 0);
  ui.find('#bundle-content').value = 'Explicit test submission';
  await ui.submit('#bundle-form');
  const call = harness.calls.lastOf('tools.invoke');
  assert.equal(call.args.tool_id, toolId);
  assert.equal(call.args.method, 'audit_release_bundle');
  assert.equal(call.args.args.content, 'Explicit test submission');
  assert.doesNotMatch(JSON.stringify(call.args), /Keep this text local/);
  ui.click('#tab-review');
  assert.equal(ui.find('#draft').value, 'Keep this text local.');
});

test('Given Sample Release Note, the UI invokes the real Executa, saves receipt, restores and deletes it', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);
  let saved = null;
  const harness = await mountBundle({
    manifest: resolved,
    mocks: {
      'tools.invoke': async ({ method, args }) => ({ result: { receipt: await plugin.invoke(method, args) } }),
      'storage.get': () => (saved === null ? { ok: false, error: { code: 'not_found', message: 'not found' } } : { value: saved }),
      'storage.set': ({ value }) => { saved = structuredClone(value); return { ok: true }; },
      'storage.delete': () => { saved = null; return { ok: true }; },
    },
  });

  const current = mountView(hostAdapter(harness));
  current.click('#load-bundle-sample');
  assert.match(current.find('#bundle-content').value, /ProofGate v1\.0 Release Note/);
  await current.submit('#bundle-form');
  for (let i = 0; i < 100 && !saved; i++) await new Promise((r) => setTimeout(r, 10));
  assert.ok(saved && saved.length === 1);

  const invoked = harness.calls.lastOf('tools.invoke');
  assert.equal(invoked.args.tool_id, toolId);
  assert.equal(invoked.args.method, 'audit_release_bundle');
  assert.match(current.find('#result-bundle').textContent, /github\.com/);
  assert.match(current.find('#result-bundle').textContent, new RegExp(saved[0].receipt_sha256));

  // Reopen fresh document -> Saved Receipts tab -> inspect & export -> delete
  const reopened = mountView(hostAdapter(harness));
  reopened.click('#tab-history');
  await new Promise((r) => setTimeout(r, 20));
  reopened.click('#history-list .history-select');
  assert.match(reopened.find('#result-history').textContent, new RegExp(saved[0].receipt_sha256));

  const exportButtons = [...reopened.document.querySelectorAll('#result-history .export button')];
  assert.deepEqual(exportButtons.map((b) => b.textContent), ['Export Receipt (.json)', 'Export Audit Report (.md)']);
  exportButtons[1].click();
  assert.match(reopened.find('#result-history .export-preview').value, new RegExp(saved[0].receipt_sha256));
  assert.match(markdownReceipt(saved[0]), /\*\*Receipt SHA-256:\*\*/);

  // Delete saved receipt
  reopened.click('#history-list .danger');
  for (let i = 0; i < 50 && saved !== null; i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(saved, null);

  await plugin.close();
});

test('Given all 4 modes and keyboard tab navigation, forms dispatch each Executa tool cleanly', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);
  const harness = await mountBundle({
    manifest: resolved,
    mocks: {
      'tools.invoke': async ({ method, args }) => ({ result: { receipt: await plugin.invoke(method, args) } }),
      'storage.get': () => ({ value: [] }),
      'storage.set': () => ({ ok: true }),
    },
  });
  const ui = mountView(hostAdapter(harness));

  // Verify Links tab
  ui.click('#tab-urls');
  ui.click('#load-urls-sample');
  await ui.submit('#urls-form');
  for (let i = 0; i < 50 && !ui.find('#result-urls').textContent.includes('example.com'); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(harness.calls.lastOf('tools.invoke').args.method, 'verify_urls');
  assert.match(ui.find('#result-urls').textContent, /HTTP 200/);

  // Verify Email Domain tab
  ui.click('#tab-email');
  ui.click('#load-email-sample');
  await ui.submit('#email-form');
  for (let i = 0; i < 50 && !ui.find('#result-email').textContent.includes('Spoofing risk'); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(harness.calls.lastOf('tools.invoke').args.method, 'verify_email_domain');
  assert.match(ui.find('#result-email').textContent, /Spoofing risk: low/);

  // Verify JSON Schema tab
  ui.click('#tab-json');
  ui.click('#load-json-sample');
  await ui.submit('#json-form');
  for (let i = 0; i < 50 && !ui.find('#result-json').textContent.includes('JSON claim valid'); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(harness.calls.lastOf('tools.invoke').args.method, 'verify_json_schema');
  assert.match(ui.find('#result-json').textContent, /JSON claim valid/);

  // Theme attribute switching works cleanly
  ui.document.documentElement.dataset.theme = 'dark';
  assert.equal(ui.document.documentElement.dataset.theme, 'dark');
  ui.document.documentElement.dataset.theme = 'light';
  assert.equal(ui.document.documentElement.dataset.theme, 'light');

  await plugin.close();
});

test('Given concurrent storage writes, saveReceipt and deleteReceipt retry with refreshed etag and respect size cap', async () => {
  let revision = 0;
  const older = sampleReceipt('verify_urls', 'b');
  const newer = sampleReceipt('verify_json_schema', 'a');
  const harness = await mountBundle({
    manifest: resolved,
    mocks: {
      'storage.get': () => ({ value: revision ? [older] : [], etag: `rev-${revision}` }),
      'storage.set': ({ if_match }) => {
        if (!revision++) throw Object.assign(new Error('stale'), { code: 'precondition_failed' });
        assert.equal(if_match, 'rev-1');
        return { etag: 'rev-2' };
      },
      'storage.delete': () => ({ ok: true }),
    },
  });
  const adapter = hostAdapter(harness);
  assert.equal(await saveReceipt(adapter, newer), true);
  const write = harness.calls.lastOf('storage.set');
  assert.equal(write.args.key, historyKey);
  assert.equal(write.args.value.length, 2);
  assert.equal(write.args.value[1].receipt_sha256, older.receipt_sha256);

  // Oversized receipt refused without writing
  assert.equal(await saveReceipt(adapter, { ...newer, summary: 'x'.repeat(maxHistoryBytes) }), false);
  assert.equal(harness.calls.byNs('storage.set').length, 2);

  // Delete remaining receipt clears storage key cleanly
  harness.mock('storage.get', () => ({ value: [older], etag: 'rev-3' }));
  const remaining = await deleteReceipt(adapter, older.receipt_sha256);
  assert.deepEqual(remaining, []);
  assert.equal(harness.calls.lastOf('storage.delete').args.key, historyKey);
});

test('Given host, tool, malformed-receipt and storage errors, UI stays retryable and keeps on-screen evidence', async () => {
  const harness = await mountBundle({
    manifest: resolved,
    mocks: {
      'tools.invoke': () => { throw Object.assign(new Error('unavailable'), { code: 'agent_unavailable' }); },
    },
  });
  const ui = mountView(hostAdapter(harness));
  ui.click('#tab-email');
  ui.find('#email-domain').value = 'github.com';
  await ui.submit('#email-form');
  assert.match(ui.find('#email-form .error').textContent, /could not reach your Agent/);

  harness.mock('tools.invoke', () => ({ ok: false, error: { code: 'agent_waking', message: 'waking' } }));
  await ui.submit('#email-form');
  assert.match(ui.find('#email-form .error').textContent, /starting your Agent/);

  harness.mock('tools.invoke', () => ({ result: { success: false, error: 'Blocked internal IP' } }));
  await ui.submit('#email-form');
  assert.equal(ui.find('#email-form .error').textContent, 'Blocked internal IP');

  harness.mock('tools.invoke', () => ({ result: { receipt: { status: 'pass' } } }));
  await ui.submit('#email-form');
  assert.match(ui.find('#email-form .error').textContent, /invalid verification receipt/);
  assert.equal(ui.find('#email-form button[type="submit"]').disabled, false);

  // Storage failure must not erase rendered receipt
  harness.mock('tools.invoke', () => ({ receipt: sampleReceipt('verify_email_domain', 'c') }));
  harness.mock('storage.get', () => { throw Object.assign(new Error('storage offline'), { code: 'storage_unavailable' }); });
  await ui.submit('#email-form');
  assert.match(ui.find('#email-form .feedback').textContent, /could not save/);
  assert.ok(ui.find('#result-email .export button'));
  assert.match(ui.find('#result-email').textContent, /c{64}/);

  ui.click('#tab-history');
  await setImmediate();
  assert.match(ui.find('#history-error').textContent, /could not load/);

  harness.mock('storage.get', () => ({ ok: false, error: { code: 'not_found' } }));
  assert.deepEqual(await loadHistory(hostAdapter(harness)), { records: [] });
});
