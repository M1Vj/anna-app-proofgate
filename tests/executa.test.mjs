import assert from 'node:assert/strict';
import { test } from 'node:test';
import { verifyReceiptHash } from '../executas/proofgate-node/core/receipt.ts';
import protocol from '../executas/proofgate-node/protocol.json' with { type: 'json' };
import { startPlugin } from './stdio.mjs';

test('Given a fresh stdio Executa, initialize, describe, health and concurrent requests work', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);
  const handshake = await plugin.rpc('initialize', { protocolVersion: '2.0', capabilities: {} });
  assert.equal(handshake.result.protocolVersion, '2.0');
  assert.equal(handshake.result.server_info.name, 'proofgate-node');
  assert.deepEqual(handshake.result.capabilities, {});

  const describe = (await plugin.rpc('describe')).result;
  assert.deepEqual(describe, protocol);
  assert.deepEqual(
    describe.tools.map(({ name }) => name),
    ['verify_urls', 'verify_email_domain', 'verify_json_schema', 'audit_release_bundle'],
  );

  // Concurrent requests matched by id
  const [h1, d1, h2] = await Promise.all([
    plugin.rpc('health'),
    plugin.rpc('describe'),
    plugin.rpc('health'),
  ]);
  assert.equal(h1.result.status, 'ready');
  assert.equal(h2.result.status, 'ready');
  assert.equal(d1.result.tools.length, 4);

  const stats = JSON.parse(await plugin.close());
  assert.equal(stats.totalCalls, 0);
});

test('Given malformed JSON-RPC frames and invalid arguments, Executa returns JSON-RPC errors without crashing', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);
  assert.equal((await plugin.write('{not-json', null)).error.code, -32700);
  assert.equal((await plugin.write('null', null)).error.code, -32600);
  assert.equal((await plugin.rpc('initialize', { protocolVersion: '1.0' })).error.code, -32602);
  assert.equal((await plugin.rpc('unknown_method')).error.code, -32601);
  assert.equal((await plugin.rpc('invoke', { tool: '__proto__', arguments: {} })).error.code, -32601);
  assert.equal((await plugin.rpc('invoke', { tool: 'verify_urls', arguments: {} })).error.code, -32602);
  assert.equal((await plugin.rpc('invoke', { tool: 'verify_email_domain', arguments: { domain: 'not a domain' } })).error.code, -32602);
  assert.equal((await plugin.rpc('invoke', { tool: 'verify_json_schema', arguments: { payload: '{}' } })).error.code, -32602);
  assert.equal((await plugin.rpc('health', [])).error.code, -32602);
  assert.equal((await plugin.rpc('health')).result.status, 'ready');
  await plugin.close();
});

test('Given public URLs, redirects, 404s and HTTPS downgrades, verify_urls emits structured evidence and valid SHA-256 receipt', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);
  const receipt = await plugin.invoke('verify_urls', {
    text: 'Check https://example.com, [moved](https://old.example.org/post), https://dead.example.org/missing and https://downgrade.example.org/start.',
    timestamp_utc: '2026-12-08T12:00:00Z',
  });
  assert.equal(receipt.status, 'fail');
  assert.equal(receipt.data.total_urls, 4);
  assert.equal(receipt.data.reachable_urls, 3);
  assert.equal(receipt.data.broken_urls, 1);

  const moved = receipt.data.results.find((r) => r.requested_url === 'https://old.example.org/post');
  assert.equal(moved.final_url, 'https://new.example.org/post');
  assert.equal(moved.redirect_count, 1);
  assert.equal(moved.canonical_url, 'https://new.example.org/post');
  assert.equal(moved.title, 'Migrated Post');

  assert.ok(receipt.findings.some((f) => f.id === 'URL_HTTP_ERROR'));
  assert.ok(receipt.findings.some((f) => f.id === 'URL_HTTPS_DOWNGRADE'));
  assert.ok(await verifyReceiptHash(receipt));
  assert.equal(await verifyReceiptHash({ ...receipt, summary: 'tampered' }), false);
  await plugin.close();
});

test('Given SSRF targets and credential-bearing URLs, ProofGate blocks all network calls and redacts secrets from receipts', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);
  const ssrfTargets = [
    'http://localhost:8080/admin',
    'http://127.0.0.1/secret',
    'http://10.0.0.5/internal',
    'http://172.16.0.10/db',
    'http://192.168.1.1/router',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::1]/loopback',
    'http://[fc00::1]/ula',
    'http://[fe80::1]/link-local',
    'file:///etc/passwd',
    'ftp://example.com/archive.tar',
    'https://alice:topSecretPass99@example.com/private?token=tok_secret_xyz123',
  ];

  const receipt = await plugin.invoke('verify_urls', {
    urls: ssrfTargets,
    timestamp_utc: '2026-12-08T12:00:00Z',
  });
  assert.equal(receipt.status, 'fail');
  assert.equal(receipt.data.blocked_urls, ssrfTargets.length);
  assert.equal(receipt.data.reachable_urls, 0);
  const serialized = JSON.stringify(receipt);
  assert.doesNotMatch(serialized, /topSecretPass99|tok_secret_xyz123|alice:/);
  assert.match(serialized, /\[REDACTED\]/);
  assert.ok(await verifyReceiptHash(receipt));

  // Also test redirect-hop SSRF blocking (fetch starts on public host, redirects to metadata IP)
  const redirectReceipt = await plugin.invoke('verify_urls', {
    urls: ['https://ssrf-redirect.example.org/jump'],
  });
  assert.equal(redirectReceipt.data.blocked_urls, 1);
  assert.ok(redirectReceipt.findings.some((f) => f.id === 'URL_SSRF_BLOCKED'));

  const stats = JSON.parse(await plugin.close());
  // Only the public redirect origin should ever be contacted; zero SSRF targets fetched
  assert.deepEqual(stats.urlsFetched, ['https://ssrf-redirect.example.org/jump']);
});

test('Given healthy, spoofable, cyclic and fallback domains, verify_email_domain returns exact DNS evidence', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);

  const healthy = await plugin.invoke('verify_email_domain', {
    domain: 'github.com',
    dkim_selectors: ['s1'],
    timestamp_utc: '2026-12-08T12:00:00Z',
  });
  assert.equal(healthy.status, 'pass');
  assert.equal(healthy.data.spoofing_risk, 'low');
  assert.equal(healthy.data.mx.records.length, 2);
  assert.equal(healthy.data.spf.dns_lookups, 1);
  assert.equal(healthy.data.dmarc.policy, 'reject');
  assert.equal(healthy.data.mta_sts.policy.mode, 'enforce');
  assert.equal(healthy.data.bimi.logo_url, 'https://github.com/logo.svg');
  assert.equal(healthy.data.dkim.selectors[0].present, true);
  assert.ok(await verifyReceiptHash(healthy));

  const weak = await plugin.invoke('verify_email_domain', { domain: 'weak.example' });
  assert.equal(weak.status, 'fail');
  assert.equal(weak.data.spoofing_risk, 'high');
  assert.ok(weak.findings.some((f) => f.id === 'SPF_PERMISSIVE_ALL'));
  assert.ok(weak.findings.some((f) => f.id === 'DMARC_MISSING'));

  const cyclic = await plugin.invoke('verify_email_domain', { domain: 'cycle.example' });
  assert.equal(cyclic.status, 'fail');
  assert.ok(cyclic.findings.some((f) => f.id.startsWith('SPF_INCLUDE_CYCLE:')));

  const fallback = await plugin.invoke('verify_email_domain', { domain: 'fallback.example' });
  assert.equal(fallback.status, 'pass');
  assert.equal(fallback.data.doh_provider, 'dns.google');
  assert.equal(fallback.data.mx.null_mx, true);

  // SSRF DoH endpoint rejected cleanly
  const ssrfDoh = await plugin.rpc('invoke', {
    tool: 'verify_email_domain',
    arguments: { domain: 'github.com', doh_endpoint: 'http://127.0.0.1:8053/dns-query' },
  });
  assert.equal(ssrfDoh.result.success, false);
  assert.match(ssrfDoh.result.error, /Blocked non-public IPv4/);

  const stats = JSON.parse(await plugin.close());
  assert.ok(stats.dohCloudflareCalls > 0);
  assert.ok(stats.dohGoogleCalls > 0);
});

test('Given JSON payloads and schemas, verify_json_schema reports exact path-level pass/fail diagnostics', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);
  const schema = {
    $defs: {
      url: { type: 'string', format: 'uri' },
    },
    type: 'object',
    required: ['id', 'score', 'evidence'],
    properties: {
      id: { type: 'string', pattern: '^CLM-\\d+$' },
      score: { type: 'number', minimum: 0, maximum: 1 },
      evidence: {
        type: 'object',
        required: ['source'],
        properties: { source: { $ref: '#/$defs/url' } },
      },
    },
    additionalProperties: false,
  };

  const passReceipt = await plugin.invoke('verify_json_schema', {
    payload: JSON.stringify({ id: 'CLM-42', score: 0.95, evidence: { source: 'https://example.com' } }),
    schema: JSON.stringify(schema),
    required_evidence_fields: ['evidence.source'],
    timestamp_utc: '2026-12-08T12:00:00Z',
  });
  assert.equal(passReceipt.status, 'pass');
  assert.equal(passReceipt.data.valid, true);
  assert.equal(passReceipt.data.evidence_fields_passed, 1);
  assert.ok(await verifyReceiptHash(passReceipt));

  const failReceipt = await plugin.invoke('verify_json_schema', {
    payload: JSON.stringify({ id: 'BAD', score: 2.5, extra: true, evidence: { source: 'not-a-uri' } }),
    schema,
    required_evidence_fields: ['evidence.missing_hash'],
  });
  assert.equal(failReceipt.status, 'fail');
  assert.equal(failReceipt.data.valid, false);
  assert.ok(failReceipt.findings.some((f) => f.locator === 'json:/id' && f.id === 'JSON_SCHEMA_PATTERN'));
  assert.ok(failReceipt.findings.some((f) => f.locator === 'json:/score' && f.id === 'JSON_SCHEMA_MAXIMUM'));
  assert.ok(failReceipt.findings.some((f) => f.locator === 'json:/extra' && f.id === 'JSON_SCHEMA_ADDITIONALPROPERTIES'));
  assert.ok(failReceipt.findings.some((f) => f.locator === 'json:/evidence/source' && f.id === 'JSON_SCHEMA_FORMAT'));
  assert.ok(failReceipt.findings.some((f) => f.id === 'EVIDENCE_FIELD_MISSING'));

  await plugin.close();
});

test('Given a pasted release note, audit_release_bundle produces deterministic SHA-256 receipts', { timeout: 10_000 }, async (t) => {
  const plugin = startPlugin(t);
  const args = {
    content: [
      '# Release v1.0',
      'Docs: https://example.com and https://github.com',
      'Contact: release@github.com',
      '```json',
      '{"version":"1.0.0","evidence":{"source_url":"https://example.com"}}',
      '```',
    ].join('\n'),
    json_schema: JSON.stringify({
      type: 'object',
      required: ['version', 'evidence'],
      properties: { version: { type: 'string', pattern: '^\\d+\\.\\d+\\.\\d+$' } },
    }),
    required_evidence_fields: ['evidence.source_url'],
    timestamp_utc: '2026-12-08T12:00:00Z',
  };

  const first = await plugin.invoke('audit_release_bundle', args);
  const second = await plugin.invoke('audit_release_bundle', args);

  assert.equal(first.status, 'pass');
  assert.equal(first.receipt_sha256, second.receipt_sha256);
  assert.equal(first.data.counts.urls, 2);
  assert.equal(first.data.counts.domains, 1);
  assert.equal(first.data.json_audit.valid, true);
  assert.ok(await verifyReceiptHash(first));
  await plugin.close();
});
