import assert from 'node:assert/strict';
import { test } from 'node:test';
import { verifyReceiptHash } from '../executas/proofgate-node/core/receipt.ts';
import { startPlugin } from './stdio.mjs';

test('Live HTTPS URL verification checks https://example.com over stdio with verified SHA-256 receipt', { timeout: 45_000 }, async (t) => {
  const plugin = startPlugin(t, { offline: false });
  const receipt = await plugin.invoke('verify_urls', {
    urls: ['https://example.com'],
  });
  assert.equal(receipt.data.total_urls, 1);
  assert.equal(receipt.data.reachable_urls, 1);
  assert.equal(receipt.data.results[0].status, 200);
  assert.ok(await verifyReceiptHash(receipt));
  await plugin.close();
  t.diagnostic(`example.com HTTP ${receipt.data.results[0].status}; receipt ${receipt.receipt_sha256}`);
});

test('Live DNS-over-HTTPS verification checks github.com MX/SPF/DMARC over stdio with verified SHA-256 receipt', { timeout: 45_000 }, async (t) => {
  const plugin = startPlugin(t, { offline: false });
  const receipt = await plugin.invoke('verify_email_domain', {
    domain: 'github.com',
  });
  assert.equal(receipt.data.domain, 'github.com');
  assert.ok(receipt.data.mx.records.length > 0);
  assert.ok(receipt.data.spf.records.length === 1);
  assert.ok(receipt.data.dmarc.records.length === 1);
  assert.ok(['quarantine', 'reject'].includes(receipt.data.dmarc.policy));
  assert.ok(await verifyReceiptHash(receipt));
  await plugin.close();
  t.diagnostic(`github.com via ${receipt.data.doh_provider} (DMARC=${receipt.data.dmarc.policy}, risk=${receipt.data.spoofing_risk}); receipt ${receipt.receipt_sha256}`);
});
