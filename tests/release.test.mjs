import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { startPlugin } from './stdio.mjs';

test('Given minted catalogue IDs, set-tool-id rewrites matching refs atomically and rejects invalid IDs', async () => {
  const stage = await mkdtemp(join(tmpdir(), 'proofgate-id-test-'));
  const script = 'scripts/set-tool-id.mjs';
  const files = [
    script,
    'manifest.json',
    'bundle/anna-tool-ids.js',
    'executas/proofgate-node/package.json',
    'executas/proofgate-node/executa.json',
    'executas/proofgate-skill/executa.json',
  ];
  const read = (file) => readFile(join(stage, file), 'utf8');
  const json = async (file) => JSON.parse(await read(file));
  try {
    for (const file of files) {
      const target = join(stage, file);
      await mkdir(dirname(target), { recursive: true });
      await copyFile(new URL(`../${file}`, import.meta.url), target);
    }
    const original = await read('manifest.json');
    const run = (...ids) => spawnSync(process.execPath, [join(stage, script), ...ids], { encoding: 'utf8' });
    assert.equal(run('bad-id').status, 1);
    assert.equal(run('tool-dev-proofgate-123456').status, 1);
    assert.equal(await read('manifest.json'), original);

    const tool = 'tool-verify-lab-proofgate-a7c9f812';
    const skill = 'skill-verify-lab-proofgate-27b9f7db';
    const result = run(tool, skill);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual((await json('manifest.json')).required_executas.map((ref) => ref.tool_id), [tool, skill]);
    assert.equal((await json('executas/proofgate-node/executa.json')).tool_id, tool);
    assert.equal((await json('executas/proofgate-skill/executa.json')).tool_id, skill);
    assert.deepEqual((await json('executas/proofgate-node/package.json')).bin, { [tool]: 'proofgate.cjs' });
    assert.ok((await read('bundle/anna-tool-ids.js')).includes(tool));
    assert.equal(run(tool, skill).status, 0);
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
});

test('Given packed release archive, extracting and launching bin/proofgate returns initialize and all 4 tools over stdio', { timeout: 10_000 }, async (t) => {
  const archive = fileURLToPath(new URL('../executas/proofgate-node/release/proofgate-1.0.0.tar.gz', import.meta.url));
  const stage = await mkdtemp(join(tmpdir(), 'proofgate-archive-smoke-'));
  try {
    execFileSync('tar', ['-xzf', archive, '-C', stage]);
    const launcher = join(stage, 'bin/proofgate');
    const plugin = startPlugin(t, {
      offline: false,
      command: launcher,
      args: [],
      env: { ...process.env, ANNA_NODE_EXECUTABLE: process.execPath },
    });
    const init = await plugin.rpc('initialize', { protocolVersion: '2.0' });
    assert.equal(init.result.protocolVersion, '2.0');
    assert.equal(init.result.server_info.name, 'proofgate-node');
    const desc = await plugin.rpc('describe');
    assert.deepEqual(
      desc.result.tools.map(({ name }) => name),
      ['verify_urls', 'verify_email_domain', 'verify_json_schema', 'audit_release_bundle'],
    );
    await plugin.close();
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
});
