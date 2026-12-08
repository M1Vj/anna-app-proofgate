import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import manifest from '../manifest.json' with { type: 'json' };
import executa from '../executas/proofgate-node/executa.json' with { type: 'json' };

const root = fileURLToPath(new URL('../', import.meta.url));
const stage = await mkdtemp(join(tmpdir(), 'proofgate-dev-'));
try {
  const local = join(stage, 'manifest.json');
  await writeFile(local, JSON.stringify({ ...manifest, required_executas: [{ tool_id: executa.tool_id }] }));
  const child = spawn(
    process.execPath,
    [
      join(root, 'node_modules/@anna-ai/cli/dist/cli.js'),
      'dev',
      '--cwd',
      root,
      '--manifest',
      local,
      '--bundle',
      join(root, 'bundle'),
      '--slug',
      'proofgate',
      '--executa',
      `dir=${join(root, 'executas/proofgate-node')}`,
      '--no-llm',
      ...process.argv.slice(2),
    ],
    { cwd: root, stdio: 'inherit' },
  );
  const stop = () => child.kill('SIGTERM');
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  try {
    const [code, signal] = await once(child, 'exit');
    process.exitCode = code ?? (signal === 'SIGTERM' ? 0 : 1);
  } finally {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
} finally {
  await rm(stage, { recursive: true, force: true });
}
