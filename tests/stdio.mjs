import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const entry = fileURLToPath(new URL('../executas/proofgate-node/proofgate.cjs', import.meta.url));
const preload = fileURLToPath(new URL('./fixtures/preload.mjs', import.meta.url));

export function startPlugin(t, { offline = true, command = process.execPath, args = null, env = undefined } = {}) {
  const spawnArgs = args ?? [...(offline ? ['--import', preload] : []), entry];
  const child = spawn(command, spawnArgs, { stdio: 'pipe', env: env ?? process.env });
  const lines = createInterface({ input: child.stdout });
  const closed = once(child, 'close');
  let stderr = '';
  let id = 0;

  const pendingById = new Map();
  const nullQueue = [];
  const nullWaiters = [];

  child.stderr.setEncoding('utf8').on('data', (chunk) => {
    stderr += chunk;
  });

  lines.on('line', (line) => {
    if (!line.trim()) return;
    const data = JSON.parse(line);
    if (data.id === null) {
      const waiter = nullWaiters.shift();
      if (waiter) waiter.resolve(data);
      else nullQueue.push(data);
      return;
    }
    const waiter = pendingById.get(data.id);
    if (waiter) {
      pendingById.delete(data.id);
      waiter.resolve(data);
    }
  });

  lines.on('close', () => {
    for (const waiter of pendingById.values()) {
      waiter.reject(new Error(`Executa exited before replying: ${stderr}`));
    }
    pendingById.clear();
    while (nullWaiters.length) {
      nullWaiters.shift().reject(new Error(`Executa exited before replying: ${stderr}`));
    }
  });

  t.after(async () => {
    if (child.exitCode === null) child.kill();
    await closed;
    lines.close();
  });

  function write(text, expectedId) {
    const promise = new Promise((resolve, reject) => {
      if (expectedId === null) {
        if (nullQueue.length) return resolve(nullQueue.shift());
        nullWaiters.push({ resolve, reject });
      } else {
        pendingById.set(expectedId, { resolve, reject });
      }
    });
    child.stdin.write(`${text}\n`);
    return promise.then((data) => {
      assert.equal(data.jsonrpc, '2.0');
      assert.equal(data.id, expectedId);
      return data;
    });
  }

  function rpc(method, params) {
    const next = ++id;
    return write(JSON.stringify({ jsonrpc: '2.0', id: next, method, params }), next);
  }

  async function invoke(method, toolArgs) {
    const { result, error } = await rpc('invoke', { tool: method, arguments: toolArgs });
    assert.equal(error, undefined);
    assert.equal(result?.success, true, result?.error);
    assert.equal(result.data._display.blocks[0].type, 'markdown');
    assert.match(result.data._display.blocks[0].text, new RegExp(result.data.receipt.receipt_sha256));
    return result.data.receipt;
  }

  async function close() {
    child.stdin.end();
    assert.deepEqual(await closed, [0, null]);
    return stderr;
  }

  return { write, rpc, invoke, close };
}
