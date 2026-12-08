import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';

const [toolId, skillId, ...extra] = process.argv.slice(2);
const minted = (kind, id) =>
  typeof id === 'string' &&
  id.length <= 200 &&
  new RegExp(`^${kind}-[a-z0-9][a-z0-9-]*-[a-z0-9][a-z0-9-]*-[a-z0-9]{6,}$`).test(id) &&
  !/^(?:skill|tool)-(?:dev|test|changeme)-/.test(id);

if (!minted('tool', toolId) || (skillId && !minted('skill', skillId)) || extra.length) {
  process.stderr.write(`Usage: node ${process.argv[1]} TOOL_ID [SKILL_ID]\n`);
  process.exitCode = 1;
} else {
  await applyIds(toolId, skillId);
}

function json(value) {
  return JSON.stringify(value, null, 2) + '\n';
}

async function applyIds(tool, skill) {
  const paths = [
    'manifest.json',
    'executas/proofgate-node/executa.json',
    'executas/proofgate-node/package.json',
    'bundle/anna-tool-ids.js',
    'executas/proofgate-skill/executa.json',
  ];
  const files = paths.map((path) => new URL(`../${path}`, import.meta.url));
  const originals = await Promise.all(files.map((file) => readFile(file, 'utf8')));
  const [manifest, config, pkg] = originals.slice(0, 3).map(JSON.parse);
  const skillConfig = JSON.parse(originals[4]);
  const toolRef = manifest.required_executas.find((ref) =>
    ['bundled:proofgate-node', config.tool_id].includes(ref.tool_id),
  );
  const skillRef = manifest.required_executas.find((ref) =>
    ['bundled:proofgate-skill', skillConfig.tool_id].includes(ref.tool_id),
  );
  const entrypoint = pkg.bin[config.tool_id];
  if (!toolRef || !skillRef || !entrypoint || pkg.executa.tool_id !== config.tool_id) {
    throw new Error('ProofGate tool references are inconsistent. Restore matching files before applying IDs.');
  }
  toolRef.tool_id = config.tool_id = pkg.name = pkg.executa.tool_id = tool;
  pkg.bin = { [tool]: entrypoint };
  if (skill) skillRef.tool_id = skillConfig.tool_id = skill;

  const updated = [
    json(manifest),
    json(config),
    json(pkg),
    `globalThis.__ANNA_TOOL_IDS__ = ${JSON.stringify({ 'proofgate-node': tool }, null, 2)};\n`,
    skill ? json(skillConfig) : originals[4],
  ];
  const transaction = randomUUID();
  const staged = files.map((file) => new URL(`${file.href}.${transaction}.tmp`));
  const committed = [];
  try {
    await Promise.all(staged.map((file, index) => writeFile(file, updated[index], { flag: 'wx' })));
    for (const [index, file] of files.entries()) {
      await rename(staged[index], file);
      committed.push(index);
    }
  } catch (error) {
    await Promise.all(committed.map((index) => writeFile(files[index], originals[index])));
    throw error;
  } finally {
    await Promise.all(staged.map((file) => rm(file, { force: true })));
  }
  console.log(`ProofGate tool ID set to ${tool}.`);
  if (skill) console.log(`ProofGate skill ID set to ${skill}.`);
}
