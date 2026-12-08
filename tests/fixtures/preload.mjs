import { createMockUpstreamFetch } from './mock-upstream.ts';

process.env.PROOFGATE_USE_GLOBAL_FETCH = '1';
const { fetchImpl, stats } = createMockUpstreamFetch();
globalThis.fetch = fetchImpl;

process.once('exit', () => {
  process.stderr.write(JSON.stringify(stats) + '\n');
});
