import { createInterface } from 'node:readline';
import {
  auditReleaseBundle,
  createGuardedFetch,
  InvalidInputError,
  ProofGateError,
  redactSensitiveText,
  validateToolInput,
  verifyEmailDomain,
  verifyJsonSchema,
  verifyUrls,
} from './core/index.ts';

const version = '1.0.0';
const name = 'proofgate-node';
const timeout = 65;
const maxFrameBytes = 16 * 1024 * 1024;
const maxResultBytes = 3 * 1024 * 1024;

function parameter(paramName, type, description, details = {}) {
  return { name: paramName, type, description, required: false, ...details };
}

const manifest = {
  name,
  version,
  display_name: 'ProofGate Verifier',
  author: 'M1Vj',
  license: 'MIT',
  description: 'Verify public URLs, email domain DNS authentication, JSON Schema payloads and release notes with deterministic SHA-256 receipts.',
  category: 'productivity',
  runtime: { type: 'node', min_version: '22.0.0' },
  tools: [
    {
      name: 'verify_urls',
      timeout,
      description: 'Verify live HTTP reachability, redirects, canonical URLs, content types and security headers with SSRF protection.',
      parameters: [
        parameter('text', 'string', 'Markdown or plain text containing URLs to extract and verify.'),
        parameter('urls', 'array', 'Explicit list of public HTTP(S) URLs to verify (up to 25).', {
          items: { type: 'string' },
        }),
        parameter('check_security_headers', 'boolean', 'Check HSTS, CSP and X-Content-Type-Options on HTML responses. Defaults to true.'),
        parameter('max_redirects', 'integer', 'Maximum redirect hops to follow (0 to 10). Defaults to 5.'),
        parameter('timestamp_utc', 'string', 'Optional ISO-8601 UTC timestamp for deterministic receipt hashing.'),
      ],
    },
    {
      name: 'verify_email_domain',
      timeout,
      description: 'Query public DNS-over-HTTPS for MX, SPF, DMARC, MTA-STS, BIMI and optional DKIM selectors to flag spoofing and deliverability risks.',
      parameters: [
        parameter('domain', 'string', 'Public domain name to audit (for example github.com).', { required: true }),
        parameter('dkim_selectors', 'array', 'Optional DKIM selector names to check at <selector>._domainkey.<domain>.', {
          items: { type: 'string' },
        }),
        parameter('check_mta_sts_policy', 'boolean', 'Fetch https://mta-sts.<domain>/.well-known/mta-sts.txt when _mta-sts TXT is present. Defaults to true.'),
        parameter('doh_endpoint', 'string', 'Optional public DNS-over-HTTPS JSON endpoint override.'),
        parameter('timestamp_utc', 'string', 'Optional ISO-8601 UTC timestamp for deterministic receipt hashing.'),
      ],
    },
    {
      name: 'verify_json_schema',
      timeout,
      description: 'Validate a JSON payload against a JSON Schema and optional required evidence paths with path-level diagnostics.',
      parameters: [
        parameter('payload', 'string', 'JSON string (or JSON value) to validate.', { required: true }),
        parameter('schema', 'string', 'JSON Schema object or JSON string defining validation constraints.', { required: true }),
        parameter('required_evidence_fields', 'array', 'Optional dot-path or JSON Pointer fields that must be present and non-empty.', {
          items: { type: 'string' },
        }),
        parameter('timestamp_utc', 'string', 'Optional ISO-8601 UTC timestamp for deterministic receipt hashing.'),
      ],
    },
    {
      name: 'audit_release_bundle',
      timeout,
      description: 'Run a combined audit over a pasted draft or release note: extract and verify URLs, email domains and embedded JSON payloads in one SHA-256 receipt.',
      parameters: [
        parameter('content', 'string', 'Draft, announcement or release note text containing links, email addresses and optional fenced ```json block.', { required: true }),
        parameter('domains', 'array', 'Optional additional email-sending domains to verify via DoH.', {
          items: { type: 'string' },
        }),
        parameter('json_schema', 'string', 'Optional JSON Schema object or JSON string to validate the embedded or supplied JSON payload.'),
        parameter('json_payload', 'string', 'Optional explicit JSON payload to validate instead of extracting a fenced ```json block.'),
        parameter('required_evidence_fields', 'array', 'Optional required evidence paths for the JSON payload.', {
          items: { type: 'string' },
        }),
        parameter('check_security_headers', 'boolean', 'Check HTTP security headers on verified HTML pages. Defaults to true.'),
        parameter('timestamp_utc', 'string', 'Optional ISO-8601 UTC timestamp for deterministic receipt hashing.'),
      ],
    },
  ],
};

const tools = new Map(Object.entries({
  verify_urls: verifyUrls,
  verify_email_domain: verifyEmailDomain,
  verify_json_schema: verifyJsonSchema,
  audit_release_bundle: auditReleaseBundle,
}));

const statusLabel = { fail: 'Verification findings', partial: 'Partial coverage', pass: 'Checks passed' };
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const guardedFetch = createGuardedFetch();

function wireError(code, message) {
  return { error: { code, message } };
}

function timedOut() {
  return { result: { success: false, error: 'Verification timed out. Retry or split the input into smaller batches.' } };
}

let activeInvocations = 0;

async function invoke(params) {
  const run = tools.get(params.tool);
  if (!run) return wireError(-32601, 'Unknown ProofGate tool.');
  const args = params.arguments;
  try {
    validateToolInput(params.tool, args);
  } catch (error) {
    if (!(error instanceof InvalidInputError)) throw error;
    return wireError(-32602, redactSensitiveText(error.message).slice(0, 300));
  }

  if (activeInvocations >= 4) {
    return { result: { success: false, error: 'ProofGate is busy. Retry after another verification finishes.' } };
  }

  activeInvocations++;
  const now = Date.now();
  const remaining = Number.isFinite(params.deadline_ms) ? params.deadline_ms - now - 1500 : 58_000;
  const deadline = AbortSignal.timeout(Math.max(1, Math.min(remaining, 58_000)));
  const baseFetch = process.env.PROOFGATE_USE_GLOBAL_FETCH === '1' ? globalThis.fetch : guardedFetch;

  try {
    const receipt = await run(args, {
      fetchImpl: (url, options) => {
        deadline.throwIfAborted();
        const signal = options?.signal ? AbortSignal.any([deadline, options.signal]) : deadline;
        return baseFetch(url, { ...options, signal });
      },
    });
    if (deadline.aborted) return timedOut();

    const errorCount = receipt.findings.filter((f) => f.severity === 'error').length;
    const warnCount = receipt.findings.filter((f) => f.severity === 'warning').length;
    const display = `**ProofGate · ${statusLabel[receipt.status]}**\n\n`
      + `${receipt.summary}\n\n`
      + `${errorCount} error(s) · ${warnCount} warning(s) · ${receipt.not_tested.length} coverage note(s)\n\n`
      + `Receipt SHA-256 \`${receipt.receipt_sha256}\``;
    const data = { receipt, _display: { blocks: [{ type: 'markdown', text: display }] } };
    if (Buffer.byteLength(JSON.stringify(data)) > maxResultBytes) {
      return { result: { success: false, error: 'The receipt exceeds the inline limit. Split the input into smaller batches.' } };
    }
    return { result: { success: true, data, duration_ms: Date.now() - now } };
  } catch (error) {
    if (deadline.aborted) return timedOut();
    if (error instanceof ProofGateError) {
      return { result: { success: false, error: redactSensitiveText(error.message).slice(0, 400) } };
    }
    throw error;
  } finally {
    activeInvocations--;
  }
}

async function dispatch(method, params) {
  switch (method) {
    case 'initialize':
      if (params.protocolVersion !== '2.0') return wireError(-32602, 'Expected protocol version 2.0.');
      return { result: { protocolVersion: '2.0', server_info: { name, version }, capabilities: {} } };
    case 'describe':
      return { result: manifest };
    case 'health':
      return { result: { status: 'ready', message: '', details: {} } };
    case 'invoke':
      return invoke(params);
    default:
      return wireError(-32601, 'Method not found.');
  }
}

function send(id, payload) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id, ...payload })}\n`);
}

async function handleLine(line) {
  if (Buffer.byteLength(line) > maxFrameBytes) {
    return send(null, wireError(-32600, 'Request frame is too large.'));
  }
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    return send(null, wireError(-32700, 'Invalid JSON.'));
  }
  const id = request?.id;
  const validId = id === undefined || id === null || typeof id === 'string' || Number.isFinite(id);
  if (!isObject(request) || request.jsonrpc !== '2.0' || typeof request.method !== 'string' || !validId) {
    return send(null, wireError(-32600, 'Invalid JSON-RPC request.'));
  }
  if (id === undefined) return;
  if (request.params !== undefined && !isObject(request.params)) {
    return send(id, wireError(-32602, 'Expected named parameters.'));
  }
  try {
    send(id, await dispatch(request.method, request.params ?? {}));
  } catch {
    process.stderr.write('[proofgate] Unexpected invocation failure.\n');
    send(id, wireError(-32603, 'Internal ProofGate error.'));
  }
}

const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
input.on('line', (line) => {
  if (line.trim()) void handleLine(line);
});
