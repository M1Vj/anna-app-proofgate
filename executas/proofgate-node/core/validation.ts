import { InvalidInputError, type ProofGateToolName } from './types.ts';

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/i;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
  context: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) {
      throw new InvalidInputError(`${context} contains unsupported property '${key}'.`);
    }
  }
}

function validateTimestamp(obj: Record<string, unknown>): void {
  if (obj.timestamp_utc !== undefined) {
    if (
      typeof obj.timestamp_utc !== 'string' ||
      obj.timestamp_utc.trim().length === 0 ||
      !Number.isFinite(Date.parse(obj.timestamp_utc))
    ) {
      throw new InvalidInputError('timestamp_utc must be a valid ISO-8601 date-time string.');
    }
  }
}

export function validateVerifyUrlsInput(args: unknown): void {
  if (!isPlainObject(args)) throw new InvalidInputError('Input must be a JSON object.');
  assertAllowedKeys(
    args,
    ['text', 'urls', 'check_security_headers', 'max_redirects', 'timestamp_utc'],
    'verify_urls',
  );
  validateTimestamp(args);

  const hasText = typeof args.text === 'string' && args.text.trim().length > 0;
  const hasUrls = Array.isArray(args.urls) && args.urls.length > 0;
  if (args.text !== undefined && typeof args.text !== 'string') {
    throw new InvalidInputError('text must be a string.');
  }
  if (typeof args.text === 'string' && args.text.length > 262_144) {
    throw new InvalidInputError('text exceeds the 256 KiB limit.');
  }
  if (args.urls !== undefined) {
    if (!Array.isArray(args.urls)) throw new InvalidInputError('urls must be an array of strings.');
    if (args.urls.length > 50) throw new InvalidInputError('urls supports at most 50 entries per request.');
    for (let i = 0; i < args.urls.length; i++) {
      if (typeof args.urls[i] !== 'string' || !(args.urls[i] as string).trim()) {
        throw new InvalidInputError(`urls[${i}] must be a non-empty string.`);
      }
    }
  }
  if (!hasText && !hasUrls) {
    throw new InvalidInputError('Provide non-empty text or at least one URL in urls.');
  }
  if (args.check_security_headers !== undefined && typeof args.check_security_headers !== 'boolean') {
    throw new InvalidInputError('check_security_headers must be a boolean.');
  }
  if (args.max_redirects !== undefined) {
    const max = args.max_redirects;
    if (typeof max !== 'number' || !Number.isInteger(max) || max < 0 || max > 10) {
      throw new InvalidInputError('max_redirects must be an integer between 0 and 10.');
    }
  }
}

export function validateVerifyEmailDomainInput(args: unknown): void {
  if (!isPlainObject(args)) throw new InvalidInputError('Input must be a JSON object.');
  assertAllowedKeys(
    args,
    ['domain', 'dkim_selectors', 'check_mta_sts_policy', 'doh_endpoint', 'timestamp_utc'],
    'verify_email_domain',
  );
  validateTimestamp(args);

  if (typeof args.domain !== 'string') {
    throw new InvalidInputError('domain must be a string.');
  }
  const normalized = args.domain.trim().replace(/\.$/, '');
  if (!DOMAIN_RE.test(normalized)) {
    throw new InvalidInputError(`Invalid domain name: '${args.domain}'.`);
  }

  if (args.dkim_selectors !== undefined) {
    if (!Array.isArray(args.dkim_selectors)) {
      throw new InvalidInputError('dkim_selectors must be an array of strings.');
    }
    if (args.dkim_selectors.length > 10) {
      throw new InvalidInputError('dkim_selectors supports at most 10 selectors.');
    }
    for (let i = 0; i < args.dkim_selectors.length; i++) {
      const sel = args.dkim_selectors[i];
      if (typeof sel !== 'string' || !SELECTOR_RE.test(sel.trim())) {
        throw new InvalidInputError(`Invalid DKIM selector at dkim_selectors[${i}].`);
      }
    }
  }

  if (args.check_mta_sts_policy !== undefined && typeof args.check_mta_sts_policy !== 'boolean') {
    throw new InvalidInputError('check_mta_sts_policy must be a boolean.');
  }
  if (args.doh_endpoint !== undefined) {
    if (typeof args.doh_endpoint !== 'string' || !args.doh_endpoint.trim()) {
      throw new InvalidInputError('doh_endpoint must be a non-empty string.');
    }
  }
}

export function validateVerifyJsonSchemaInput(args: unknown): void {
  if (!isPlainObject(args)) throw new InvalidInputError('Input must be a JSON object.');
  assertAllowedKeys(
    args,
    ['payload', 'schema', 'required_evidence_fields', 'timestamp_utc'],
    'verify_json_schema',
  );
  validateTimestamp(args);

  if (!Object.hasOwn(args, 'payload') || args.payload === undefined) {
    throw new InvalidInputError('payload is required.');
  }
  if (typeof args.payload === 'string' && args.payload.length > 524_288) {
    throw new InvalidInputError('payload exceeds the 512 KiB limit.');
  }
  if (!Object.hasOwn(args, 'schema') || args.schema === undefined) {
    throw new InvalidInputError('schema is required.');
  }
  if (typeof args.schema !== 'string' && !isPlainObject(args.schema)) {
    throw new InvalidInputError('schema must be a JSON Schema object or JSON string.');
  }
  if (typeof args.schema === 'string' && args.schema.length > 262_144) {
    throw new InvalidInputError('schema exceeds the 256 KiB limit.');
  }
  if (args.required_evidence_fields !== undefined) {
    if (
      !Array.isArray(args.required_evidence_fields) ||
      !args.required_evidence_fields.every((field) => typeof field === 'string' && field.trim().length > 0)
    ) {
      throw new InvalidInputError('required_evidence_fields must be an array of non-empty field paths.');
    }
    if (args.required_evidence_fields.length > 50) {
      throw new InvalidInputError('required_evidence_fields supports at most 50 paths.');
    }
  }
}

export function validateAuditReleaseBundleInput(args: unknown): void {
  if (!isPlainObject(args)) throw new InvalidInputError('Input must be a JSON object.');
  assertAllowedKeys(
    args,
    [
      'content',
      'domains',
      'json_schema',
      'json_payload',
      'required_evidence_fields',
      'check_security_headers',
      'timestamp_utc',
    ],
    'audit_release_bundle',
  );
  validateTimestamp(args);

  if (typeof args.content !== 'string' || !args.content.trim()) {
    throw new InvalidInputError('content must be a non-empty string.');
  }
  if (args.content.length > 524_288) {
    throw new InvalidInputError('content exceeds the 512 KiB limit.');
  }
  if (args.domains !== undefined) {
    if (!Array.isArray(args.domains)) throw new InvalidInputError('domains must be an array of domain names.');
    if (args.domains.length > 10) throw new InvalidInputError('domains supports at most 10 entries.');
    for (let i = 0; i < args.domains.length; i++) {
      const dom = args.domains[i];
      if (typeof dom !== 'string' || !DOMAIN_RE.test(dom.trim().replace(/\.$/, ''))) {
        throw new InvalidInputError(`Invalid domain name at domains[${i}].`);
      }
    }
  }
  if (args.json_schema !== undefined && typeof args.json_schema !== 'string' && !isPlainObject(args.json_schema)) {
    throw new InvalidInputError('json_schema must be a JSON Schema object or JSON string.');
  }
  if (args.required_evidence_fields !== undefined) {
    if (
      !Array.isArray(args.required_evidence_fields) ||
      !args.required_evidence_fields.every((field) => typeof field === 'string' && field.trim().length > 0)
    ) {
      throw new InvalidInputError('required_evidence_fields must be an array of non-empty field paths.');
    }
  }
  if (args.check_security_headers !== undefined && typeof args.check_security_headers !== 'boolean') {
    throw new InvalidInputError('check_security_headers must be a boolean.');
  }
}

export function validateToolInput(name: ProofGateToolName, args: unknown): void {
  switch (name) {
    case 'verify_urls':
      validateVerifyUrlsInput(args);
      return;
    case 'verify_email_domain':
      validateVerifyEmailDomainInput(args);
      return;
    case 'verify_json_schema':
      validateVerifyJsonSchemaInput(args);
      return;
    case 'audit_release_bundle':
      validateAuditReleaseBundleInput(args);
      return;
    default: {
      const exhaustive: never = name;
      throw new InvalidInputError(`Unknown ProofGate tool: ${String(exhaustive)}`);
    }
  }
}
