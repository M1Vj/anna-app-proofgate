import { buildReceipt, canonicalizeJson } from '../receipt.ts';
import { validateVerifyJsonSchemaInput } from '../validation.ts';
import {
  InvalidInputError,
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type VerifyJsonSchemaInput,
} from '../types.ts';

export interface SchemaDiagnostic {
  path: string;
  keyword: string;
  status: 'pass' | 'fail';
  message: string;
}

const MAX_DEPTH = 40;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const DATETIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i;
const HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function escapePointer(segment: string): string {
  return segment.replace(/~/g, '~0').replace(/\//g, '~1');
}

function joinPointer(base: string, segment: string | number): string {
  return `${base}/${escapePointer(String(segment))}`;
}

function jsonTypeOf(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
  return typeof value;
}

function matchesType(value: unknown, expected: string): boolean {
  if (expected === 'number') return typeof value === 'number' && Number.isFinite(value);
  if (expected === 'integer') return typeof value === 'number' && Number.isInteger(value);
  return jsonTypeOf(value) === expected;
}

function checkFormat(value: string, format: string): boolean | null {
  switch (format) {
    case 'email':
      return EMAIL_RE.test(value);
    case 'uri':
    case 'url':
      try {
        const u = new URL(value);
        return Boolean(u.protocol);
      } catch {
        return false;
      }
    case 'date':
      return DATE_RE.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`));
    case 'date-time':
      return DATETIME_RE.test(value) && Number.isFinite(Date.parse(value));
    case 'uuid':
      return UUID_RE.test(value);
    case 'hostname':
      return HOSTNAME_RE.test(value);
    case 'ipv4':
      return IPV4_RE.test(value);
    default:
      return null;
  }
}

function resolveLocalRef(rootSchema: Record<string, unknown>, ref: string): Record<string, unknown> | null {
  if (!ref.startsWith('#/')) return null;
  const parts = ref.slice(2).split('/').map((part) => part.replace(/~1/g, '/').replace(/~0/g, '~'));
  let current: unknown = rootSchema;
  for (const part of parts) {
    if (!isPlainObject(current) || !Object.hasOwn(current, part)) return null;
    current = current[part];
  }
  return isPlainObject(current) ? current : null;
}

interface ValidationContext {
  rootSchema: Record<string, unknown>;
  diagnostics: SchemaDiagnostic[];
  unsupportedKeywords: Set<string>;
}

function validateNode(
  value: unknown,
  schema: Record<string, unknown>,
  path: string,
  ctx: ValidationContext,
  depth: number,
  activeRefs: Set<string>,
): boolean {
  const displayPath = path || '/';
  if (depth > MAX_DEPTH) {
    ctx.diagnostics.push({
      path: displayPath,
      keyword: 'depth',
      status: 'fail',
      message: `Maximum validation depth (${MAX_DEPTH}) exceeded.`,
    });
    return false;
  }

  let valid = true;

  if (typeof schema.$ref === 'string') {
    const ref = schema.$ref;
    if (activeRefs.has(ref)) {
      ctx.diagnostics.push({
        path: displayPath,
        keyword: '$ref',
        status: 'fail',
        message: `Circular $ref detected: ${ref}.`,
      });
      return false;
    }
    const target = resolveLocalRef(ctx.rootSchema, ref);
    if (!target) {
      ctx.diagnostics.push({
        path: displayPath,
        keyword: '$ref',
        status: 'fail',
        message: `Unresolvable or external $ref '${ref}' (only local #/ references are supported).`,
      });
      return false;
    }
    const nextRefs = new Set(activeRefs);
    nextRefs.add(ref);
    if (!validateNode(value, target, path, ctx, depth + 1, nextRefs)) valid = false;
  }

  if (schema.type !== undefined) {
    const allowed = Array.isArray(schema.type) ? schema.type.map(String) : [String(schema.type)];
    const ok = allowed.some((t) => matchesType(value, t));
    ctx.diagnostics.push({
      path: displayPath,
      keyword: 'type',
      status: ok ? 'pass' : 'fail',
      message: ok
        ? `Value matches type ${allowed.join(' | ')}.`
        : `Expected type ${allowed.join(' | ')}, received ${jsonTypeOf(value)}.`,
    });
    if (!ok) valid = false;
  }

  if (Object.hasOwn(schema, 'const')) {
    const ok = canonicalizeJson(value) === canonicalizeJson(schema.const);
    ctx.diagnostics.push({
      path: displayPath,
      keyword: 'const',
      status: ok ? 'pass' : 'fail',
      message: ok ? 'Value matches expected const.' : `Value does not match required const ${JSON.stringify(schema.const)}.`,
    });
    if (!ok) valid = false;
  }

  if (Array.isArray(schema.enum)) {
    const serialized = canonicalizeJson(value);
    const ok = schema.enum.some((entry) => canonicalizeJson(entry) === serialized);
    ctx.diagnostics.push({
      path: displayPath,
      keyword: 'enum',
      status: ok ? 'pass' : 'fail',
      message: ok ? 'Value is within allowed enum values.' : `Value is not one of the allowed enum values.`,
    });
    if (!ok) valid = false;
  }

  if (typeof value === 'string') {
    const len = [...value].length;
    if (typeof schema.minLength === 'number') {
      const ok = len >= schema.minLength;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'minLength',
        status: ok ? 'pass' : 'fail',
        message: ok ? `Length ${len} >= ${schema.minLength}.` : `String length ${len} is shorter than minLength ${schema.minLength}.`,
      });
      if (!ok) valid = false;
    }
    if (typeof schema.maxLength === 'number') {
      const ok = len <= schema.maxLength;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'maxLength',
        status: ok ? 'pass' : 'fail',
        message: ok ? `Length ${len} <= ${schema.maxLength}.` : `String length ${len} exceeds maxLength ${schema.maxLength}.`,
      });
      if (!ok) valid = false;
    }
    if (typeof schema.pattern === 'string') {
      try {
        const re = new RegExp(schema.pattern);
        const ok = re.test(value);
        ctx.diagnostics.push({
          path: displayPath,
          keyword: 'pattern',
          status: ok ? 'pass' : 'fail',
          message: ok ? `Matches pattern /${schema.pattern}/.` : `String does not match pattern /${schema.pattern}/.`,
        });
        if (!ok) valid = false;
      } catch {
        ctx.diagnostics.push({
          path: displayPath,
          keyword: 'pattern',
          status: 'fail',
          message: `Schema contains an invalid regular expression pattern.`,
        });
        valid = false;
      }
    }
    if (typeof schema.format === 'string') {
      const formatResult = checkFormat(value, schema.format);
      if (formatResult === null) {
        ctx.unsupportedKeywords.add(`format:${schema.format}`);
      } else {
        ctx.diagnostics.push({
          path: displayPath,
          keyword: 'format',
          status: formatResult ? 'pass' : 'fail',
          message: formatResult
            ? `String matches format '${schema.format}'.`
            : `String does not satisfy format '${schema.format}'.`,
        });
        if (!formatResult) valid = false;
      }
    }
  }

  if (typeof value === 'number' && Number.isFinite(value)) {
    if (typeof schema.minimum === 'number') {
      const ok = value >= schema.minimum;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'minimum',
        status: ok ? 'pass' : 'fail',
        message: ok ? `${value} >= ${schema.minimum}.` : `Value ${value} is less than minimum ${schema.minimum}.`,
      });
      if (!ok) valid = false;
    }
    if (typeof schema.maximum === 'number') {
      const ok = value <= schema.maximum;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'maximum',
        status: ok ? 'pass' : 'fail',
        message: ok ? `${value} <= ${schema.maximum}.` : `Value ${value} exceeds maximum ${schema.maximum}.`,
      });
      if (!ok) valid = false;
    }
    if (typeof schema.exclusiveMinimum === 'number') {
      const ok = value > schema.exclusiveMinimum;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'exclusiveMinimum',
        status: ok ? 'pass' : 'fail',
        message: ok ? `${value} > ${schema.exclusiveMinimum}.` : `Value ${value} must be > ${schema.exclusiveMinimum}.`,
      });
      if (!ok) valid = false;
    }
    if (typeof schema.exclusiveMaximum === 'number') {
      const ok = value < schema.exclusiveMaximum;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'exclusiveMaximum',
        status: ok ? 'pass' : 'fail',
        message: ok ? `${value} < ${schema.exclusiveMaximum}.` : `Value ${value} must be < ${schema.exclusiveMaximum}.`,
      });
      if (!ok) valid = false;
    }
    if (typeof schema.multipleOf === 'number' && schema.multipleOf > 0) {
      const quotient = value / schema.multipleOf;
      const ok = Math.abs(quotient - Math.round(quotient)) < 1e-9;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'multipleOf',
        status: ok ? 'pass' : 'fail',
        message: ok ? `${value} is a multiple of ${schema.multipleOf}.` : `Value ${value} is not a multiple of ${schema.multipleOf}.`,
      });
      if (!ok) valid = false;
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number') {
      const ok = value.length >= schema.minItems;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'minItems',
        status: ok ? 'pass' : 'fail',
        message: ok ? `Array has ${value.length} >= ${schema.minItems} item(s).` : `Array has ${value.length} item(s); minimum is ${schema.minItems}.`,
      });
      if (!ok) valid = false;
    }
    if (typeof schema.maxItems === 'number') {
      const ok = value.length <= schema.maxItems;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'maxItems',
        status: ok ? 'pass' : 'fail',
        message: ok ? `Array has ${value.length} <= ${schema.maxItems} item(s).` : `Array has ${value.length} item(s); maximum is ${schema.maxItems}.`,
      });
      if (!ok) valid = false;
    }
    if (schema.uniqueItems === true) {
      const seen = new Set(value.map((item) => canonicalizeJson(item)));
      const ok = seen.size === value.length;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'uniqueItems',
        status: ok ? 'pass' : 'fail',
        message: ok ? 'All array items are unique.' : 'Array contains duplicate items.',
      });
      if (!ok) valid = false;
    }
    if (Array.isArray(schema.prefixItems)) {
      for (let i = 0; i < Math.min(value.length, schema.prefixItems.length); i++) {
        const sub = schema.prefixItems[i];
        if (isPlainObject(sub)) {
          if (!validateNode(value[i], sub, joinPointer(path, i), ctx, depth + 1, activeRefs)) valid = false;
        }
      }
    }
    if (isPlainObject(schema.items)) {
      const start = Array.isArray(schema.prefixItems) ? schema.prefixItems.length : 0;
      for (let i = start; i < value.length; i++) {
        if (!validateNode(value[i], schema.items, joinPointer(path, i), ctx, depth + 1, activeRefs)) valid = false;
      }
    }
  }

  if (isPlainObject(value)) {
    const keys = Object.keys(value);
    if (typeof schema.minProperties === 'number') {
      const ok = keys.length >= schema.minProperties;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'minProperties',
        status: ok ? 'pass' : 'fail',
        message: ok ? `Object has ${keys.length} >= ${schema.minProperties} properties.` : `Object has ${keys.length} properties; minimum is ${schema.minProperties}.`,
      });
      if (!ok) valid = false;
    }
    if (typeof schema.maxProperties === 'number') {
      const ok = keys.length <= schema.maxProperties;
      ctx.diagnostics.push({
        path: displayPath,
        keyword: 'maxProperties',
        status: ok ? 'pass' : 'fail',
        message: ok ? `Object has ${keys.length} <= ${schema.maxProperties} properties.` : `Object has ${keys.length} properties; maximum is ${schema.maxProperties}.`,
      });
      if (!ok) valid = false;
    }
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (typeof reqKey !== 'string') continue;
        const ok = Object.hasOwn(value, reqKey);
        ctx.diagnostics.push({
          path: joinPointer(path, reqKey),
          keyword: 'required',
          status: ok ? 'pass' : 'fail',
          message: ok ? `Required property '${reqKey}' is present.` : `Missing required property '${reqKey}'.`,
        });
        if (!ok) valid = false;
      }
    }
    const props = isPlainObject(schema.properties) ? schema.properties : {};
    for (const [key, propSchema] of Object.entries(props)) {
      if (Object.hasOwn(value, key) && isPlainObject(propSchema)) {
        if (!validateNode(value[key], propSchema, joinPointer(path, key), ctx, depth + 1, activeRefs)) valid = false;
      }
    }
    if (schema.additionalProperties !== undefined) {
      for (const key of keys) {
        if (Object.hasOwn(props, key)) continue;
        const propPath = joinPointer(path, key);
        if (schema.additionalProperties === false) {
          ctx.diagnostics.push({
            path: propPath,
            keyword: 'additionalProperties',
            status: 'fail',
            message: `Unexpected additional property '${key}' is disallowed.`,
          });
          valid = false;
        } else if (isPlainObject(schema.additionalProperties)) {
          if (!validateNode(value[key], schema.additionalProperties, propPath, ctx, depth + 1, activeRefs)) valid = false;
        }
      }
    }
  }

  if (Array.isArray(schema.allOf)) {
    for (const sub of schema.allOf) {
      if (isPlainObject(sub) && !validateNode(value, sub, path, ctx, depth + 1, activeRefs)) valid = false;
    }
  }
  if (Array.isArray(schema.anyOf)) {
    const matched = schema.anyOf.some((sub) => {
      if (!isPlainObject(sub)) return false;
      const probe: ValidationContext = { rootSchema: ctx.rootSchema, diagnostics: [], unsupportedKeywords: new Set() };
      return validateNode(value, sub, path, probe, depth + 1, activeRefs);
    });
    ctx.diagnostics.push({
      path: displayPath,
      keyword: 'anyOf',
      status: matched ? 'pass' : 'fail',
      message: matched ? 'Value matched at least one anyOf branch.' : 'Value matched none of the anyOf branches.',
    });
    if (!matched) valid = false;
  }
  if (Array.isArray(schema.oneOf)) {
    let matches = 0;
    for (const sub of schema.oneOf) {
      if (!isPlainObject(sub)) continue;
      const probe: ValidationContext = { rootSchema: ctx.rootSchema, diagnostics: [], unsupportedKeywords: new Set() };
      if (validateNode(value, sub, path, probe, depth + 1, activeRefs)) matches += 1;
    }
    const ok = matches === 1;
    ctx.diagnostics.push({
      path: displayPath,
      keyword: 'oneOf',
      status: ok ? 'pass' : 'fail',
      message: ok ? 'Value matched exactly one oneOf branch.' : `Expected 1 oneOf match, found ${matches}.`,
    });
    if (!ok) valid = false;
  }
  if (isPlainObject(schema.not)) {
    const probe: ValidationContext = { rootSchema: ctx.rootSchema, diagnostics: [], unsupportedKeywords: new Set() };
    const matched = validateNode(value, schema.not, path, probe, depth + 1, activeRefs);
    const ok = !matched;
    ctx.diagnostics.push({
      path: displayPath,
      keyword: 'not',
      status: ok ? 'pass' : 'fail',
      message: ok ? "Value satisfied 'not' constraint." : "Value matched disallowed 'not' schema.",
    });
    if (!ok) valid = false;
  }

  return valid;
}

function resolveFieldPath(root: unknown, rawPath: string): { found: boolean; value: unknown } {
  const trimmed = rawPath.trim();
  const segments = trimmed.startsWith('/')
    ? trimmed.slice(1).split('/').map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'))
    : trimmed.split('.');
  let current: unknown = root;
  for (const seg of segments) {
    if (!seg) continue;
    if (Array.isArray(current)) {
      if (!/^\d+$/.test(seg)) return { found: false, value: undefined };
      const idx = Number(seg);
      if (idx < 0 || idx >= current.length) return { found: false, value: undefined };
      current = current[idx];
    } else if (isPlainObject(current)) {
      if (!Object.hasOwn(current, seg)) return { found: false, value: undefined };
      current = current[seg];
    } else {
      return { found: false, value: undefined };
    }
  }
  return { found: true, value: current };
}

function isNonEmptyEvidence(value: unknown): boolean {
  if (value === null || value === undefined) return false;
  if (typeof value === 'string') return value.trim().length > 0;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'object') return Object.keys(value).length > 0;
  return true;
}

export function runJsonSchemaCheck(input: VerifyJsonSchemaInput): {
  parsedPayload: unknown;
  parsedSchema: Record<string, unknown>;
  data: Record<string, unknown>;
  findings: ProofGateFinding[];
  notTested: NotTestedItem[];
} {
  let parsedPayload: unknown = input.payload;
  if (typeof input.payload === 'string') {
    try {
      parsedPayload = JSON.parse(input.payload);
    } catch (error) {
      throw new InvalidInputError(
        `payload is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  let parsedSchema: unknown = input.schema;
  if (typeof input.schema === 'string') {
    try {
      parsedSchema = JSON.parse(input.schema);
    } catch (error) {
      throw new InvalidInputError(
        `schema is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  if (!isPlainObject(parsedSchema)) {
    throw new InvalidInputError('schema must parse to a JSON object.');
  }

  const ctx: ValidationContext = {
    rootSchema: parsedSchema,
    diagnostics: [],
    unsupportedKeywords: new Set<string>(),
  };

  const schemaValid = validateNode(parsedPayload, parsedSchema, '', ctx, 0, new Set<string>());

  const evidenceChecks: Array<{ field: string; status: 'pass' | 'fail'; message: string }> = [];
  const findings: ProofGateFinding[] = [];

  for (const diag of ctx.diagnostics) {
    if (diag.status === 'fail') {
      findings.push({
        id: `JSON_SCHEMA_${diag.keyword.toUpperCase()}`,
        severity: 'error',
        locator: `json:${diag.path}`,
        message: `${diag.path} failed '${diag.keyword}': ${diag.message}`,
        remediation: `Update '${diag.path}' in the JSON payload to satisfy the schema '${diag.keyword}' constraint.`,
      });
    }
  }

  for (const field of input.required_evidence_fields ?? []) {
    const { found, value } = resolveFieldPath(parsedPayload, field);
    const ok = found && isNonEmptyEvidence(value);
    const message = ok
      ? `Required evidence field '${field}' is present and non-empty.`
      : `Required evidence field '${field}' is missing or empty.`;
    evidenceChecks.push({ field, status: ok ? 'pass' : 'fail', message });
    if (!ok) {
      findings.push({
        id: 'EVIDENCE_FIELD_MISSING',
        severity: 'error',
        locator: `evidence:${field}`,
        message,
        remediation: `Populate a non-empty value at '${field}' before publishing the claim.`,
      });
    }
  }

  const notTested: NotTestedItem[] = [];
  if (ctx.unsupportedKeywords.size > 0) {
    notTested.push({
      item: `Unrecognized format keyword(s): ${[...ctx.unsupportedKeywords].sort().join(', ')}`,
      reason: 'ProofGate validates standard JSON Schema core keywords and common formats (email, uri, date, date-time, uuid, hostname, ipv4).',
    });
  }
  notTested.push({
    item: 'External remote $ref schemas and semantic truth of field values',
    reason: 'Schema validation verifies structure and required evidence fields offline without fetching remote schema URLs.',
  });

  const passedRules = ctx.diagnostics.filter((d) => d.status === 'pass').length;
  const failedRules = ctx.diagnostics.filter((d) => d.status === 'fail').length;
  const evidencePassed = evidenceChecks.filter((e) => e.status === 'pass').length;
  const valid = schemaValid && findings.every((f) => f.severity !== 'error');

  const data: Record<string, unknown> = {
    valid,
    schema_dialect: typeof parsedSchema.$schema === 'string' ? parsedSchema.$schema : 'draft-2020-12-subset',
    checked_rules: ctx.diagnostics.length,
    passed_rules: passedRules,
    failed_rules: failedRules,
    evidence_fields_checked: evidenceChecks.length,
    evidence_fields_passed: evidencePassed,
    evidence_checks: evidenceChecks,
    diagnostics: ctx.diagnostics,
  };

  return { parsedPayload, parsedSchema, data, findings, notTested };
}

export async function verifyJsonSchema(input: VerifyJsonSchemaInput): Promise<ProofGateReceiptV1> {
  validateVerifyJsonSchemaInput(input);
  const { parsedPayload, parsedSchema, data, findings, notTested } = runJsonSchemaCheck(input);
  const valid = Boolean(data.valid);
  const summary = valid
    ? `JSON payload passed ${String(data.passed_rules)} schema check(s) and ${String(data.evidence_fields_passed)} evidence check(s).`
    : `JSON payload failed verification with ${findings.length} violation(s).`;

  return buildReceipt({
    tool: 'verify_json_schema',
    target: {
      payload: parsedPayload,
      schema: parsedSchema,
      required_evidence_fields: input.required_evidence_fields ?? [],
    },
    summary,
    data,
    findings,
    notTested,
    timestampUtc: input.timestamp_utc,
  });
}
