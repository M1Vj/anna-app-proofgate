export type FindingSeverity = 'error' | 'warning' | 'info';

export type ProofGateStatus = 'pass' | 'fail' | 'partial';

export type ProofGateToolName =
  | 'verify_urls'
  | 'verify_email_domain'
  | 'verify_json_schema'
  | 'audit_release_bundle';

export interface ProofGateFinding {
  id: string;
  severity: FindingSeverity;
  locator: string;
  message: string;
  remediation: string;
}

export interface NotTestedItem {
  item: string;
  reason: string;
}

export interface ProofGateReceiptV1 {
  schema_version: 'proofgate_receipt_v1';
  tool: ProofGateToolName;
  timestamp_utc: string;
  target_hash: string;
  status: ProofGateStatus;
  summary: string;
  data: Record<string, unknown>;
  findings: ProofGateFinding[];
  not_tested: NotTestedItem[];
  receipt_sha256: string;
}

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export type ResolveHostIpsFn = (hostname: string, signal?: AbortSignal) => Promise<string[]>;

export interface ToolExecutionOptions {
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
}

export class ProofGateError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = 'ProofGateError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class InvalidInputError extends ProofGateError {
  constructor(message: string, code = 'INVALID_INPUT') {
    super(code, message, 400);
    this.name = 'InvalidInputError';
  }
}

export class SsrfBlockedError extends ProofGateError {
  constructor(message: string, code = 'SSRF_BLOCKED') {
    super(code, message, 403);
    this.name = 'SsrfBlockedError';
  }
}

export class OperationalFetchError extends ProofGateError {
  constructor(
    message: string,
    statusCode: 502 | 504 = 502,
    code: 'OPERATIONAL_FETCH_ERROR' | 'OPERATIONAL_FETCH_TIMEOUT' = statusCode === 504
      ? 'OPERATIONAL_FETCH_TIMEOUT'
      : 'OPERATIONAL_FETCH_ERROR',
  ) {
    super(code, message, statusCode);
    this.name = 'OperationalFetchError';
  }
}

export class FetchLimitError extends ProofGateError {
  constructor(
    code: 'MAX_BYTES_EXCEEDED' | 'MAX_REDIRECTS_EXCEEDED' | 'FETCH_TIMEOUT',
    message: string,
  ) {
    super(code, message, 422);
    this.name = 'FetchLimitError';
  }
}

export interface VerifyUrlsInput {
  text?: string;
  urls?: string[];
  check_security_headers?: boolean;
  max_redirects?: number;
  timestamp_utc?: string;
}

export interface VerifyEmailDomainInput {
  domain: string;
  dkim_selectors?: string[];
  check_mta_sts_policy?: boolean;
  doh_endpoint?: string;
  timestamp_utc?: string;
}

export interface VerifyJsonSchemaInput {
  payload: unknown;
  schema: Record<string, unknown> | string;
  required_evidence_fields?: string[];
  timestamp_utc?: string;
}

export interface AuditReleaseBundleInput {
  content: string;
  domains?: string[];
  json_schema?: Record<string, unknown> | string;
  json_payload?: unknown;
  required_evidence_fields?: string[];
  check_security_headers?: boolean;
  timestamp_utc?: string;
}
