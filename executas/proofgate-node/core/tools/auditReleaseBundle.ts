import { buildReceipt } from '../receipt.ts';
import { redactSensitiveText } from '../ssrf.ts';
import { validateAuditReleaseBundleInput } from '../validation.ts';
import {
  InvalidInputError,
  type AuditReleaseBundleInput,
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type ToolExecutionOptions,
} from '../types.ts';
import { runEmailDomainCheck } from './verifyEmailDomain.ts';
import { runJsonSchemaCheck } from './verifyJsonSchema.ts';
import { extractUrlsFromText, runUrlChecks } from './verifyUrls.ts';

const EMAIL_DOMAIN_RE = /\b[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})\b/g;
const FENCED_JSON_RE = /```json\s*\n([\s\S]*?)```/i;
const MAX_BUNDLE_DOMAINS = 5;

export function extractEmailDomainsFromText(text: string): string[] {
  const domains: string[] = [];
  const seen = new Set<string>();
  for (const match of text.matchAll(EMAIL_DOMAIN_RE)) {
    const domain = match[1]?.toLowerCase();
    if (domain && !seen.has(domain)) {
      seen.add(domain);
      domains.push(domain);
    }
  }
  return domains;
}

export function extractFencedJsonBlock(text: string): string | null {
  const match = FENCED_JSON_RE.exec(text);
  return match?.[1]?.trim() || null;
}

export async function auditReleaseBundle(
  input: AuditReleaseBundleInput,
  options: ToolExecutionOptions = {},
): Promise<ProofGateReceiptV1> {
  validateAuditReleaseBundleInput(input);

  const checkSecurityHeaders = input.check_security_headers ?? true;
  const extractedUrls = extractUrlsFromText(input.content);
  const extractedDomains = [
    ...new Set([
      ...(input.domains ?? []).map((d) => d.trim().replace(/\.$/, '').toLowerCase()),
      ...extractEmailDomainsFromText(input.content),
    ]),
  ];
  const fencedJson = input.json_payload === undefined ? extractFencedJsonBlock(input.content) : null;
  const hasJsonBlock = input.json_payload !== undefined || fencedJson !== null;

  const findings: ProofGateFinding[] = [];
  const notTested: NotTestedItem[] = [];
  let hasPartialFailure = false;

  // 1. URL audit
  let urlsAudit: Record<string, unknown> | null = null;
  if (extractedUrls.length > 0) {
    const urlOutcome = await runUrlChecks(extractedUrls, checkSecurityHeaders, 5, options);
    findings.push(...urlOutcome.findings);
    notTested.push(...urlOutcome.notTested);
    if (urlOutcome.hasPartialFailure) hasPartialFailure = true;
    urlsAudit = {
      total_urls: urlOutcome.results.length,
      reachable_urls: urlOutcome.results.filter((r) => r.reachable).length,
      broken_urls: urlOutcome.results.filter((r) => r.outcome === 'broken' || r.outcome === 'unreachable').length,
      blocked_urls: urlOutcome.results.filter((r) => r.ssrf_blocked).length,
      results: urlOutcome.results,
    };
  } else {
    notTested.push({
      item: 'URL verification',
      reason: 'No URLs were found in the supplied release note content.',
    });
  }

  // 2. Email domain audits
  const emailAudits: Record<string, unknown>[] = [];
  const domainsToCheck = extractedDomains.slice(0, MAX_BUNDLE_DOMAINS);
  if (extractedDomains.length > MAX_BUNDLE_DOMAINS) {
    notTested.push({
      item: `${extractedDomains.length - MAX_BUNDLE_DOMAINS} additional domain(s)`,
      reason: `Combined bundle audits check up to ${MAX_BUNDLE_DOMAINS} unique email domains per run.`,
    });
  }
  if (domainsToCheck.length > 0) {
    for (const domain of domainsToCheck) {
      const emailOutcome = await runEmailDomainCheck(
        { domain, check_mta_sts_policy: true },
        options,
      );
      findings.push(...emailOutcome.findings);
      if (emailOutcome.hasPartialFailure) hasPartialFailure = true;
      emailAudits.push(emailOutcome.data);
    }
    notTested.push({
      item: 'DKIM selectors and live SMTP delivery',
      reason: 'Bundle audits inspect MX, SPF, DMARC, MTA-STS, and BIMI via public DNS-over-HTTPS; specify selectors in Verify Email Domain for DKIM.',
    });
  } else {
    notTested.push({
      item: 'Email domain DNS authentication',
      reason: 'No email addresses or explicit domains were found in the release note.',
    });
  }

  // 3. Embedded or explicit JSON payload check
  let jsonAudit: Record<string, unknown> | null = null;
  if (hasJsonBlock) {
    const rawPayload = input.json_payload !== undefined ? input.json_payload : fencedJson!;
    if (input.json_schema !== undefined) {
      try {
        const schemaOutcome = runJsonSchemaCheck({
          payload: rawPayload,
          schema: input.json_schema,
          required_evidence_fields: input.required_evidence_fields,
        });
        findings.push(...schemaOutcome.findings);
        notTested.push(...schemaOutcome.notTested);
        jsonAudit = schemaOutcome.data;
      } catch (error) {
        const msg = error instanceof InvalidInputError ? error.message : String(error);
        findings.push({
          id: 'BUNDLE_JSON_INVALID',
          severity: 'error',
          locator: 'bundle:json',
          message: redactSensitiveText(msg),
          remediation: 'Fix the JSON block or schema syntax in the release bundle.',
        });
        jsonAudit = { valid: false, parse_error: redactSensitiveText(msg) };
      }
    } else {
      try {
        const parsed = typeof rawPayload === 'string' ? JSON.parse(rawPayload) : rawPayload;
        const schemaOutcome = runJsonSchemaCheck({
          payload: parsed,
          schema: {},
          required_evidence_fields: input.required_evidence_fields,
        });
        findings.push(...schemaOutcome.findings);
        jsonAudit = {
          ...schemaOutcome.data,
          well_formed: true,
          top_level_type: Array.isArray(parsed) ? 'array' : parsed === null ? 'null' : typeof parsed,
        };
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        findings.push({
          id: 'BUNDLE_JSON_PARSE_ERROR',
          severity: 'error',
          locator: 'bundle:json',
          message: `Embedded JSON block is malformed: ${redactSensitiveText(msg)}`,
          remediation: 'Fix syntax errors in the fenced ```json block before release.',
        });
        jsonAudit = { valid: false, well_formed: false, parse_error: redactSensitiveText(msg) };
      }
    }
  } else if (input.json_schema !== undefined) {
    findings.push({
      id: 'BUNDLE_JSON_MISSING',
      severity: 'error',
      locator: 'bundle:json',
      message: 'A json_schema was provided, but no fenced ```json block or json_payload was found.',
      remediation: 'Embed a ```json block in the release note or pass json_payload explicitly.',
    });
  } else {
    notTested.push({
      item: 'JSON payload validation',
      reason: 'No fenced ```json block or json_payload was supplied.',
    });
  }

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const summary =
    errorCount === 0 && !hasPartialFailure
      ? `Release bundle audit passed (${extractedUrls.length} URL(s), ${domainsToCheck.length} email domain(s), ${hasJsonBlock ? '1 JSON payload' : 'no JSON block'}; ${warningCount} warning(s)).`
      : `Release bundle audit found ${errorCount} error(s) and ${warningCount} warning(s) across ${extractedUrls.length} URL(s), ${domainsToCheck.length} domain(s), and ${hasJsonBlock ? '1 JSON payload' : 'no JSON block'}.`;

  return buildReceipt({
    tool: 'audit_release_bundle',
    target: {
      content_redacted: redactSensitiveText(input.content),
      domains: domainsToCheck,
      has_json_schema: input.json_schema !== undefined,
      required_evidence_fields: input.required_evidence_fields ?? [],
      check_security_headers: checkSecurityHeaders,
    },
    hasPartialFailure,
    summary,
    data: {
      extracted: {
        urls: extractedUrls.map((u) => redactSensitiveText(u)),
        domains: domainsToCheck,
        has_json_block: hasJsonBlock,
      },
      counts: {
        urls: extractedUrls.length,
        domains: domainsToCheck.length,
        errors: errorCount,
        warnings: warningCount,
      },
      urls_audit: urlsAudit,
      email_audits: emailAudits,
      json_audit: jsonAudit,
    },
    findings,
    notTested,
    timestampUtc: input.timestamp_utc,
  });
}
