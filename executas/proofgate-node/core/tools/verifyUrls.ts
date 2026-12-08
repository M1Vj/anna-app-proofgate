import { buildReceipt } from '../receipt.ts';
import {
  redactSensitiveText,
  redactUrlForReceipt,
  safeFetch,
  validatePublicUrl,
  type RedirectHop,
} from '../ssrf.ts';
import { validateVerifyUrlsInput } from '../validation.ts';
import {
  FetchLimitError,
  InvalidInputError,
  SsrfBlockedError,
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type ToolExecutionOptions,
  type VerifyUrlsInput,
} from '../types.ts';

const MAX_URLS_PER_AUDIT = 25;
const URL_TOKEN_RE = /(?:https?|ftp|file|gopher):\/\/[^\s<>"{}|\\^`]+/gi;

function trimUrlPunctuation(raw: string): string {
  let value = raw.trim();
  while (value.length > 0) {
    const last = value[value.length - 1]!;
    if (last === ')' || last === ']') {
      const open = last === ')' ? '(' : '[';
      const opens = [...value].filter((ch) => ch === open).length;
      const closes = [...value].filter((ch) => ch === last).length;
      if (closes > opens) {
        value = value.slice(0, -1);
        continue;
      }
    }
    if ('.,;:!?\'"'.includes(last)) {
      value = value.slice(0, -1);
      continue;
    }
    break;
  }
  return value;
}

export function extractUrlsFromText(text: string): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  for (const match of text.matchAll(URL_TOKEN_RE)) {
    const cleaned = trimUrlPunctuation(match[0]);
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      found.push(cleaned);
    }
  }
  return found;
}

function extractHtmlCanonical(html: string, baseUrl: string): string | null {
  const linkTags = html.match(/<link\b[^>]*>/gi) ?? [];
  for (const tag of linkTags) {
    const relMatch = /\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(tag);
    const relValue = (relMatch?.[1] ?? relMatch?.[2] ?? relMatch?.[3] ?? '').toLowerCase();
    if (!relValue.split(/\s+/).includes('canonical')) continue;
    const hrefMatch = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(tag);
    const href = (hrefMatch?.[1] ?? hrefMatch?.[2] ?? hrefMatch?.[3] ?? '').trim();
    if (!href) continue;
    try {
      return redactUrlForReceipt(new URL(href, baseUrl).toString());
    } catch {
      return redactUrlForReceipt(href);
    }
  }
  return null;
}

function extractHtmlTitle(html: string): string | null {
  const match = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (!match?.[1]) return null;
  const cleaned = match[1].replace(/\s+/g, ' ').trim();
  return cleaned ? cleaned.slice(0, 160) : null;
}

export interface UrlCheckRecord {
  requested_url: string;
  final_url: string | null;
  canonical_url: string | null;
  outcome: 'ok' | 'broken' | 'unreachable' | 'blocked';
  reachable: boolean;
  ssrf_blocked: boolean;
  status: number | null;
  redirect_count: number;
  redirect_chain: RedirectHop[];
  content_type: string | null;
  title: string | null;
  security_headers: {
    hsts: boolean;
    csp: boolean;
    x_content_type_options: string | null;
    x_frame_options: string | null;
    referrer_policy: string | null;
  } | null;
  error: string | null;
}

export async function runUrlChecks(
  rawUrls: string[],
  checkSecurityHeaders: boolean,
  maxRedirects: number,
  options: ToolExecutionOptions,
): Promise<{
  results: UrlCheckRecord[];
  findings: ProofGateFinding[];
  notTested: NotTestedItem[];
  hasPartialFailure: boolean;
}> {
  const uniqueRaw: string[] = [];
  const seen = new Set<string>();
  for (const item of rawUrls) {
    const trimmed = item.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      uniqueRaw.push(trimmed);
    }
  }

  const findings: ProofGateFinding[] = [];
  const notTested: NotTestedItem[] = [];
  let hasPartialFailure = false;

  const toCheck = uniqueRaw.slice(0, MAX_URLS_PER_AUDIT);
  if (uniqueRaw.length > MAX_URLS_PER_AUDIT) {
    notTested.push({
      item: `${uniqueRaw.length - MAX_URLS_PER_AUDIT} additional URL(s)`,
      reason: `URL checks are capped at ${MAX_URLS_PER_AUDIT} unique links per audit.`,
    });
  }

  const results: UrlCheckRecord[] = [];
  for (const rawUrl of toCheck) {
    const safeDisplayUrl = redactUrlForReceipt(rawUrl);
    let parsedInitial: URL;
    try {
      parsedInitial = validatePublicUrl(rawUrl);
    } catch (error) {
      const reason = redactSensitiveText(error instanceof Error ? error.message : String(error));
      results.push({
        requested_url: safeDisplayUrl,
        final_url: null,
        canonical_url: null,
        outcome: 'blocked',
        reachable: false,
        ssrf_blocked: true,
        status: null,
        redirect_count: 0,
        redirect_chain: [],
        content_type: null,
        title: null,
        security_headers: null,
        error: reason,
      });
      findings.push({
        id: 'URL_SSRF_BLOCKED',
        severity: 'error',
        locator: safeDisplayUrl,
        message: `Blocked unsafe or non-public URL '${safeDisplayUrl}': ${reason}`,
        remediation: 'Use only public HTTP(S) URLs without embedded credentials, private IPs, or loopback/metadata hosts.',
      });
      continue;
    }

    try {
      const res = await safeFetch(rawUrl, {
        fetchImpl: options.fetchImpl,
        resolveHostIps: options.resolveHostIps,
        headers: { Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8' },
        maxBytes: 262_144,
        timeoutMs: 10_000,
        maxRedirects,
      });

      const finalSafeUrl = redactUrlForReceipt(res.url);
      const parsedFinal = new URL(res.url);
      const contentType = res.headers.get('content-type');
      const isHtml = Boolean(contentType && /text\/html|application\/xhtml\+xml/i.test(contentType));
      const canonical = isHtml ? extractHtmlCanonical(res.bodyText, res.url) ?? finalSafeUrl : finalSafeUrl;
      const title = isHtml ? extractHtmlTitle(res.bodyText) : null;
      const reachable = res.status >= 200 && res.status < 400;

      const hsts = Boolean(res.headers.get('strict-transport-security'));
      const csp = Boolean(res.headers.get('content-security-policy'));
      const xcto = res.headers.get('x-content-type-options');
      const xfo = res.headers.get('x-frame-options');
      const refPol = res.headers.get('referrer-policy');

      results.push({
        requested_url: safeDisplayUrl,
        final_url: finalSafeUrl,
        canonical_url: canonical,
        outcome: reachable ? 'ok' : 'broken',
        reachable,
        ssrf_blocked: false,
        status: res.status,
        redirect_count: res.redirectCount,
        redirect_chain: res.redirectChain,
        content_type: contentType,
        title,
        security_headers: {
          hsts,
          csp,
          x_content_type_options: xcto,
          x_frame_options: xfo,
          referrer_policy: refPol,
        },
        error: null,
      });

      if (!reachable) {
        findings.push({
          id: 'URL_HTTP_ERROR',
          severity: 'error',
          locator: finalSafeUrl,
          message: `URL returned HTTP ${res.status} (${res.redirectCount} redirect(s)).`,
          remediation: 'Fix or replace the broken link so it responds with an HTTP 2xx status code.',
        });
      } else {
        if (parsedInitial.protocol === 'https:' && parsedFinal.protocol === 'http:') {
          findings.push({
            id: 'URL_HTTPS_DOWNGRADE',
            severity: 'error',
            locator: finalSafeUrl,
            message: `HTTPS URL '${safeDisplayUrl}' redirected to unencrypted HTTP '${finalSafeUrl}'.`,
            remediation: 'Keep the entire redirect chain on HTTPS.',
          });
        } else if (parsedFinal.protocol === 'http:') {
          findings.push({
            id: 'URL_INSECURE_HTTP',
            severity: 'warning',
            locator: finalSafeUrl,
            message: `Link resolved over unencrypted HTTP ('${finalSafeUrl}').`,
            remediation: 'Switch the link to HTTPS if the destination supports TLS.',
          });
        }

        if (parsedInitial.hostname.toLowerCase() !== parsedFinal.hostname.toLowerCase()) {
          findings.push({
            id: 'URL_CROSS_HOST_REDIRECT',
            severity: 'info',
            locator: finalSafeUrl,
            message: `'${safeDisplayUrl}' redirected across hosts to '${finalSafeUrl}'.`,
            remediation: 'Update the link to the final canonical destination if permanent.',
          });
        }

        if (checkSecurityHeaders && isHtml) {
          const missingHeaders: string[] = [];
          if (parsedFinal.protocol === 'https:' && !hsts) missingHeaders.push('Strict-Transport-Security');
          if (!csp) missingHeaders.push('Content-Security-Policy');
          if (!xcto || xcto.trim().toLowerCase() !== 'nosniff') missingHeaders.push('X-Content-Type-Options: nosniff');
          if (missingHeaders.length > 0) {
            findings.push({
              id: 'URL_MISSING_SECURITY_HEADERS',
              severity: 'warning',
              locator: finalSafeUrl,
              message: `Page is missing recommended security header(s): ${missingHeaders.join(', ')}.`,
              remediation: 'Configure HSTS, CSP, and X-Content-Type-Options: nosniff on public web responses.',
            });
          }
        }
      }
    } catch (error) {
      const reason = redactSensitiveText(error instanceof Error ? error.message : String(error));
      if (error instanceof SsrfBlockedError) {
        results.push({
          requested_url: safeDisplayUrl,
          final_url: null,
          canonical_url: null,
          outcome: 'blocked',
          reachable: false,
          ssrf_blocked: true,
          status: null,
          redirect_count: 0,
          redirect_chain: [],
          content_type: null,
          title: null,
          security_headers: null,
          error: reason,
        });
        findings.push({
          id: 'URL_SSRF_BLOCKED',
          severity: 'error',
          locator: safeDisplayUrl,
          message: `Redirect or DNS resolution for '${safeDisplayUrl}' violated SSRF policy: ${reason}`,
          remediation: 'Ensure the URL and all redirect hops resolve strictly to public IP addresses.',
        });
      } else {
        if (error instanceof FetchLimitError && error.code === 'FETCH_TIMEOUT') {
          hasPartialFailure = true;
        }
        results.push({
          requested_url: safeDisplayUrl,
          final_url: null,
          canonical_url: null,
          outcome: 'unreachable',
          reachable: false,
          ssrf_blocked: false,
          status: null,
          redirect_count: 0,
          redirect_chain: [],
          content_type: null,
          title: null,
          security_headers: null,
          error: reason,
        });
        findings.push({
          id: 'URL_UNREACHABLE',
          severity: 'error',
          locator: safeDisplayUrl,
          message: `Failed to reach '${safeDisplayUrl}': ${reason}`,
          remediation: 'Confirm the hostname resolves publicly and responds within timeout and redirect caps.',
        });
      }
    }
  }

  notTested.push({
    item: 'Client-side JavaScript rendering, authenticated pages, and TLS certificate expiry',
    reason: 'Static read-only HTTP verification inspects raw responses without executing browser scripts or logging in.',
  });

  return { results, findings, notTested, hasPartialFailure };
}

export async function verifyUrls(
  input: VerifyUrlsInput,
  options: ToolExecutionOptions = {},
): Promise<ProofGateReceiptV1> {
  validateVerifyUrlsInput(input);

  const collected: string[] = [];
  if (Array.isArray(input.urls)) collected.push(...input.urls);
  if (typeof input.text === 'string') collected.push(...extractUrlsFromText(input.text));

  if (collected.length === 0) {
    throw new InvalidInputError('No URLs were found in the supplied text or urls list.');
  }

  const checkSecurityHeaders = input.check_security_headers ?? true;
  const maxRedirects = input.max_redirects ?? 5;
  const { results, findings, notTested, hasPartialFailure } = await runUrlChecks(
    collected,
    checkSecurityHeaders,
    maxRedirects,
    options,
  );

  const reachableCount = results.filter((r) => r.reachable).length;
  const brokenCount = results.filter((r) => r.outcome === 'broken' || r.outcome === 'unreachable').length;
  const blockedCount = results.filter((r) => r.ssrf_blocked).length;

  const summary =
    brokenCount === 0 && blockedCount === 0
      ? `Verified ${reachableCount} of ${results.length} URL(s) reachable.`
      : `Checked ${results.length} URL(s): ${reachableCount} reachable, ${brokenCount} broken/unreachable, ${blockedCount} SSRF-blocked.`;

  return buildReceipt({
    tool: 'verify_urls',
    target: {
      urls: results.map((r) => r.requested_url),
      check_security_headers: checkSecurityHeaders,
      max_redirects: maxRedirects,
    },
    hasPartialFailure,
    summary,
    data: {
      total_urls: results.length,
      reachable_urls: reachableCount,
      broken_urls: brokenCount,
      blocked_urls: blockedCount,
      results,
    },
    findings,
    notTested,
    timestampUtc: input.timestamp_utc,
  });
}
