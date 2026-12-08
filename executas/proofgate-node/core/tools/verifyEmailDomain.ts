import { buildReceipt } from '../receipt.ts';
import { safeFetch, validatePublicUrl } from '../ssrf.ts';
import { validateVerifyEmailDomainInput } from '../validation.ts';
import {
  FetchLimitError,
  OperationalFetchError,
  SsrfBlockedError,
  type FetchLike,
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type ResolveHostIpsFn,
  type ToolExecutionOptions,
  type VerifyEmailDomainInput,
} from '../types.ts';

const PRIMARY_DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';
const FALLBACK_DOH_ENDPOINT = 'https://dns.google/resolve';
const MAX_SPF_DNS_LOOKUPS = 10;
const HARD_SPF_RECURSION_CAP = 30;

interface DohAnswer {
  type?: number;
  data?: string;
  TTL?: number;
}

interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

function unquoteTxtRecord(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.includes('"')) return trimmed;
  const chunks: string[] = [];
  let i = 0;
  while (i < trimmed.length) {
    if (trimmed[i] === '"') {
      i++;
      let chunk = '';
      while (i < trimmed.length && trimmed[i] !== '"') {
        if (trimmed[i] === '\\' && i + 1 < trimmed.length) {
          chunk += trimmed[i + 1];
          i += 2;
        } else {
          chunk += trimmed[i];
          i++;
        }
      }
      chunks.push(chunk);
      if (i < trimmed.length && trimmed[i] === '"') i++;
    } else {
      i++;
    }
  }
  return chunks.length > 0 ? chunks.join('') : trimmed;
}

async function queryDohSingle(
  name: string,
  recordType: 'TXT' | 'MX',
  dohEndpoint: string,
  fetchImpl?: FetchLike,
  resolveHostIps?: ResolveHostIpsFn,
): Promise<DohAnswer[]> {
  const url = new URL(dohEndpoint);
  url.searchParams.set('name', name);
  url.searchParams.set('type', recordType);

  try {
    const res = await safeFetch(url.toString(), {
      fetchImpl,
      resolveHostIps,
      headers: { Accept: 'application/dns-json' },
      maxBytes: 262_144,
      timeoutMs: 8_000,
      maxRedirects: 2,
    });
    if (res.status < 200 || res.status >= 300) {
      throw new OperationalFetchError(`DoH returned HTTP ${res.status} for ${recordType} ${name}`, 502);
    }
    let parsed: DohResponse;
    try {
      parsed = JSON.parse(res.bodyText) as DohResponse;
    } catch {
      throw new OperationalFetchError(`DoH returned malformed JSON for ${recordType} ${name}`, 502);
    }
    if (parsed.Status !== undefined && parsed.Status !== 0 && parsed.Status !== 3) {
      throw new OperationalFetchError(`DoH DNS RCODE ${parsed.Status} for ${recordType} ${name}`, 502);
    }
    return Array.isArray(parsed.Answer) ? parsed.Answer : [];
  } catch (error) {
    if (error instanceof SsrfBlockedError || error instanceof OperationalFetchError) throw error;
    if (error instanceof FetchLimitError) {
      if (error.code === 'FETCH_TIMEOUT') {
        throw new OperationalFetchError(`DoH lookup timed out for ${recordType} ${name}`, 504);
      }
      throw new OperationalFetchError(`DoH lookup failed for ${recordType} ${name}: ${error.message}`, 502);
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new OperationalFetchError(`DoH lookup failed for ${recordType} ${name}: ${message}`, 502);
  }
}

async function queryDohWithFallback(
  name: string,
  recordType: 'TXT' | 'MX',
  customEndpoint: string | undefined,
  options: ToolExecutionOptions,
): Promise<{ answers: DohAnswer[]; provider: string }> {
  const primary = customEndpoint ?? PRIMARY_DOH_ENDPOINT;
  try {
    const answers = await queryDohSingle(name, recordType, primary, options.fetchImpl, options.resolveHostIps);
    return { answers, provider: new URL(primary).hostname };
  } catch (error) {
    if (customEndpoint || error instanceof SsrfBlockedError) throw error;
    const answers = await queryDohSingle(name, recordType, FALLBACK_DOH_ENDPOINT, options.fetchImpl, options.resolveHostIps);
    return { answers, provider: new URL(FALLBACK_DOH_ENDPOINT).hostname };
  }
}

function parseMxRecords(answers: DohAnswer[]): Array<{ priority: number; exchange: string; raw: string }> {
  const results: Array<{ priority: number; exchange: string; raw: string }> = [];
  for (const ans of answers) {
    if (ans.type !== 15 || typeof ans.data !== 'string') continue;
    const raw = ans.data.trim();
    const match = /^(\d+)\s+(.+)$/.exec(raw);
    if (match) {
      results.push({
        priority: Number(match[1]),
        exchange: match[2]!.trim().replace(/\.$/, '') || '.',
        raw,
      });
    }
  }
  return results.sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));
}

function extractTxtStrings(answers: DohAnswer[]): string[] {
  return answers
    .filter((ans) => ans.type === 16 && typeof ans.data === 'string')
    .map((ans) => unquoteTxtRecord(ans.data!));
}

function filterSpfRecords(txtRecords: readonly string[]): string[] {
  return txtRecords.filter((record) => /^v=spf1(?:\s|$)/i.test(record.trim()));
}

function filterDmarcRecords(txtRecords: readonly string[]): string[] {
  return txtRecords.filter((record) => /^v=dmarc1(?:\s*;|\s|$)/i.test(record.trim()));
}

function filterMtaStsRecords(txtRecords: readonly string[]): string[] {
  return txtRecords.filter((record) => /^v=stsv1(?:\s*;|\s|$)/i.test(record.trim()));
}

function filterBimiRecords(txtRecords: readonly string[]): string[] {
  return txtRecords.filter((record) => /^v=bimi1(?:\s*;|\s|$)/i.test(record.trim()));
}

function parseTagMap(record: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const tag of record.split(';').map((t) => t.trim()).filter(Boolean)) {
    const eq = tag.indexOf('=');
    if (eq === -1) continue;
    const key = tag.slice(0, eq).trim().toLowerCase();
    const val = tag.slice(eq + 1).trim();
    const list = map.get(key);
    if (list) list.push(val);
    else map.set(key, [val]);
  }
  return map;
}

interface SpfWalkContext {
  lookupCount: number;
  cycles: Set<string>;
  nestedMultipleRecords: Map<string, number>;
  missingRecordIncludes: Set<string>;
  unresolvedIncludes: string[];
  resolveTxt: (domain: string) => Promise<{ records: string[]; error?: string }>;
}

async function walkSpfLookups(
  domain: string,
  spfRecord: string,
  ctx: SpfWalkContext,
  ancestry: ReadonlySet<string>,
): Promise<void> {
  const normalizedDomain = domain.toLowerCase();
  const branchAncestry = new Set(ancestry);
  branchAncestry.add(normalizedDomain);

  const traverseTarget = async (target: string): Promise<void> => {
    if (!target) return;
    if (branchAncestry.has(target)) {
      ctx.cycles.add(`${normalizedDomain}->${target}`);
      return;
    }
    if (ctx.lookupCount > HARD_SPF_RECURSION_CAP) return;
    const { records, error } = await ctx.resolveTxt(target);
    if (error) {
      ctx.unresolvedIncludes.push(`${target} (${error})`);
      return;
    }
    const childSpf = filterSpfRecords(records);
    if (childSpf.length === 1 && childSpf[0]) {
      await walkSpfLookups(target, childSpf[0], ctx, branchAncestry);
    } else if (childSpf.length > 1) {
      ctx.nestedMultipleRecords.set(target, childSpf.length);
    } else {
      ctx.missingRecordIncludes.add(target);
    }
  };

  const tokens = spfRecord.trim().split(/\s+/).slice(1);
  for (const rawToken of tokens) {
    if (ctx.lookupCount >= HARD_SPF_RECURSION_CAP) return;
    const token = rawToken.toLowerCase();
    const stripped = /^[+\-~?]/.test(token) ? token.slice(1) : token;
    if (stripped.startsWith('include:')) {
      ctx.lookupCount += 1;
      await traverseTarget(stripped.slice('include:'.length).replace(/\.$/, ''));
    } else if (stripped.startsWith('redirect=')) {
      ctx.lookupCount += 1;
      await traverseTarget(stripped.slice('redirect='.length).replace(/\.$/, ''));
    } else if (
      stripped === 'a' ||
      stripped.startsWith('a:') ||
      stripped.startsWith('a/') ||
      stripped === 'mx' ||
      stripped.startsWith('mx:') ||
      stripped.startsWith('mx/') ||
      stripped === 'ptr' ||
      stripped.startsWith('ptr:') ||
      stripped.startsWith('exists:')
    ) {
      ctx.lookupCount += 1;
    }
  }
}

export async function runEmailDomainCheck(
  input: VerifyEmailDomainInput,
  options: ToolExecutionOptions = {},
): Promise<{
  data: Record<string, unknown>;
  findings: ProofGateFinding[];
  notTested: NotTestedItem[];
  hasPartialFailure: boolean;
}> {
  const domain = input.domain.trim().replace(/\.$/, '').toLowerCase();
  const dkimSelectors = Array.isArray(input.dkim_selectors)
    ? input.dkim_selectors.map((s) => s.trim()).filter(Boolean)
    : [];
  const checkMtaStsPolicy = input.check_mta_sts_policy ?? true;

  if (input.doh_endpoint) {
    validatePublicUrl(input.doh_endpoint);
  }

  const findings: ProofGateFinding[] = [];
  const notTested: NotTestedItem[] = [];
  let hasPartialFailure = false;
  let dohProvider = new URL(input.doh_endpoint ?? PRIMARY_DOH_ENDPOINT).hostname;

  const resolveTxt = async (qname: string): Promise<{ records: string[]; error?: string }> => {
    try {
      const { answers, provider } = await queryDohWithFallback(qname, 'TXT', input.doh_endpoint, options);
      dohProvider = provider;
      return { records: extractTxtStrings(answers) };
    } catch (error) {
      if (error instanceof SsrfBlockedError) throw error;
      return { records: [], error: error instanceof Error ? error.message : String(error) };
    }
  };

  // 1. MX records
  let mxRecords: Array<{ priority: number; exchange: string; raw: string }> = [];
  let nullMx = false;
  try {
    const { answers, provider } = await queryDohWithFallback(domain, 'MX', input.doh_endpoint, options);
    dohProvider = provider;
    mxRecords = parseMxRecords(answers);
    nullMx = mxRecords.length === 1 && mxRecords[0]!.priority === 0 && mxRecords[0]!.exchange === '.';
    if (mxRecords.length === 0) {
      findings.push({
        id: 'MX_MISSING',
        severity: 'warning',
        locator: `dns:MX:${domain}`,
        message: `No MX records found for '${domain}'.`,
        remediation: 'Publish MX records for mail-receiving domains, or publish Null MX (0 .) if the domain does not accept mail.',
      });
    }
  } catch (error) {
    if (error instanceof SsrfBlockedError) throw error;
    hasPartialFailure = true;
    notTested.push({
      item: `MX lookup (${domain})`,
      reason: error instanceof Error ? error.message : String(error),
    });
  }

  // 2. SPF records
  let spfRecords: string[] = [];
  let spfQualifier: string | null = null;
  let spfLookups: number | null = null;
  const rootTxtRes = await resolveTxt(domain);
  if (rootTxtRes.error) {
    hasPartialFailure = true;
    notTested.push({ item: `SPF lookup (${domain})`, reason: rootTxtRes.error });
  } else {
    spfRecords = filterSpfRecords(rootTxtRes.records);
    if (spfRecords.length === 0) {
      findings.push({
        id: 'SPF_MISSING',
        severity: 'error',
        locator: `dns:TXT:${domain}`,
        message: `No v=spf1 TXT record found for '${domain}'.`,
        remediation: `Publish a single v=spf1 TXT record at '${domain}' ending with '~all' or '-all'.`,
      });
    } else if (spfRecords.length > 1) {
      findings.push({
        id: 'SPF_MULTIPLE_RECORDS',
        severity: 'error',
        locator: `dns:TXT:${domain}`,
        message: `Found ${spfRecords.length} v=spf1 TXT records for '${domain}'; RFC 7208 allows at most one.`,
        remediation: 'Merge all SPF mechanisms into a single v=spf1 TXT record.',
      });
    } else {
      const spfRecord = spfRecords[0]!;
      const terms = spfRecord.trim().toLowerCase().split(/\s+/).slice(1);
      const allTerm = terms.find((t) => /^[+\-~?]?all$/.test(t)) ?? null;
      spfQualifier = allTerm;
      if (allTerm === '+all' || allTerm === 'all') {
        findings.push({
          id: 'SPF_PERMISSIVE_ALL',
          severity: 'error',
          locator: `dns:TXT:${domain}`,
          message: `SPF record uses '${allTerm}', allowing any host on the internet to spoof '${domain}'.`,
          remediation: "Replace '+all' with '-all' or '~all' after listing legitimate senders.",
        });
      } else if (allTerm === '?all') {
        findings.push({
          id: 'SPF_NEUTRAL_ALL',
          severity: 'warning',
          locator: `dns:TXT:${domain}`,
          message: `SPF record ends with '?all' (neutral), offering no spoofing defense.`,
          remediation: "Tighten '?all' to '~all' or '-all'.",
        });
      } else if (!allTerm && !terms.some((t) => t.startsWith('redirect='))) {
        findings.push({
          id: 'SPF_MISSING_ALL',
          severity: 'warning',
          locator: `dns:TXT:${domain}`,
          message: `SPF record for '${domain}' omits an 'all' terminator or 'redirect=' modifier.`,
          remediation: "End the SPF record with '~all' or '-all'.",
        });
      }

      const walkCtx: SpfWalkContext = {
        lookupCount: 0,
        cycles: new Set<string>(),
        nestedMultipleRecords: new Map<string, number>(),
        missingRecordIncludes: new Set<string>(),
        unresolvedIncludes: [],
        resolveTxt,
      };
      await walkSpfLookups(domain, spfRecord, walkCtx, new Set<string>());
      spfLookups = walkCtx.lookupCount;

      for (const cycle of [...walkCtx.cycles].sort()) {
        findings.push({
          id: `SPF_INCLUDE_CYCLE:${cycle}`,
          severity: 'error',
          locator: `dns:TXT:${domain}`,
          message: `Circular SPF include/redirect detected: ${cycle}.`,
          remediation: 'Remove the recursive SPF include/redirect loop.',
        });
      }
      for (const [nestedTarget, count] of [...walkCtx.nestedMultipleRecords.entries()].sort(([a], [b]) => a.localeCompare(b))) {
        findings.push({
          id: `SPF_NESTED_MULTIPLE_RECORDS:${nestedTarget}`,
          severity: 'error',
          locator: `dns:TXT:${nestedTarget}`,
          message: `Nested SPF target '${nestedTarget}' publishes ${count} v=spf1 records.`,
          remediation: `Consolidate SPF records at '${nestedTarget}'.`,
        });
      }
      for (const missingTarget of [...walkCtx.missingRecordIncludes].sort()) {
        findings.push({
          id: `SPF_INCLUDE_UNRESOLVED:${missingTarget}`,
          severity: 'error',
          locator: `dns:TXT:${missingTarget}`,
          message: `Nested SPF include '${missingTarget}' returned no v=spf1 TXT record.`,
          remediation: `Verify '${missingTarget}' publishes a valid SPF record or remove the broken include.`,
        });
      }
      if (walkCtx.lookupCount > MAX_SPF_DNS_LOOKUPS) {
        findings.push({
          id: 'SPF_LOOKUP_LIMIT_EXCEEDED',
          severity: 'error',
          locator: `dns:TXT:${domain}`,
          message: `SPF requires ${walkCtx.lookupCount} DNS lookups, exceeding RFC 7208 limit of ${MAX_SPF_DNS_LOOKUPS}.`,
          remediation: 'Flatten or prune SPF includes so lookups stay at or below 10.',
        });
      }
      if (walkCtx.unresolvedIncludes.length > 0) {
        hasPartialFailure = true;
        notTested.push({
          item: 'Unresolved nested SPF includes',
          reason: walkCtx.unresolvedIncludes.join('; '),
        });
      }
    }
  }

  // 3. DMARC records
  const dmarcQname = `_dmarc.${domain}`;
  let dmarcRecords: string[] = [];
  let dmarcPolicy: string | null = null;
  let dmarcSubPolicy: string | null = null;
  let dmarcPct: number | null = null;
  let dmarcRua: string[] = [];

  const dmarcRes = await resolveTxt(dmarcQname);
  if (dmarcRes.error) {
    hasPartialFailure = true;
    notTested.push({ item: `DMARC lookup (${dmarcQname})`, reason: dmarcRes.error });
  } else {
    dmarcRecords = filterDmarcRecords(dmarcRes.records);
    if (dmarcRecords.length === 0) {
      findings.push({
        id: 'DMARC_MISSING',
        severity: 'error',
        locator: `dns:TXT:${dmarcQname}`,
        message: `No v=DMARC1 TXT record found at '${dmarcQname}'.`,
        remediation: `Publish a TXT record at '${dmarcQname}' such as 'v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}'.`,
      });
    } else if (dmarcRecords.length > 1) {
      findings.push({
        id: 'DMARC_MULTIPLE_RECORDS',
        severity: 'error',
        locator: `dns:TXT:${dmarcQname}`,
        message: `Found ${dmarcRecords.length} v=DMARC1 records at '${dmarcQname}'; RFC 7489 requires exactly one.`,
        remediation: 'Remove duplicate DMARC TXT records.',
      });
    } else {
      const tags = parseTagMap(dmarcRecords[0]!);
      const pValues = tags.get('p') ?? [];
      dmarcPolicy = pValues.length === 1 ? pValues[0]!.toLowerCase() : null;
      dmarcSubPolicy = tags.get('sp')?.[0]?.toLowerCase() ?? null;
      const rawPct = tags.get('pct')?.[0];
      dmarcPct = rawPct !== undefined && /^\d+$/.test(rawPct) ? Number(rawPct) : null;
      dmarcRua = (tags.get('rua') ?? []).flatMap((v) => v.split(',').map((s) => s.trim()).filter(Boolean));

      if (!dmarcPolicy || !['none', 'quarantine', 'reject'].includes(dmarcPolicy)) {
        findings.push({
          id: 'DMARC_INVALID_POLICY',
          severity: 'error',
          locator: `dns:TXT:${dmarcQname}`,
          message: `DMARC record at '${dmarcQname}' is missing a valid unique 'p=' policy.`,
          remediation: "Set 'p=none', 'p=quarantine', or 'p=reject'.",
        });
      } else if (dmarcPolicy === 'none') {
        findings.push({
          id: 'DMARC_POLICY_NONE',
          severity: 'warning',
          locator: `dns:TXT:${dmarcQname}`,
          message: `DMARC policy is 'p=none' (monitoring only; spoofed mail is not blocked).`,
          remediation: "Review aggregate reports and move to 'p=quarantine' or 'p=reject'.",
        });
      }
      if (dmarcRua.length === 0) {
        findings.push({
          id: 'DMARC_MISSING_RUA',
          severity: 'warning',
          locator: `dns:TXT:${dmarcQname}`,
          message: `DMARC record omits an 'rua=' aggregate reporting URI.`,
          remediation: `Add 'rua=mailto:dmarc@${domain}' to receive DMARC reports.`,
        });
      }
    }
  }

  // 4. MTA-STS records (+ optional policy file check)
  const mtaStsQname = `_mta-sts.${domain}`;
  let mtaStsTxt: string[] = [];
  let mtaStsId: string | null = null;
  let mtaStsPolicy: { mode: string | null; max_age: number | null; mx: string[]; raw_status: number } | null = null;

  const mtaStsRes = await resolveTxt(mtaStsQname);
  if (mtaStsRes.error) {
    notTested.push({ item: `MTA-STS lookup (${mtaStsQname})`, reason: mtaStsRes.error });
  } else {
    mtaStsTxt = filterMtaStsRecords(mtaStsRes.records);
    if (mtaStsTxt.length === 0) {
      findings.push({
        id: 'MTA_STS_MISSING',
        severity: 'info',
        locator: `dns:TXT:${mtaStsQname}`,
        message: `No MTA-STS TXT record (v=STSv1) published at '${mtaStsQname}'.`,
        remediation: 'Publish _mta-sts TXT and https://mta-sts.<domain>/.well-known/mta-sts.txt to enforce inbound SMTP TLS.',
      });
    } else {
      const tags = parseTagMap(mtaStsTxt[0]!);
      mtaStsId = tags.get('id')?.[0] ?? null;
      if (checkMtaStsPolicy) {
        const policyUrl = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
        try {
          const policyRes = await safeFetch(policyUrl, {
            fetchImpl: options.fetchImpl,
            resolveHostIps: options.resolveHostIps,
            headers: { Accept: 'text/plain' },
            maxBytes: 65_536,
            timeoutMs: 6_000,
            maxRedirects: 2,
          });
          if (policyRes.status >= 200 && policyRes.status < 300) {
            let mode: string | null = null;
            let maxAge: number | null = null;
            const policyMx: string[] = [];
            for (const line of policyRes.bodyText.split(/\r?\n/)) {
              const trimmed = line.trim();
              const colon = trimmed.indexOf(':');
              if (colon === -1) continue;
              const key = trimmed.slice(0, colon).trim().toLowerCase();
              const val = trimmed.slice(colon + 1).trim();
              if (key === 'mode') mode = val.toLowerCase();
              else if (key === 'max_age' && /^\d+$/.test(val)) maxAge = Number(val);
              else if (key === 'mx' && val) policyMx.push(val);
            }
            mtaStsPolicy = { mode, max_age: maxAge, mx: policyMx, raw_status: policyRes.status };
            if (mode && mode !== 'enforce') {
              findings.push({
                id: 'MTA_STS_NOT_ENFORCED',
                severity: 'info',
                locator: policyUrl,
                message: `MTA-STS policy mode is '${mode}' instead of 'enforce'.`,
                remediation: "Graduate MTA-STS policy mode to 'enforce' after verifying TLS reports.",
              });
            }
          } else {
            findings.push({
              id: 'MTA_STS_POLICY_UNREACHABLE',
              severity: 'warning',
              locator: policyUrl,
              message: `MTA-STS policy endpoint returned HTTP ${policyRes.status}.`,
              remediation: `Serve a valid text/plain MTA-STS policy at ${policyUrl}.`,
            });
          }
        } catch (error) {
          if (error instanceof SsrfBlockedError) throw error;
          findings.push({
            id: 'MTA_STS_POLICY_UNREACHABLE',
            severity: 'warning',
            locator: policyUrl,
            message: `Could not fetch MTA-STS policy at ${policyUrl}.`,
            remediation: `Ensure mta-sts.${domain} serves /.well-known/mta-sts.txt over HTTPS.`,
          });
        }
      }
    }
  }

  // 5. BIMI record (informational)
  const bimiQname = `default._bimi.${domain}`;
  let bimiTxt: string[] = [];
  let bimiLogoUrl: string | null = null;
  let bimiAuthorityUrl: string | null = null;
  const bimiRes = await resolveTxt(bimiQname);
  if (!bimiRes.error) {
    bimiTxt = filterBimiRecords(bimiRes.records);
    if (bimiTxt.length > 0) {
      const tags = parseTagMap(bimiTxt[0]!);
      bimiLogoUrl = tags.get('l')?.[0] || null;
      bimiAuthorityUrl = tags.get('a')?.[0] || null;
    }
  }

  // 6. Optional explicit DKIM selectors
  const dkimEvidence: Array<{ selector: string; present: boolean; revoked: boolean; record: string | null }> = [];
  for (const selector of dkimSelectors) {
    const dkimQname = `${selector}._domainkey.${domain}`;
    const dkimRes = await resolveTxt(dkimQname);
    if (dkimRes.error) {
      hasPartialFailure = true;
      notTested.push({ item: `DKIM lookup (${dkimQname})`, reason: dkimRes.error });
      continue;
    }
    if (dkimRes.records.length === 0) {
      dkimEvidence.push({ selector, present: false, revoked: false, record: null });
      findings.push({
        id: `DKIM_SELECTOR_MISSING:${selector}`,
        severity: 'error',
        locator: `dns:TXT:${dkimQname}`,
        message: `No DKIM TXT record found for selector '${selector}'.`,
        remediation: `Publish the DKIM public key at '${dkimQname}' or remove the unused selector.`,
      });
    } else {
      const joined = dkimRes.records.join(' ');
      const pMatch = /(?:^|;\s*)p=([^;\s]*)/i.exec(joined);
      const revoked = Boolean(pMatch && pMatch[1] === '');
      dkimEvidence.push({ selector, present: true, revoked, record: joined.slice(0, 240) });
      if (!pMatch) {
        findings.push({
          id: `DKIM_RECORD_INVALID:${selector}`,
          severity: 'error',
          locator: `dns:TXT:${dkimQname}`,
          message: `DKIM record at '${dkimQname}' does not contain a 'p=' public key tag.`,
          remediation: `Ensure '${dkimQname}' includes 'v=DKIM1; p=<base64-pubkey>'.`,
        });
      } else if (revoked) {
        findings.push({
          id: `DKIM_KEY_REVOKED:${selector}`,
          severity: 'warning',
          locator: `dns:TXT:${dkimQname}`,
          message: `DKIM selector '${selector}' has an empty 'p=' tag (revoked key).`,
          remediation: 'Confirm active mail signs with a non-revoked selector.',
        });
      }
    }
  }

  notTested.push(
    {
      item: 'Unchecked DKIM selectors',
      reason:
        dkimSelectors.length > 0
          ? `Only explicitly supplied DKIM selector(s) [${dkimSelectors.join(', ')}] were queried.`
          : 'DKIM selectors cannot be enumerated from DNS; supply dkim_selectors to check specific keys.',
    },
    {
      item: 'Live SMTP handshake, header alignment, and inbox placement',
      reason: 'Public DoH queries verify published DNS posture without sending or receiving SMTP mail.',
    },
  );

  const hasHighRisk = findings.some((f) =>
    ['SPF_MISSING', 'SPF_MULTIPLE_RECORDS', 'SPF_PERMISSIVE_ALL', 'DMARC_MISSING', 'DMARC_MULTIPLE_RECORDS', 'DMARC_INVALID_POLICY'].includes(f.id),
  );
  const hasModerateRisk = !hasHighRisk && findings.some((f) =>
    ['DMARC_POLICY_NONE', 'SPF_NEUTRAL_ALL', 'SPF_MISSING_ALL', 'SPF_LOOKUP_LIMIT_EXCEEDED'].includes(f.id) ||
    f.severity === 'error',
  );
  const spoofingRisk = hasHighRisk ? 'high' : hasModerateRisk ? 'moderate' : 'low';

  const data: Record<string, unknown> = {
    domain,
    doh_provider: dohProvider,
    spoofing_risk: spoofingRisk,
    mx: { records: mxRecords, null_mx: nullMx },
    spf: { records: spfRecords, qualifier: spfQualifier, dns_lookups: spfLookups },
    dmarc: {
      records: dmarcRecords,
      policy: dmarcPolicy,
      subdomain_policy: dmarcSubPolicy,
      pct: dmarcPct,
      rua: dmarcRua,
    },
    mta_sts: { txt_records: mtaStsTxt, id: mtaStsId, policy: mtaStsPolicy },
    bimi: { txt_records: bimiTxt, logo_url: bimiLogoUrl, authority_url: bimiAuthorityUrl },
    dkim: { selectors: dkimEvidence },
  };

  return { data, findings, notTested, hasPartialFailure };
}

export async function verifyEmailDomain(
  input: VerifyEmailDomainInput,
  options: ToolExecutionOptions = {},
): Promise<ProofGateReceiptV1> {
  validateVerifyEmailDomainInput(input);
  const domain = input.domain.trim().replace(/\.$/, '').toLowerCase();
  const { data, findings, notTested, hasPartialFailure } = await runEmailDomainCheck(input, options);

  const errors = findings.filter((f) => f.severity === 'error').length;
  const warnings = findings.filter((f) => f.severity === 'warning').length;
  const summary =
    errors === 0 && !hasPartialFailure
      ? `Email domain '${domain}' passed DNS authentication checks (spoofing risk: ${String(data.spoofing_risk)}, ${warnings} warning(s)).`
      : `Email domain '${domain}' produced ${errors} error(s) and ${warnings} warning(s) (spoofing risk: ${String(data.spoofing_risk)}).`;

  return buildReceipt({
    tool: 'verify_email_domain',
    target: {
      domain,
      dkim_selectors: input.dkim_selectors ?? [],
      check_mta_sts_policy: input.check_mta_sts_policy ?? true,
    },
    hasPartialFailure,
    summary,
    data,
    findings,
    notTested,
    timestampUtc: input.timestamp_utc,
  });
}
