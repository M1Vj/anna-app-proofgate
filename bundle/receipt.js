export const toolNames = {
  audit_release_bundle: 'Release bundle audit',
  verify_urls: 'Link verification',
  verify_email_domain: 'Email domain auth',
  verify_json_schema: 'JSON Schema validation',
};

const statusNames = {
  pass: 'Checks passed',
  partial: 'Partial coverage',
  fail: 'Verification findings',
};

export function receiptTitle(receipt) {
  const data = receipt.data ?? {};
  switch (receipt.tool) {
    case 'verify_email_domain':
      return data.domain ? `${data.domain} · Email Auth` : toolNames[receipt.tool];
    case 'verify_urls':
      return `${data.total_urls ?? 0} URL(s) verified`;
    case 'verify_json_schema':
      return data.valid ? 'JSON claim valid' : 'JSON claim violations';
    case 'audit_release_bundle':
      return 'Release proof audit';
    default:
      return toolNames[receipt.tool] || 'ProofGate receipt';
  }
}

function md(value) {
  return String(value ?? '').replace(/[\r\n\t]+/g, ' ').replace(/[\\`*{}\[\]()#+.!_|<>~&]/g, '\\$&');
}

function appendUrlMarkdown(lines, urlData) {
  const results = urlData?.results ?? [];
  if (!results.length) return;
  lines.push('## Verified URLs', '', '| URL | Outcome | Status | Redirects | Canonical |', '| --- | --- | --- | --- | --- |');
  for (const row of results) {
    lines.push(`| ${[row.requested_url, row.outcome, row.status ?? 'n/a', row.redirect_count ?? 0, row.canonical_url ?? row.error ?? 'n/a'].map(md).join(' | ')} |`);
  }
  lines.push('');
}

function appendEmailMarkdown(lines, emailData) {
  if (!emailData?.domain) return;
  lines.push(`## Email Domain Auth · ${md(emailData.domain)}`, '');
  lines.push(`- Spoofing risk: ${md(emailData.spoofing_risk)}`);
  lines.push(`- DoH resolver: ${md(emailData.doh_provider)}`);
  lines.push(`- MX records: ${emailData.mx?.null_mx ? 'Null MX (0 .)' : (emailData.mx?.records?.length ?? 0)}`);
  lines.push(`- SPF records: ${(emailData.spf?.records?.length ?? 0)} (lookups: ${emailData.spf?.dns_lookups ?? 'n/a'})`);
  lines.push(`- DMARC policy: ${md(emailData.dmarc?.policy ?? 'missing')}`);
  lines.push(`- MTA-STS: ${md(emailData.mta_sts?.policy?.mode ?? (emailData.mta_sts?.txt_records?.length ? 'TXT present' : 'missing'))}`);
  lines.push(`- BIMI: ${emailData.bimi?.txt_records?.length ? 'present' : 'absent'}`, '');
}

function appendJsonMarkdown(lines, jsonData) {
  if (!jsonData) return;
  lines.push('## JSON Schema Diagnostics', '');
  lines.push(`- Valid: ${jsonData.valid ? 'Yes' : 'No'}`);
  if (jsonData.checked_rules !== undefined) {
    lines.push(`- Rules passed: ${jsonData.passed_rules} of ${jsonData.checked_rules}`);
  }
  if (jsonData.evidence_fields_checked) {
    lines.push(`- Evidence fields passed: ${jsonData.evidence_fields_passed} of ${jsonData.evidence_fields_checked}`);
  }
  const failed = (jsonData.diagnostics ?? []).filter((d) => d.status === 'fail');
  for (const item of failed) {
    lines.push(`- FAIL \`${md(item.path)}\` (${md(item.keyword)}): ${md(item.message)}`);
  }
  lines.push('');
}

export function markdownReceipt(receipt) {
  const lines = [
    `# ProofGate — ${md(receiptTitle(receipt))}`,
    '',
    `**Outcome:** ${statusNames[receipt.status] ?? receipt.status}`,
    `**Tool:** \`${receipt.tool}\``,
    `**Recorded (UTC):** ${md(receipt.timestamp_utc)}`,
    `**Target SHA-256:** \`${receipt.target_hash}\``,
    `**Receipt SHA-256:** \`${receipt.receipt_sha256}\``,
    '',
    md(receipt.summary),
    '',
  ];

  const data = receipt.data ?? {};
  if (receipt.tool === 'verify_urls') appendUrlMarkdown(lines, data);
  if (receipt.tool === 'verify_email_domain') appendEmailMarkdown(lines, data);
  if (receipt.tool === 'verify_json_schema') appendJsonMarkdown(lines, data);
  if (receipt.tool === 'audit_release_bundle') {
    if (data.urls_audit) appendUrlMarkdown(lines, data.urls_audit);
    for (const emailAudit of data.email_audits ?? []) appendEmailMarkdown(lines, emailAudit);
    if (data.json_audit) appendJsonMarkdown(lines, data.json_audit);
  }

  lines.push('## Findings', '');
  if (!receipt.findings.length) {
    lines.push('No verification findings.');
  } else {
    for (const f of receipt.findings) {
      lines.push(`- **${md(f.severity)}** · \`${md(f.id)}\` · ${md(f.locator)} — ${md(f.message)} ${md(f.remediation)}`);
    }
  }
  if (receipt.not_tested.length) {
    lines.push('', '## Coverage notes', '');
    for (const note of receipt.not_tested) {
      lines.push(`- **${md(note.item)}** — ${md(note.reason)}`);
    }
  }
  return lines.join('\n') + '\n';
}

function el(doc, tag, content, className) {
  const node = doc.createElement(tag);
  if (content !== undefined) node.textContent = String(content);
  if (className) node.className = className;
  return node;
}

function badge(doc, text, kind) {
  return el(doc, 'span', text, `badge badge-${kind}`);
}

function terms(doc, items) {
  const dl = el(doc, 'dl', undefined, 'terms');
  for (const [label, value] of items) {
    const div = el(doc, 'div', undefined, 'term');
    div.append(el(doc, 'dt', label), el(doc, 'dd', value));
    dl.append(div);
  }
  return dl;
}

function renderUrlSection(doc, data) {
  const section = el(doc, 'section', undefined, 'evidence-section');
  section.append(el(doc, 'h3', `URLs (${data.reachable_urls ?? 0}/${data.total_urls ?? 0} reachable)`));
  for (const row of data.results ?? []) {
    const details = el(doc, 'details', undefined, 'card-item');
    const summary = el(doc, 'summary');
    const title = el(doc, 'span', row.requested_url, 'card-title');
    if (row.title) title.append(el(doc, 'small', row.title));
    const flags = el(doc, 'span', undefined, 'flags');
    flags.append(badge(doc, row.ssrf_blocked ? 'SSRF blocked' : (row.status ? `HTTP ${row.status}` : row.outcome), row.outcome));
    if (row.redirect_count > 0) flags.append(badge(doc, `${row.redirect_count} redirect(s)`, 'info'));
    summary.append(title, flags);

    const body = el(doc, 'div', undefined, 'card-body');
    const metrics = [
      ['Outcome', row.outcome],
      ['Final URL', row.final_url || 'Unavailable'],
      ['Canonical URL', row.canonical_url || 'Unavailable'],
      ['Content-Type', row.content_type || 'Unavailable'],
    ];
    if (row.security_headers) {
      metrics.push(
        ['HSTS', row.security_headers.hsts ? 'Present' : 'Missing'],
        ['CSP', row.security_headers.csp ? 'Present' : 'Missing'],
        ['X-Content-Type-Options', row.security_headers.x_content_type_options || 'Missing'],
      );
    }
    body.append(terms(doc, metrics));
    if (row.error) body.append(el(doc, 'p', row.error, 'error'));
    if (row.redirect_chain?.length) {
      const chain = row.redirect_chain.map((hop) => `${hop.status} ${hop.url}`).join(' -> ');
      body.append(el(doc, 'code', `Redirect chain: ${chain} -> ${row.final_url ?? ''}`, 'dns-record'));
    }
    if ((data.results ?? []).length === 1) details.open = true;
    details.append(summary, body);
    section.append(details);
  }
  return section;
}

function renderEmailSection(doc, data) {
  const section = el(doc, 'section', undefined, 'evidence-section');
  const headRow = el(doc, 'div', undefined, 'panel-header');
  headRow.append(
    el(doc, 'h3', `Email DNS · ${data.domain}`),
    badge(doc, `Spoofing risk: ${data.spoofing_risk}`, data.spoofing_risk),
  );
  section.append(headRow);
  section.append(terms(doc, [
    ['DoH resolver', data.doh_provider || 'cloudflare-dns.com'],
    ['MX records', data.mx?.null_mx ? 'Null MX (0 .)' : String(data.mx?.records?.length ?? 0)],
    ['SPF lookups', data.spf?.dns_lookups !== null && data.spf?.dns_lookups !== undefined ? `${data.spf.dns_lookups} / 10` : 'Unavailable'],
    ['DMARC policy', data.dmarc?.policy || 'Missing'],
    ['MTA-STS', data.mta_sts?.policy?.mode || (data.mta_sts?.txt_records?.length ? 'TXT published' : 'Not published')],
    ['BIMI', data.bimi?.txt_records?.length ? 'Published' : 'Not published'],
  ]));

  const records = [
    ...((data.mx?.records ?? []).map((mx) => `MX ${mx.priority} ${mx.exchange}`)),
    ...((data.spf?.records ?? []).map((r) => `SPF: ${r}`)),
    ...((data.dmarc?.records ?? []).map((r) => `DMARC: ${r}`)),
    ...((data.mta_sts?.txt_records ?? []).map((r) => `MTA-STS: ${r}`)),
    ...((data.bimi?.txt_records ?? []).map((r) => `BIMI: ${r}`)),
  ];
  for (const rec of records) {
    section.append(el(doc, 'code', rec, 'dns-record'));
  }
  return section;
}

function renderJsonSection(doc, data) {
  const section = el(doc, 'section', undefined, 'evidence-section');
  section.append(el(doc, 'h3', 'JSON Schema & evidence diagnostics'));
  section.append(terms(doc, [
    ['Schema valid', data.valid ? 'Pass' : 'Fail'],
    ['Rules passed', `${data.passed_rules ?? 0} / ${data.checked_rules ?? 0}`],
    ['Evidence fields', `${data.evidence_fields_passed ?? 0} / ${data.evidence_fields_checked ?? 0}`],
    ['Dialect', data.schema_dialect || 'draft-2020-12-subset'],
  ]));

  const rows = [
    ...(data.diagnostics ?? []).map((d) => ({ path: d.path, rule: d.keyword, status: d.status, message: d.message })),
    ...(data.evidence_checks ?? []).map((e) => ({ path: e.field, rule: 'evidence', status: e.status, message: e.message })),
  ];
  if (rows.length) {
    const scroll = el(doc, 'div', undefined, 'table-scroll');
    const table = el(doc, 'table');
    const thead = el(doc, 'thead');
    const hr = el(doc, 'tr');
    for (const col of ['Path', 'Rule', 'Status', 'Diagnostic']) hr.append(el(doc, 'th', col));
    thead.append(hr);
    const tbody = el(doc, 'tbody');
    for (const row of rows) {
      const tr = el(doc, 'tr');
      tr.append(
        el(doc, 'td', row.path, 'mono'),
        el(doc, 'td', row.rule, 'mono'),
        (() => {
          const td = el(doc, 'td');
          td.append(badge(doc, row.status.toUpperCase(), row.status === 'pass' ? 'pass' : 'fail'));
          return td;
        })(),
        el(doc, 'td', row.message),
      );
      tbody.append(tr);
    }
    table.append(thead, tbody);
    scroll.append(table);
    section.append(scroll);
  }
  return section;
}

function renderExport(doc, receipt) {
  const content = el(doc, 'div', undefined, 'export');
  const actions = el(doc, 'div', undefined, 'actions');
  const preview = el(doc, 'textarea', undefined, 'editor export-preview');
  preview.readOnly = true;
  preview.rows = 8;
  preview.hidden = true;

  for (const [label, ext, mime, serialize] of [
    ['Export Receipt (.json)', 'json', 'application/json', (item) => JSON.stringify(item, null, 2) + '\n'],
    ['Export Audit Report (.md)', 'md', 'text/markdown', markdownReceipt],
  ]) {
    const button = el(doc, 'button', label, 'quiet');
    button.type = 'button';
    button.addEventListener('click', () => {
      const text = serialize(receipt);
      preview.value = text;
      preview.setAttribute('aria-label', `${label} preview`);
      preview.hidden = false;
      if (typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function' && typeof Blob !== 'undefined') {
        const url = URL.createObjectURL(new Blob([text], { type: `${mime};charset=utf-8` }));
        const link = el(doc, 'a');
        link.href = url;
        link.download = `proofgate-${receipt.receipt_sha256.slice(0, 12)}.${ext}`;
        content.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
      preview.focus?.();
      preview.select?.();
    });
    actions.append(button);
  }
  content.append(actions, preview);
  return content;
}

export function renderReceipt(root, receipt) {
  const doc = root.ownerDocument;
  const head = el(doc, 'div', undefined, 'panel-header');
  head.append(el(doc, 'h2', 'Verification receipt'));

  if (!receipt) {
    const empty = el(doc, 'div', undefined, 'empty');
    const emptyText = {
      'result-bundle': 'Load the Sample Release Note or paste your own draft to run URL, email domain and JSON checks in one SHA-256 receipt.',
      'result-urls': 'Submit one or more public URLs to inspect HTTP status, redirects, canonical links and security headers.',
      'result-email': 'Enter any public domain to inspect MX, SPF, DMARC, MTA-STS and BIMI records via DNS-over-HTTPS.',
      'result-json': 'Paste a JSON payload and JSON Schema to run path-level validation and required evidence checks.',
      'result-history': 'Select a saved receipt to inspect its evidence or export it again.',
    };
    empty.append(el(doc, 'span', 'No verification receipt yet', 'empty-heading'), el(doc, 'p', emptyText[root.id] || 'Run a check to generate a SHA-256 receipt.'));
    root.replaceChildren(head, empty);
    return;
  }

  head.append(badge(doc, statusNames[receipt.status] ?? receipt.status, receipt.status));
  const overview = el(doc, 'div', undefined, 'overview');
  overview.append(el(doc, 'h3', receiptTitle(receipt)), el(doc, 'p', receipt.summary));

  const sections = [];
  const data = receipt.data ?? {};
  if (receipt.tool === 'verify_urls') sections.push(renderUrlSection(doc, data));
  if (receipt.tool === 'verify_email_domain') sections.push(renderEmailSection(doc, data));
  if (receipt.tool === 'verify_json_schema') sections.push(renderJsonSection(doc, data));
  if (receipt.tool === 'audit_release_bundle') {
    overview.append(terms(doc, [
      ['URLs extracted', data.counts?.urls ?? 0],
      ['Email domains', data.counts?.domains ?? 0],
      ['Errors', data.counts?.errors ?? 0],
      ['Warnings', data.counts?.warnings ?? 0],
    ]));
    if (data.urls_audit) sections.push(renderUrlSection(doc, data.urls_audit));
    for (const emailAudit of data.email_audits ?? []) sections.push(renderEmailSection(doc, emailAudit));
    if (data.json_audit) sections.push(renderJsonSection(doc, data.json_audit));
  }

  for (const [label, items, titleOf, detailOf] of [
    ['Findings', receipt.findings, (item) => `${item.severity.toUpperCase()} · ${item.id} · ${item.locator}`, (item) => `${item.message} ${item.remediation}`],
    ['Coverage notes', receipt.not_tested, (item) => item.item, (item) => item.reason],
  ]) {
    if (!items.length) continue;
    const group = el(doc, 'details', undefined, 'evidence-section ledger-notes');
    group.open = label === 'Findings';
    group.append(el(doc, 'summary', `${label} (${items.length})`));
    const ul = el(doc, 'ul');
    for (const item of items) {
      const li = el(doc, 'li');
      li.append(el(doc, 'strong', titleOf(item)), el(doc, 'p', detailOf(item)));
      ul.append(li);
    }
    group.append(ul);
    sections.push(group);
  }

  const proof = el(doc, 'div', undefined, 'proof');
  proof.append(
    el(doc, 'h3', 'Deterministic Receipt SHA-256'),
    el(doc, 'code', receipt.receipt_sha256),
    el(doc, 'time', `Recorded ${receipt.timestamp_utc}`),
    renderExport(doc, receipt),
  );
  root.replaceChildren(head, overview, ...sections, proof);
}
