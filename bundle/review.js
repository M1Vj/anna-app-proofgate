'use strict';

// A classic script lets the complete review run from a local file, without a module server.
const draftLimit = 100_000;
const reviewScope = 'Link reachability, redirects, security headers, DNS, email authentication and factual claims require separate checks. JSON is checked for syntax only.';

function reviewRelease(text) {
  if (text.length > draftLimit) throw new Error('Split the draft into sections of 100,000 characters or fewer. Nothing was checked.');
  if (!text.trim()) throw new Error('Paste a release note or try the sample first.');

  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  const links = new Map();
  const findings = [];
  let total = 0;
  let jsonBlocks = 0;
  let fence;
  function note(line, category, action) {
    total++;
    if (findings.length < 60) findings.push({ line, category, action });
  }

  function checkJson(open, end) {
    const body = lines.slice(open, end).join('\n');
    if (!body.trim()) {
      note(open, 'JSON', 'Add JSON to this empty block or remove the fence.');
      return;
    }
    try {
      JSON.parse(body);
    } catch (error) {
      // Only take a bounded location. Parser messages may contain sensitive input.
      const row = Number(/\(line (\d+) column \d+\)$/.exec(error.message)?.[1]);
      const offset = row > 0 && row <= end - open ? row : 1;
      note(open + offset, 'JSON', 'Check quotes, commas and matching brackets in this JSON block.');
    }
  }

  for (const [index, row] of lines.entries()) {
    const line = index + 1;
    const marker = /^ {0,3}(`{3,}|~{3,})(.*)$/s.exec(row);
    if (fence) {
      if (marker && marker[1].startsWith(fence.open) && !marker[2].trim()) {
        if (fence.json) checkJson(fence.line, index);
        fence = undefined;
      }
      continue;
    }
    if (marker) {
      const json = /^json(?:\s|$)/i.test(marker[2].trim());
      if (json) jsonBlocks++;
      fence = { open: marker[1], line, json };
      continue;
    }

    if (/^ {0,3}#{1,6}[^#\s]/.test(row)) note(line, 'Formatting', 'Add a space after the heading marks.');
    if (/^ {0,3}(?:[-*+]|\d{1,9}\.)\s*$/.test(row)) note(line, 'Formatting', 'Fill in or remove the empty list item.');
    if (/\]\(\s*\)/.test(row)) note(line, 'Formatting', 'Add the missing Markdown link destination.');
    if (/\b(?:TODO|FIXME|TBD|TBA|XXX|PLACEHOLDER)\b|\{\{[^{}]{1,128}\}\}|\[(?:insert|add)\s/i.test(row)) {
      note(line, 'Placeholder', 'Replace the draft marker or confirm it belongs in the published text.');
    }
    for (const [token] of row.matchAll(/\bhttps?:[^\s<>"'`]*/gi)) {
      // Strip prose punctuation and unmatched Markdown closers, keeping balanced URL parentheses.
      let end = token.length;
      let balance = 0;
      for (const char of token) {
        if (char === '(') balance++;
        if (char === ')') balance--;
      }
      while (end && /[.,;!?]/.test(token[end - 1])) end--;
      while (balance < 0 && token[end - 1] === ')') { end--; balance++; }
      const raw = token.slice(0, end);
      let url;
      if (/^https?:\/\/[^/\\?#]/i.test(raw) && !raw.includes('\\')) {
        try { url = new URL(raw); } catch { /* Invalid syntax, never resolve a host. */ }
      }
      if (!url) {
        note(line, 'Formatting', 'Correct the HTTP(S) address. Check the slashes, host and port.');
        continue;
      }
      if (url.username || url.password) note(line, 'Formatting', 'Remove embedded sign-in details before publishing.');
      const first = links.get(url.href);
      if (first) note(line, 'Duplicate link', `First used on line ${first}. Keep both references only if intentional.`);
      else links.set(url.href, line);
    }
  }
  if (fence) note(fence.line, fence.json ? 'JSON' : 'Formatting', 'Close the code fence. The rest of the draft was treated as code.');
  return {
    kind: 'proofgate_local_review_v1',
    lines: lines.length, uniqueLinks: links.size, jsonBlocks, total, findings,
    truncated: total > findings.length,
    networkChecks: 'not_run',
    unverified: reviewScope,
  };
}

function reviewCounts(report) {
  const count = (n, label) => `${n} ${label}${n === 1 ? '' : 's'}`;
  return [count(report.lines, 'line'), count(report.uniqueLinks, 'unique HTTP(S) link'), count(report.jsonBlocks, 'JSON block')].join(' · ');
}

function reviewTitle(report) {
  if (!report.total) return 'No local issues found';
  return `${report.total} ${report.total === 1 ? 'item' : 'items'} to review`;
}

function reviewMarkdown(report) {
  return [
    '# ProofGate offline release review', '', reviewCounts(report), '',
    '## ' + reviewTitle(report), '',
    ...report.findings.map(({ line, category, action }) => `- Line ${line} · **${category}** — ${action}`),
    ...(report.truncated ? [`Showing the first ${report.findings.length} findings only.`] : []),
    '', '## Still unverified', '', report.unverified, '',
  ].join('\n');
}
