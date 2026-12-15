# ProofGate

**Free offline release review.** Open [bundle/index.html](bundle/index.html) directly in a modern browser with the bundle files together, or open ProofGate in Anna. No build, account, API key, AI, network or Anna energy is needed to review and export a draft locally.

1. Paste text or Markdown, or choose **Try a sample** in the empty editor.
2. Choose **Check draft offline**. Select a line number to highlight the source. Edit and run again. Editing invalidates the previous report.
3. Choose **Export Markdown** or **Export JSON**. Copy the selected preview if downloads are blocked. Both formats include counts, line numbers, suggested edits and the limits of the check. They omit draft excerpts, addresses and parser error text.
4. **Clear draft** removes the draft and report from the view. ProofGate keeps no offline review history. Exported files remain under your control.

The checker scans on demand, with no telemetry or background requests. The sample uses a reserved invalid domain. The editor accepts up to 100,000 UTF-16 code units per review. Oversized input is rejected intact. Reports count all findings and show the first 60. Split longer drafts into sections.

### Reading the results

- **Formatting and placeholders.** Check heading spacing, empty list items, empty Markdown destinations, malformed HTTP(S) addresses, embedded sign-in details and common draft markers such as `TODO`, `TBD` or `{{version}}`. These are editing suggestions. Code fences are excluded from prose checks.
- **Repeated links.** Compare HTTP(S) links using the browser URL parser. Hostname case and default ports normalize. Paths, query strings and fragments can distinguish destinations. Extraction uses prose punctuation heuristics, so unusual Markdown or URLs may need manual review.
- **JSON.** Mark examples with a `json` opening fence using backticks or tildes. The checker parses each closed example for JSON syntax and flags unclosed fences. It does not apply a schema.
- **Still unverified.** Even a clean report says nothing about reachability, email delivery, DNS, security headers or factual accuracy. A local review is an editing checklist, never a verified receipt.

## Optional Anna tools

Choose **Connect Anna tools** inside Anna to reveal the following views. Connecting never copies the offline editor into an audit. Only submit material you intend to share with Anna. Live audits contact external services, and completed receipts are saved in Anna when storage is available. Anna tools and `#proofgate` chat may consume Anna resources or energy under your plan.

| View | Tool | What it checks |
| --- | --- | --- |
| Release Audit | `audit_release_bundle` | Paste a draft or release note to extract URLs, email-sending domains, and fenced `json` blocks into one unified SHA-256 receipt. Includes a one-click **Sample Release Note**. |
| Verify Links | `verify_urls` | Live HTTP reachability, redirect chains, canonical URLs, content types, and HSTS / CSP / `X-Content-Type-Options` headers with SSRF blocking and credential redaction. |
| Email Domain | `verify_email_domain` | Public DNS-over-HTTPS (Cloudflare with Google fallback) checks for MX, SPF (recursive lookup cap of 10), DMARC, MTA-STS policy, BIMI, and optional DKIM selectors. |
| JSON Schema | `verify_json_schema` | Offline JSON Schema (Draft-07 / 2020-12 core subset) and required evidence field checks with exact JSON Pointer diagnostics. |
| Saved Receipts | App storage | Reopen, delete, or export up to 15 recent receipts stored in Anna Persistent Storage (180 KiB cap with ETag concurrency retry). |

## Local development

Requires Node.js 22 or newer (and [uv](https://docs.astral.sh/uv/getting-started/installation/) for `anna-app dev`).

```sh
npm ci --ignore-scripts
npm run build
npm run dev
```

For a standalone smoke test, open `bundle/index.html` directly, select **Try a sample** and run **Check draft offline**. Expect four findings, one for each category. To exercise the connected views separately, use the local harness URL printed by Anna and choose **Connect Anna tools**.

```sh
npm run validate      # anna-app validate --strict
node --test tests/review.test.mjs  # isolated browser-script and DOM checks with synthetic input
npm test              # offline stdio JSON-RPC + mountBundle UI + release tests
npm run test:live     # live public HTTPS URL + public DoH verification
npm run pack:executa  # builds executas/proofgate-node/release/proofgate-1.0.0.tar.gz
```

## Architecture and security

- **`bundle/`**: Static SPA. Classic scripts run the offline review even on `file:` URLs. The optional connection loads the Anna App UI SDK and hosted workbench on demand. No external fonts or CDNs.
- **`executas/proofgate-node/`**: Node 22 newline-delimited JSON-RPC 2.0 stdio Executa (`initialize`, `describe`, `health`, `invoke`). Zero runtime npm dependencies.
- **`executas/proofgate-skill/`**: Declarative skill instructing Anna to run ProofGate tools before claiming links, email authentication, or structured JSON payloads are valid.
- **SSRF & redaction**: Every URL and redirect hop is checked against private, loopback, link-local, metadata, reserved IPv4/IPv6, non-FQDN, and non-HTTP(S) rules, with DNS-pinned connections on live requests. Embedded URL credentials and common token query parameters are redacted before entering receipts or logs.
- **Anna receipts**: Every `proofgate_receipt_v1` receipt computes `receipt_sha256` as the SHA-256 hex digest of its canonicalized JSON body (excluding `receipt_sha256`). The digest supports comparison against a trusted copy. Offline exports use a distinct `proofgate_local_review_v1` format without a receipt digest.

## Publishing to Anna Developer Console

1. Run `npm run pack:executa` to build `executas/proofgate-node/release/proofgate-1.0.0.tar.gz`.
2. Sign in with `npm exec -- anna-app login`, then run `npm exec -- anna-app apps publish` to stage the listing, upload the SPA bundle and Executa archive, and cut version `1.0.0`.
3. For manual staging with pre-minted catalogue IDs, run `node scripts/set-tool-id.mjs TOOL_ID SKILL_ID` and re-run `npm run validate`.
