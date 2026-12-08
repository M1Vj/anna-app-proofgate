# ProofGate for Anna

ProofGate verifies public links, email-sending domains, JSON payloads, and release notes inside Anna with zero API keys and deterministic SHA-256 verification receipts. Open the workbench or mention `#proofgate` in chat.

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

Open the local harness URL printed by Anna, select **Sample Release Note**, and run **Run release audit**.

```sh
npm run validate      # anna-app validate --strict
npm test              # offline stdio JSON-RPC + mountBundle UI + release tests
npm run test:live     # live public HTTPS URL + public DoH verification
npm run pack:executa  # builds executas/proofgate-node/release/proofgate-1.0.0.tar.gz
```

## Architecture and security

- **`bundle/`**: Static SPA using the Anna App UI SDK (`tools.invoke`, `storage.get/set/delete`, `onThemeChange`). Zero external CDNs, CSP-compliant, light and dark themes, responsive down to 365 px.
- **`executas/proofgate-node/`**: Node 22 newline-delimited JSON-RPC 2.0 stdio Executa (`initialize`, `describe`, `health`, `invoke`). Zero runtime npm dependencies.
- **`executas/proofgate-skill/`**: Declarative skill instructing Anna to run ProofGate tools before claiming links, email authentication, or structured JSON payloads are valid.
- **SSRF & redaction**: Every URL and redirect hop is checked against private, loopback, link-local, metadata, reserved IPv4/IPv6, non-FQDN, and non-HTTP(S) rules, with DNS-pinned connections on live requests. Embedded URL credentials and common token query parameters are redacted before entering receipts or logs.
- **Tamper-evident receipts**: Every `proofgate_receipt_v1` receipt computes `receipt_sha256` as the SHA-256 hex digest of its canonicalized JSON body (excluding `receipt_sha256`). Export as `.json` or `.md` directly from any result panel.

## Publishing to Anna Developer Console

1. Run `npm run pack:executa` to build `executas/proofgate-node/release/proofgate-1.0.0.tar.gz`.
2. Sign in with `npm exec -- anna-app login`, then run `npm exec -- anna-app apps publish` to stage the listing, upload the SPA bundle and Executa archive, and cut version `1.0.0`.
3. For manual staging with pre-minted catalogue IDs, run `node scripts/set-tool-id.mjs TOOL_ID SKILL_ID` and re-run `npm run validate`.
