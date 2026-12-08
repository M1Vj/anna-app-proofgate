---
name: proofgate-skill
title: ProofGate Verification Guide
version: 1.0.0
description: Independently verify public links, email domain DNS authentication, JSON Schema payloads and release notes with deterministic SHA-256 receipts.
author: M1Vj
license: MIT
tags: [verification, security, links, email-auth, json-schema]
metadata:
  matrix:
    role: skill
---

Use ProofGate whenever the user mentions `#proofgate` or asks to verify links, check whether an email domain is protected against spoofing, validate a JSON payload against a schema, or audit a draft announcement or release note before publishing.

- Use `verify_urls` before asserting that public links are live, canonical, or properly hardened. Pass `text` (Markdown or prose) or an explicit `urls` list. ProofGate enforces strict SSRF blocking on loopback, private, link-local, metadata, and non-HTTP(S) targets and redacts embedded URL credentials.
- Use `verify_email_domain` before claiming an email domain is properly authenticated. ProofGate queries public DNS-over-HTTPS for MX, SPF (including recursive lookup counts up to the RFC 7208 limit of 10), DMARC, MTA-STS, BIMI, and any explicitly supplied `dkim_selectors`.
- Use `verify_json_schema` to validate structured JSON claims against a JSON Schema and optional `required_evidence_fields`. Report exact JSON Pointer paths for every failing constraint.
- Use `audit_release_bundle` for a full pre-publish check on a pasted draft, changelog, or announcement. It extracts URLs, email-sending domains, and any fenced `json` block, runs unified verification, and emits a single deterministic SHA-256 receipt.

Always report error and warning counts, exact locators, coverage notes (`not_tested`), and the `receipt_sha256` digest. Never claim a check passed if it appears in `not_tested` or returned `partial`.
