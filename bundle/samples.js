export const sampleReleaseNote = `# ProofGate v1.0 Release Note

We published the updated verification specification and public reference links:

- Reference specification: https://example.com
- Platform documentation: https://github.com
- Release contact: release@github.com

\`\`\`json
{
  "release_id": "pg-2026-12-08",
  "version": "1.0.0",
  "status": "ready",
  "evidence": {
    "source_url": "https://example.com",
    "verified_by": "proofgate"
  },
  "checks_passed": 4
}
\`\`\`
`;

export const sampleReleaseSchema = JSON.stringify({
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  type: 'object',
  required: ['release_id', 'version', 'status', 'evidence', 'checks_passed'],
  properties: {
    release_id: { type: 'string', minLength: 3 },
    version: { type: 'string', pattern: '^\\d+\\.\\d+\\.\\d+$' },
    status: { type: 'string', enum: ['draft', 'ready', 'published'] },
    evidence: {
      type: 'object',
      required: ['source_url', 'verified_by'],
      properties: {
        source_url: { type: 'string', format: 'uri' },
        verified_by: { type: 'string', minLength: 1 },
      },
    },
    checks_passed: { type: 'integer', minimum: 1 },
  },
  additionalProperties: false,
}, null, 2);

export const sampleUrlsText = `Check these publication links before shipping:
- Homepage: https://example.com
- Repository host: https://github.com
`;

export const sampleEmailDomain = {
  domain: 'github.com',
  dkim_selectors: '',
};

export const sampleJsonPayload = JSON.stringify({
  claim_id: 'CLM-2026-01',
  statement: 'Zero-API-key verification emits canonical SHA-256 receipts.',
  confidence: 0.98,
  evidence: {
    source_url: 'https://example.com',
    captured_at: '2026-12-08T00:00:00Z',
  },
}, null, 2);

export const sampleJsonSchema = JSON.stringify({
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  type: 'object',
  required: ['claim_id', 'statement', 'confidence', 'evidence'],
  properties: {
    claim_id: { type: 'string', pattern: '^CLM-\\d{4}-\\d{2}$' },
    statement: { type: 'string', minLength: 10 },
    confidence: { type: 'number', minimum: 0, maximum: 1 },
    evidence: {
      type: 'object',
      required: ['source_url', 'captured_at'],
      properties: {
        source_url: { type: 'string', format: 'uri' },
        captured_at: { type: 'string', format: 'date-time' },
      },
    },
  },
  additionalProperties: false,
}, null, 2);
