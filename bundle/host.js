export const historyKey = 'proofgate/receipts/v1';
export const maxHistoryBytes = 180 * 1024;
const maxHistoryRecords = 15;
const supportedMethods = new Set([
  'verify_urls',
  'verify_email_domain',
  'verify_json_schema',
  'audit_release_bundle',
]);

function hostValue(response) {
  if (response?.ok === false) {
    throw Object.assign(new Error(response.error?.message || 'Anna could not complete the request.'), {
      code: response.error?.code,
    });
  }
  return response?.ok === true && Object.hasOwn(response, 'result') ? response.result : response;
}

export function isReceipt(value) {
  return value?.schema_version === 'proofgate_receipt_v1'
    && supportedMethods.has(value.tool)
    && ['pass', 'fail', 'partial'].includes(value.status)
    && typeof value.timestamp_utc === 'string' && Number.isFinite(Date.parse(value.timestamp_utc))
    && typeof value.summary === 'string'
    && typeof value.target_hash === 'string' && /^[a-f0-9]{64}$/.test(value.target_hash)
    && typeof value.receipt_sha256 === 'string' && /^[a-f0-9]{64}$/.test(value.receipt_sha256)
    && value.data !== null && typeof value.data === 'object'
    && Array.isArray(value.findings) && Array.isArray(value.not_tested);
}

export async function runAudit(anna, method, args) {
  const toolId = globalThis.__ANNA_TOOL_IDS__?.['proofgate-node'];
  if (!toolId) throw new Error('The ProofGate Executa ID is missing from this bundle.');
  const response = hostValue(await anna.tools.invoke({ tool_id: toolId, method, args, timeoutMs: 65_000 }));
  const payload = response?.result ?? response;
  if (payload?.success === false) throw new Error(payload.error || 'Verification could not be completed.');
  const receipt = (payload?.success === true ? payload.data : payload)?.receipt;
  if (!isReceipt(receipt) || receipt.tool !== method) throw new Error('ProofGate returned an invalid verification receipt.');
  return receipt;
}

export async function loadHistory(anna) {
  try {
    const response = hostValue(await anna.storage.get({ key: historyKey }));
    return {
      records: Array.isArray(response?.value) ? response.value.filter(isReceipt).slice(0, maxHistoryRecords) : [],
      etag: response?.etag,
    };
  } catch (error) {
    if (error.code === 'not_found') return { records: [] };
    throw error;
  }
}

export async function saveReceipt(anna, receipt) {
  const size = (value) => new TextEncoder().encode(JSON.stringify(value)).byteLength;
  if (size([receipt]) > maxHistoryBytes) return false;
  for (let attempt = 0; attempt < 3; attempt++) {
    const { records, etag } = await loadHistory(anna);
    const next = [receipt, ...records.filter((item) => item.receipt_sha256 !== receipt.receipt_sha256)]
      .slice(0, maxHistoryRecords);
    while (size(next) > maxHistoryBytes) next.pop();
    try {
      hostValue(await anna.storage.set({ key: historyKey, value: next, ...(etag ? { if_match: etag } : {}) }));
      return true;
    } catch (error) {
      if (error.code !== 'precondition_failed' || attempt === 2) throw error;
    }
  }
  return false;
}

export async function deleteReceipt(anna, receiptSha256) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const { records, etag } = await loadHistory(anna);
    const next = records.filter((item) => item.receipt_sha256 !== receiptSha256);
    try {
      if (next.length === 0) {
        hostValue(await anna.storage.delete({ key: historyKey }));
      } else {
        hostValue(await anna.storage.set({ key: historyKey, value: next, ...(etag ? { if_match: etag } : {}) }));
      }
      return next;
    } catch (error) {
      if (error.code === 'not_found') return [];
      if (error.code !== 'precondition_failed' || attempt === 2) throw error;
    }
  }
  return [];
}

export function auditError(error) {
  switch (error?.code) {
    case 'agent_waking': return 'Anna is starting your Agent. Wait a moment, then retry.';
    case 'agent_unavailable': return 'Anna could not reach your Agent. Reconnect it, then retry.';
    case 'executa_not_deployed': return 'ProofGate is still deploying to your Agent. Wait a moment, then retry.';
    case 'tool_timeout': return 'Verification timed out. Retry or split the input into smaller batches.';
    case 'permission_denied': return 'Anna could not invoke the ProofGate Executa. Reopen the app or check its installation.';
    default: return error?.message || 'Verification could not be completed. Retry in Anna.';
  }
}
