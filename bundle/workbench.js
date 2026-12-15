import { auditError, deleteReceipt, loadHistory, runAudit, saveReceipt } from './host.js';
import { receiptTitle, renderReceipt, toolNames } from './receipt.js';
import {
  sampleEmailDomain,
  sampleJsonPayload,
  sampleJsonSchema,
  sampleReleaseNote,
  sampleReleaseSchema,
  sampleUrlsText,
} from './samples.js';

function splitCsv(raw) {
  return [...new Set(String(raw ?? '').split(/[,\n]/).map((v) => v.trim()).filter(Boolean))];
}

export function startWorkbench(doc, anna) {
  const byId = (id) => doc.getElementById(id);
  const views = ['review', 'bundle', 'urls', 'email', 'json', 'history'];
  const tabs = views.map((view) => byId(`tab-${view}`));
  let saveQueue = Promise.resolve();
  let historyLoad = 0;

  function showTab(view) {
    for (const name of views) {
      const active = name === view;
      byId(`panel-${name}`).hidden = !active;
      const tab = byId(`tab-${name}`);
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
    }
    if (view === 'history') void refreshHistory();
  }

  async function refreshHistory() {
    const load = ++historyLoad;
    const list = byId('history-list');
    const status = byId('history-status');
    const error = byId('history-error');
    status.textContent = 'Loading saved receipts…';
    error.hidden = true;
    try {
      await saveQueue;
      const { records } = await loadHistory(anna);
      if (load !== historyLoad) return;
      list.replaceChildren();
      status.textContent = records.length ? '' : 'Completed verification receipts will appear here.';
      for (const receipt of records) {
        const item = doc.createElement('li');
        const selectBtn = doc.createElement('button');
        const title = doc.createElement('strong');
        const meta = doc.createElement('small');
        selectBtn.type = 'button';
        selectBtn.className = 'history-select';
        title.textContent = receiptTitle(receipt);
        meta.textContent = `${toolNames[receipt.tool]} · ${receipt.status.toUpperCase()} · ${receipt.timestamp_utc.slice(0, 10)} · ${receipt.receipt_sha256.slice(0, 10)}`;
        selectBtn.append(title, meta);
        selectBtn.addEventListener('click', () => {
          list.querySelector('[aria-current]')?.removeAttribute('aria-current');
          selectBtn.setAttribute('aria-current', 'true');
          renderReceipt(byId('result-history'), receipt);
        });

        const delBtn = doc.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'danger';
        delBtn.textContent = 'Delete';
        delBtn.setAttribute('aria-label', `Delete receipt ${receipt.receipt_sha256.slice(0, 10)}`);
        delBtn.addEventListener('click', async () => {
          delBtn.disabled = true;
          try {
            await deleteReceipt(anna, receipt.receipt_sha256);
            if (selectBtn.hasAttribute('aria-current')) {
              renderReceipt(byId('result-history'));
            }
            void refreshHistory();
          } catch {
            delBtn.disabled = false;
            error.textContent = 'Anna could not delete that receipt. Try again.';
            error.hidden = false;
          }
        });

        item.append(selectBtn, delBtn);
        list.append(item);
      }
    } catch {
      if (load !== historyLoad) return;
      status.textContent = '';
      error.textContent = 'Anna could not load saved receipts. Select Saved Receipts again to retry.';
      error.hidden = false;
    }
  }

  function bindAudit(view, method, argsFor) {
    const form = byId(`${view}-form`);
    const submit = form.querySelector('[type="submit"]');
    const result = byId(`result-${view}`);
    const feedback = form.querySelector('.feedback');
    const error = form.querySelector('.error');
    submit.disabled = false;

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      submit.disabled = true;
      form.setAttribute('aria-busy', 'true');
      feedback.textContent = 'Running verification checks…';
      error.hidden = true;
      try {
        const receipt = await runAudit(anna, method, argsFor(form));
        renderReceipt(result, receipt);
        feedback.textContent = 'Verification complete. Saving receipt…';
        const saved = saveQueue.then(() => saveReceipt(anna, receipt));
        saveQueue = saved.catch(() => {});
        try {
          feedback.textContent = (await saved)
            ? 'Verification complete. Receipt saved.'
            : 'Verification complete. Receipt exceeds history limit — export a copy to keep it.';
        } catch {
          feedback.textContent = 'Verification complete. Anna could not save the receipt — export a copy to keep it.';
        }
        if (!byId('panel-history').hidden) void refreshHistory();
      } catch (failure) {
        feedback.textContent = '';
        error.textContent = auditError(failure);
        error.hidden = false;
      } finally {
        submit.disabled = false;
        form.removeAttribute('aria-busy');
      }
    });
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => showTab(views[index]));
    tab.addEventListener('keydown', (event) => {
      let next;
      if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
      if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      if (next === undefined) return;
      event.preventDefault();
      showTab(views[next]);
      tabs[next].focus();
    });
  });

  byId('load-bundle-sample').addEventListener('click', () => {
    byId('bundle-content').value = sampleReleaseNote;
    byId('bundle-domains').value = '';
    byId('bundle-schema').value = sampleReleaseSchema;
    byId('bundle-evidence').value = 'evidence.source_url, evidence.verified_by';
    byId('bundle-content').focus();
  });

  byId('load-urls-sample').addEventListener('click', () => {
    byId('urls-text').value = sampleUrlsText;
    byId('urls-text').focus();
  });

  byId('load-email-sample').addEventListener('click', () => {
    byId('email-domain').value = sampleEmailDomain.domain;
    byId('email-dkim').value = sampleEmailDomain.dkim_selectors;
    byId('email-domain').focus();
  });

  byId('load-json-sample').addEventListener('click', () => {
    byId('json-payload').value = sampleJsonPayload;
    byId('json-schema').value = sampleJsonSchema;
    byId('json-evidence').value = 'evidence.source_url, evidence.captured_at';
    byId('json-payload').focus();
  });

  for (const view of views) {
    if (view !== 'review') renderReceipt(byId(`result-${view}`));
  }

  bindAudit('bundle', 'audit_release_bundle', (form) => {
    const schemaRaw = byId('bundle-schema').value.trim();
    const domains = splitCsv(byId('bundle-domains').value);
    const evidenceFields = splitCsv(byId('bundle-evidence').value);
    return {
      content: byId('bundle-content').value,
      ...(domains.length ? { domains } : {}),
      ...(schemaRaw ? { json_schema: schemaRaw } : {}),
      ...(evidenceFields.length ? { required_evidence_fields: evidenceFields } : {}),
      check_security_headers: form.querySelector('[name="check_security_headers"]').checked,
    };
  });

  bindAudit('urls', 'verify_urls', (form) => {
    const maxRedirects = Number.parseInt(byId('urls-max-redirects').value, 10);
    return {
      text: byId('urls-text').value,
      check_security_headers: form.querySelector('[name="check_security_headers"]').checked,
      ...(Number.isInteger(maxRedirects) ? { max_redirects: maxRedirects } : {}),
    };
  });

  bindAudit('email', 'verify_email_domain', (form) => {
    const selectors = splitCsv(byId('email-dkim').value);
    return {
      domain: byId('email-domain').value.trim(),
      ...(selectors.length ? { dkim_selectors: selectors } : {}),
      check_mta_sts_policy: form.querySelector('[name="check_mta_sts_policy"]').checked,
    };
  });

  bindAudit('json', 'verify_json_schema', () => {
    const evidenceFields = splitCsv(byId('json-evidence').value);
    return {
      payload: byId('json-payload').value,
      schema: byId('json-schema').value,
      ...(evidenceFields.length ? { required_evidence_fields: evidenceFields } : {}),
    };
  });

  const conn = byId('connection');
  doc.querySelector('.navigation').hidden = false;
  byId('connect-anna').hidden = true;
  conn.hidden = false;
  conn.textContent = 'Anna connected';
  conn.dataset.connected = 'true';
}
