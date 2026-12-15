'use strict';

function startReview(doc) {
  const byId = (id) => doc.getElementById(id);
  const draft = byId('draft');
  const title = byId('review-title');
  const list = byId('findings');
  const error = byId('review-error');
  const sample = byId('review-sample');
  const clear = byId('review-clear');
  const preview = byId('review-preview');
  const hint = byId('sample-hint');
  const sampleHint = hint.textContent;
  const initialTitle = title.textContent;
  let report;

  function invalidate() {
    const text = draft.value;
    sample.hidden = sample.disabled = text.length > 0;
    clear.hidden = clear.disabled = !text.length;
    const counter = byId('draft-words');
    if (text.length > draftLimit) {
      counter.textContent = 'Over character limit';
    } else {
      const words = text.match(/\S+/g)?.length ?? 0;
      counter.textContent = words.toLocaleString() + (words === 1 ? ' word' : ' words');
    }
    hint.textContent = text.length
      ? 'Check your draft to see line notes here. Select a line number to edit the text.'
      : sampleHint;
    error.hidden = true;
    if (!report) return;
    report = undefined;
    title.textContent = initialTitle;
    list.replaceChildren();
    byId('review-results').hidden = true;
    byId('review-empty').hidden = false;
    byId('review-copy').hidden = true;
    preview.value = '';
  }

  function jump(line) {
    const rows = draft.value.split('\n');
    const start = line === 1 ? 0 : rows.slice(0, line - 1).join('\n').length + 1;
    draft.focus();
    draft.setSelectionRange(start, start + rows[line - 1].length);
  }

  byId('review-scope').textContent = reviewScope;
  byId('review-run').disabled = false;
  invalidate();
  draft.addEventListener('input', invalidate);
  sample.addEventListener('click', () => {
    if (draft.value) return;
    draft.value = [
      '#Atlas 2.4', '',
      'We added keyboard shortcuts to the timeline.',
      '- [Read the guide](https://docs.example.invalid/timeline)',
      '- More details at https://docs.example.invalid/timeline.',
      '- Rollout date: TBD', '',
      '```json', '{"version": "2.4",}', '```',
    ].join('\n');
    invalidate();
    draft.focus();
  });
  clear.addEventListener('click', () => {
    draft.value = '';
    invalidate();
    draft.focus();
  });

  byId('review-form').addEventListener('submit', (event) => {
    event.preventDefault();
    invalidate();
    try {
      report = reviewRelease(draft.value);
    } catch (failure) {
      error.textContent = failure.message;
      error.hidden = false;
      draft.focus();
      return;
    }
    title.textContent = reviewTitle(report);
    byId('review-counts').textContent = reviewCounts(report);
    byId('review-empty').hidden = true;
    byId('review-results').hidden = false;
    const limit = byId('review-limit');
    limit.hidden = !report.truncated;
    limit.textContent = `Showing the first ${report.findings.length}. Edit and recheck for more.`;
    for (const { line, category, action } of report.findings) {
      const item = doc.createElement('li');
      const button = doc.createElement('button');
      button.type = 'button';
      button.textContent = `Line ${line}`;
      button.setAttribute('aria-label', `Edit line ${line}, ${category}. ${action}`);
      button.addEventListener('click', () => jump(line));
      const text = doc.createElement('div');
      const label = doc.createElement('strong');
      label.textContent = category;
      text.append(label, action);
      item.append(button, text);
      list.append(item);
    }
    title.focus();
  });

  function exportReport(format) {
    if (!report) return;
    const markdown = format === 'md';
    preview.value = markdown ? reviewMarkdown(report) : JSON.stringify(report, null, 2) + '\n';
    byId('review-copy').hidden = false;
    preview.focus();
    preview.select?.();
    if (!URL.createObjectURL || typeof Blob === 'undefined') return;
    const type = markdown ? 'text/markdown' : 'application/json';
    const link = doc.createElement('a');
    let url;
    try {
      url = URL.createObjectURL(new Blob([preview.value], { type: type + ';charset=utf-8' }));
      link.href = url;
      link.download = `proofgate-review.${format}`;
      doc.body.append(link);
      link.click();
    } catch {
      // Sandboxed hosts may block downloads. The selected preview is always available.
    } finally {
      link.remove();
      if (url) setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  }

  byId('review-md').addEventListener('click', () => exportReport('md'));
  byId('review-json').addEventListener('click', () => exportReport('json'));
}

startReview(document);

// Keep the SDK and all host effects behind a deliberate user action.
const connect = document.getElementById('connect-anna');
connect.addEventListener('click', async () => {
  const error = document.getElementById('connection-error');
  error.hidden = true;
  connect.disabled = true;
  connect.textContent = 'Connecting…';
  try {
    if (location.protocol === 'file:') throw new Error();
    const [{ AnnaAppRuntime }, { startWorkbench }] = await Promise.all([
      import('/static/anna-apps/_sdk/latest/index.js'),
      import('./workbench.js'),
    ]);
    const anna = await AnnaAppRuntime.connect();
    anna.onThemeChange?.(({ theme }) => { document.documentElement.dataset.theme = theme; });
    startWorkbench(document, anna);
    document.getElementById('tab-review').focus();
  } catch {
    connect.disabled = false;
    connect.textContent = 'Connect Anna tools';
    error.textContent = 'Open ProofGate inside Anna to connect its tools. Offline review is still available.';
    error.hidden = false;
  }
});
