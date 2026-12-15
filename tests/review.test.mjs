import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { createContext, runInContext } from 'node:vm';
import { parseHTML } from 'linkedom';
import { startWorkbench } from '../bundle/workbench.js';

const read = (file) => readFile(new URL('../bundle/' + file, import.meta.url), 'utf8');
const html = await read('index.html');
const core = await read('review.js');
const { reviewRelease, reviewMarkdown } = runInContext(
  core + '\n;({ reviewRelease, reviewMarkdown })', createContext({ URL }),
);

function mount({ download = true, protocol = 'file:' } = {}) {
  const { document, window } = parseHTML(html);
  const get = (id) => document.getElementById(id);
  const requests = [];
  const downloads = [];
  const revoked = [];
  const forbidden = (kind) => {
    requests.push(kind);
    throw new Error('Unexpected external effect');
  };
  class LocalURL extends URL {
    static createObjectURL(blob) {
      downloads.push(blob);
      return 'blob:local-review';
    }
    static revokeObjectURL(url) { revoked.push(url); }
  }
  if (!download) LocalURL.createObjectURL = undefined;
  const context = createContext({
    document, location: { protocol }, URL: LocalURL, Blob,
    setTimeout: (callback) => callback(),
    fetch: () => forbidden('fetch'),
    navigator: { sendBeacon: () => forbidden('beacon') },
    XMLHttpRequest: class { constructor() { forbidden('XHR'); } },
    WebSocket: class { constructor() { forbidden('WebSocket'); } },
    localStorage: new Proxy({}, { get: () => forbidden('storage') }),
  });
  context.window = context;
  context.self = context;
  const scripts = [...document.querySelectorAll('script')];
  for (const element of document.querySelectorAll('[src],[href]')) {
    assert.match(element.getAttribute('src') ?? element.getAttribute('href'), /^\.\//);
  }
  assert.deepEqual(scripts.map((script) => script.getAttribute('src')), [
    './anna-tool-ids.js', './review.js', './main.js',
  ]);
  for (const script of scripts) {
    assert.notEqual(script.type, 'module', 'file URLs require classic scripts');
    const src = script.getAttribute('src');
    runInContext(sources.get(src), context, {
      filename: src,
      importModuleDynamically: async (name) => forbidden(name),
    });
  }
  const draft = get('draft');
  const input = (value) => {
    draft.value = value;
    draft.dispatchEvent(new window.Event('input'));
  };
  const submit = () => {
    const event = new window.Event('submit', { cancelable: true });
    get('review-form').dispatchEvent(event);
    assert.equal(event.defaultPrevented, true);
  };
  return { document, window, get, draft, input, submit, requests, downloads, revoked };
}

const sources = new Map(await Promise.all(['./anna-tool-ids.js', './review.js', './main.js']
  .map(async (name) => [name, await read(name)])));

test('Given an empty desk, the annotated sample is separate from the draft and yields to real results', () => {
  const { get, draft, input, submit, requests } = mount();
  assert.equal(draft.value, '');
  assert.equal(get('draft-words').textContent, '0 words');
  assert.equal(get('review-title').textContent, 'Annotated sample');
  assert.match(get('review-empty').querySelector('svg[role="img"]').getAttribute('aria-label'), /TBD/);
  assert.equal(get('review-clear').hidden, true);
  input('TBD');
  assert.equal(get('draft-words').textContent, '1 word');
  assert.equal(get('review-sample').hidden, true);
  get('review-sample').click();
  assert.equal(draft.value, 'TBD');
  submit();
  assert.equal(get('review-empty').hidden, true);
  assert.equal(get('review-results').hidden, false);
  assert.equal(get('findings').children.length, 1);
  input('  Monday\trollout\nconfirmed  ');
  assert.equal(get('draft-words').textContent, '3 words');
  assert.equal(get('review-empty').hidden, false);
  assert.equal(get('findings').children.length, 0);
  assert.equal(get('review-title').textContent, 'Annotated sample');
  get('review-clear').click();
  assert.equal(get('draft-words').textContent, '0 words');
  assert.equal(get('review-sample').hidden, false);
  assert.deepEqual(requests, []);
});

test('Given no host, the sample yields four actionable line notes, jumps to source and exports offline', async () => {
  const { document, get, draft, submit, requests, downloads, revoked, input } = mount();
  assert.equal(get('panel-review').hidden, false);
  assert.equal(get('panel-bundle').hidden, true);
  assert.equal(get('review-run').disabled, false);
  get('review-sample').click();
  submit();
  assert.equal(get('review-title').textContent, '4 items to review');
  const buttons = [...document.querySelectorAll('#findings button')];
  assert.deepEqual(buttons.map((b) => b.textContent), ['Line 1', 'Line 5', 'Line 6', 'Line 9']);
  let selected;
  draft.setSelectionRange = (start, end) => { selected = draft.value.slice(start, end); };
  buttons[2].click();
  assert.equal(selected, '- Rollout date: TBD');
  get('review-md').click();
  get('review-json').click();
  assert.equal(downloads.length, 2);
  assert.deepEqual(revoked, ['blob:local-review', 'blob:local-review']);
  const md = await downloads[0].text();
  const json = await downloads[1].text();
  assert.match(md, /Still unverified/);
  assert.match(md, /First used on line 4/);
  assert.equal(get('review-preview').value, json);
  const report = JSON.parse(json);
  assert.equal(report.networkChecks, 'not_run');
  assert.equal(report.truncated, false);
  assert.deepEqual(report.findings.map((f) => f.category),
    ['Formatting', 'Duplicate link', 'Placeholder', 'JSON']);
  assert.doesNotMatch(md + json, /Atlas|example\.invalid|receipt_sha256/);
  input('# Published');
  assert.equal(get('review-results').hidden, true);
  assert.equal(get('review-preview').value, '');
  assert.equal(get('review-sample').disabled, true);
  get('review-json').click();
  assert.equal(downloads.length, 2);
  submit();
  assert.equal(get('review-title').textContent, 'No local issues found');
  assert.match(get('review-scope').textContent, /reachability/);
  get('review-clear').click();
  assert.equal(draft.value, '');
  assert.equal(get('review-results').hidden, true);
  assert.deepEqual(requests, []);
  assert.equal(mount().draft.value, '');
});

test('Given hostile content, the fallback preview and DOM omit text, URL parts and JSON errors', () => {
  const { get, document, input, submit, requests } = mount({ download: false, protocol: 'https:' });
  const secret = 'synthetic-only-xyz';
  input([
    'TODO <img src="bad">', `https://user:${secret}@example.invalid/?q=${secret}`,
    '```json', `{"private":"${secret}" nope}`, '```',
  ].join('\n'));
  submit();
  assert.equal(document.querySelector('#review-report img'), null);
  assert.equal(document.querySelector('#review-report a'), null);
  for (const format of ['md', 'json']) {
    get('review-' + format).click();
    assert.equal(get('review-copy').hidden, false);
    assert.match(get('review-preview').value, /sign-in details/);
    assert.doesNotMatch(get('review-preview').value, /synthetic-only|private|example\.invalid|<img/);
  }
  assert.deepEqual(requests, []);
});

test('Given formatting faults, blank and oversized drafts, correction restores a usable report', () => {
  const { get, input, submit, draft } = mount();
  for (const text of [' \t\n', 'x'.repeat(100001)]) {
    input(text);
    assert.equal(get('draft-words').textContent, text.trim() ? 'Over character limit' : '0 words');
    submit();
    assert.equal(get('review-error').hidden, false);
    assert.equal(get('review-results').hidden, true);
    assert.equal(draft.value, text);
  }
  input('x'.repeat(100000));
  submit();
  assert.equal(get('review-error').hidden, true);
  assert.equal(get('review-title').textContent, 'No local issues found');
  const broken = reviewRelease('#Title\n-\n[guide]()\nhttps:/bad.invalid\nhttps://bad.invalid:XYZ');
  assert.equal(broken.total, 5);
  assert.ok(broken.findings.every((f) => f.category === 'Formatting'));
  const many = reviewRelease('TODO\n'.repeat(100));
  assert.equal(many.total, 100);
  assert.equal(many.findings.length, 60);
  assert.equal(many.truncated, true);
  assert.match(reviewMarkdown(many), /first 60/);
});

test('Given mixed fences, only tagged JSON is parsed and unclosed fences stay visible', () => {
  const lines = ['```js', 'TODO https://skip.invalid', '```', '~~~JSON', '{"v": 1}', '~~~',
    '```json', '[1,2]', '```'];
  const clean = reviewRelease(lines.join('\r\n'));
  assert.equal(clean.total, 0);
  assert.equal(clean.uniqueLinks, 0);
  assert.equal(clean.jsonBlocks, 2);
  assert.equal(clean.networkChecks, 'not_run');
  lines[7] = '[1,]';
  assert.equal(reviewRelease(lines.join('\n')).findings[0].line, 8);
  assert.match(reviewRelease('~~~json\n~~~').findings[0].action, /empty block/);
  lines.pop();
  assert.match(reviewRelease(lines.join('\n')).findings[0].action, /Close the code fence/);
  lines.push('```');
  lines[7] = '[1]';
  assert.equal(reviewRelease(lines.join('\n')).total, 0);
});

test('Given links with different destinations, only normalized repeated references are flagged', () => {
  const report = reviewRelease([
    '[Guide](https://DOCS.invalid:443/intro_(new))',
    'https://docs.invalid/intro_(new).',
    'https://docs.invalid/intro_(new)?v=2',
    'https://docs.invalid/intro_(new)#faq',
  ].join('\n'));
  assert.equal(report.uniqueLinks, 3);
  assert.equal(report.total, 1);
  assert.equal(report.findings[0].line, 2);
  assert.match(report.findings[0].action, /line 1/);
  assert.match(report.unverified, /DNS/);
});

test('Given unavailable Anna, local review still works. Attaching a mock host never transfers the draft', () => {
  const { document, get, input, submit, requests, draft, window } = mount();
  input('TBD');
  get('connect-anna').click();
  assert.equal(get('connection-error').hidden, false);
  submit();
  assert.equal(get('review-title').textContent, '1 item to review');
  startWorkbench(document, new Proxy({}, { get: () => assert.fail('Unexpected host action') }));
  assert.equal(document.querySelector('.navigation').hidden, false);
  const key = new window.Event('keydown', { cancelable: true });
  key.key = 'ArrowRight';
  get('tab-review').dispatchEvent(key);
  assert.equal(get('panel-bundle').hidden, false);
  assert.equal(get('bundle-content').value, '');
  get('tab-review').click();
  assert.equal(get('panel-review').hidden, false);
  assert.equal(draft.value, 'TBD');
  assert.deepEqual(requests, []);
});
