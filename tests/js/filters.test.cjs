'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const DETAILED = [
  'Failregex: 1 total',
  '|-  #) [# of hits] regular expression',
  '|   1) [0] ^User <F-USER>\\S+</F-USER> from <HOST>$',
  '|   2) [1] ^Failed \\S+ for root from <HOST>',
  '|      198.18.7.21  Sun Dec 27 08:14:09 2026',
  '| 103) [0] ^refused connect from <HOST>',
  '`-',
  'Ignoreregex: 0 total',
  '',
  'Date template hits:',
  '|- [# of hits] date format',
  '|  [2] MON Day %k:Minute:Second',
  '|  [0] Epoch',
  '`-',
  'Lines: 2 lines, 0 ignored, 1 matched, 1 missed',
  '|- Missed line(s):',
  '|  [0] a log line that looks like a pattern',
  '`-'
].join('\n');

const MATCHES = [
  'Prefregex: 5 total',
  "|      {'content': 'from 192.0.2.9  Sun Dec 27 08:14:02 2026'}",
  '`-',
  'Failregex: 6 total',
  '|-  #) [# of hits] regular expression',
  '|   1) [3] ^from <HOST>',
  '|      192.0.2.1  Sun Dec 27 08:14:02 2026',
  '|      2001:db8::7  Sun Dec 27 08:14:03 2026',
  '|      192.0.2.1  Sun Dec 27 08:14:09 2026 (multiple regex matched)',
  '|   2) [1] ^(?:from|by) <HOST>',
  '|      192.0.2.1  Sun Dec 27 08:14:09 2026 (multiple regex matched)',
  '|   3) [1] ^<F-MLFFORGET><F-MLFGAINED>Accepted</F-MLFGAINED></F-MLFFORGET> from <HOST>',
  '|      192.0.2.15  Sun Dec 27 08:16:44 2026',
  '|   4) [1] ^<F-NOFAIL>Connection closed</F-NOFAIL> by <HOST>',
  '|      192.0.2.16  Sun Dec 27 08:16:45 2026',
  '`-',
  'Lines: 5 lines, 2 ignored, 3 matched, 0 missed',
  '|- Missed line(s):',
  '|      192.0.2.99  Sun Dec 27 08:14:02 2026',
  '`-'
].join('\n');

function harness(reply) {
  const elements = {}, requests = [];
  const element = id => elements[id] || (elements[id] = {
    id, value: '', innerHTML: '', textContent: '', checked: false, readOnly: true, listeners: {}, removed: false,
    classList: { add() {}, remove() {}, toggle() {} }, scrollIntoView() {}, remove() { this.removed = true; },
    addEventListener(type, fn) { this.listeners[type] = fn; }
  });
  const context = vm.createContext({
    console, translations: {}, currentServerId: 'a', document: { getElementById: element },
    showToast: message => { throw new Error(message); }, showLoading() {}, updateTranslations() {},
    serverHeaders: headers => headers, withServerParam: url => url,
    fetch: async (url, options) => { requests.push(JSON.parse(options.body)); return { ok: true, status: 200, json: async () => reply }; }
  });
  for (const file of ['utils.js', 'filters.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '../../pkg/web/static/js', file), 'utf8'), context);
  const core = fs.readFileSync(path.join(__dirname, '../../pkg/web/static/js/core.js'), 'utf8');
  for (const name of ['escapeHtml', 'formatNumber']) vm.runInContext(core.match(new RegExp('^function ' + name + '\\(value\\) \\{[\\s\\S]*?^\\}', 'm'))[0], context);
  element('filterSelect').value = 'sshd';
  element('logLinesTextarea').value = 'one\ntwo\n';
  return { context, element, requests, run: async () => { context.testSelectedFilter(); await new Promise(resolve => setTimeout(resolve, 5)); return element('testResults').innerHTML; } };
}

test('hiding patterns without a match keeps matches and copied log lines', () => {
  const result = harness().context.hideUnmatchedPatterns(DETAILED);
  assert.equal(result.hidden, 3);
  assert.doesNotMatch(result.text, /refused connect|Epoch|from <HOST>\$/);
  assert.match(result.text, /2\) \[1\] \^Failed/);
  assert.match(result.text, /198\.18\.7\.21 {2}Sun Dec 27/);
  assert.match(result.text, /\[0\] a log line that looks like a pattern/);
});

test('output in an unknown format is shown completely', () => {
  const result = harness().context.hideUnmatchedPatterns('ERROR: No failure-id group\n0 hits: ^User');
  assert.deepEqual([result.text, result.hidden], ['ERROR: No failure-id group\n0 hits: ^User', 0]);
});

test('the switch asks for every match and "Show all" brings the hidden patterns back', async () => {
  const h = harness({ output: DETAILED, filterPath: '/etc/fail2ban/filter.d/sshd.conf', verbose: true });
  h.element('filterShowMatches').checked = true;
  const html = await h.run();
  assert.equal(h.requests[0].verbose, true);
  assert.match(html, /3 patterns without a hit are hidden\./);
  assert.doesNotMatch(html, /refused connect|Update the agent/);
  h.element('showAllPatternsBtn').listeners.click();
  const all = h.element('testResultsOutput').innerHTML;
  assert.match(all, /refused connect/);
  assert.match(all, />198\.18\.7\.21 {2}Sun Dec 27 08:14:09 2026<\/span>/);
  assert.equal(all.split('\n').length, DETAILED.split('\n').length);
  assert.equal(h.element('hiddenPatternsNote').removed, true);
});

test('with the switch off the result stays as before', async () => {
  const h = harness({ output: 'Lines: 2 lines', filterPath: '', verbose: false });
  const html = await h.run();
  assert.equal(h.requests[0].verbose, false);
  assert.doesNotMatch(html, /hidden|Update the agent/);
});

test('an agent that ignores the switch leads to a clear message', async () => {
  const h = harness({ output: 'Lines: 2 lines', filterPath: '' });
  h.element('filterShowMatches').checked = true;
  const html = await h.run();
  assert.match(html, /Update the agent to see IP and time of every match\./);
  assert.match(html, /Lines: 2 lines/);
});

test('only IPs that count as a failure are highlighted', () => {
  const html = harness().context.highlightMatchedIps(MATCHES);
  const marked = [...html.matchAll(/text-yellow-300">(\S+)/g)].map(match => match[1]);
  assert.deepEqual(marked, ['192.0.2.1', '2001:db8::7', '192.0.2.1', '192.0.2.1']);
  assert.match(html, /^\| {6}192\.0\.2\.15 {2}Sun Dec 27 08:16:44 2026$/m);
  assert.match(html, /&lt;F-NOFAIL&gt;/);
});

test('a log line that several patterns match counts once in the list of IPs', () => {
  assert.equal(JSON.stringify(harness().context.countMatchedIps(MATCHES)), '[["192.0.2.1",2],["2001:db8::7",1]]');
});

test('the list of matched IPs shows ten IPs and the number of the others', () => {
  const lines = Array.from({ length: 13 }, (_, i) => '|      192.0.2.' + (i + 1) + '  Sun Dec 27 08:14:02 2026');
  const context = harness().context;
  const html = context.renderMatchedIps(['Failregex: 13 total', '|   1) [13] ^<HOST>', ...lines, '`-'].join('\n'));
  assert.equal(html.match(/&nbsp;\(1\)/g).length, 10);
  assert.match(html, /and 3 more/);
  assert.equal(context.renderMatchedIps('Failregex: 0 total\n`-'), '');
});

test('text from the log cannot add HTML to the results', () => {
  const context = harness().context;
  const output = 'Failregex: 1 total\n|   1) [1] ^<F-ID>.+</F-ID>\n|      <img src=x onerror=alert(1)>  Sun Dec 27 08:14:02 2026\n`-';
  for (const html of [context.highlightMatchedIps(output), context.renderMatchedIps(output)]) {
    assert.match(html, /&lt;img src=x/);
    assert.doesNotMatch(html, /<img/);
  }
});
