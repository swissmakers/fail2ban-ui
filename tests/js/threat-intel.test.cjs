'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const js = path.join(__dirname, '../../pkg/web/static/js');
const css = fs.readFileSync(path.join(__dirname, '../../pkg/web/static/fail2ban-ui.css'), 'utf8');

const context = vm.createContext({ translations: {}, document: { addEventListener() {} }, window: {} });
for (const file of ['core.js', 'utils.js', 'threat-intel.js']) vm.runInContext(fs.readFileSync(path.join(js, file), 'utf8'), context, { filename: file });
context.t = (key, fallback) => fallback;

const verdict = html => html.match(/^<div class="threat-verdict (threat-verdict-\w+)"><div class="threat-verdict-head"><strong>([^<]*)</).slice(1);

test('the verdict has the colour of its risk: red, yellow or green', () => {
  const abuse = score => verdict(context.renderAbuseIPDBThreatIntel({ data: { abuseConfidenceScore: score } }, '192.0.2.1'));
  assert.deepEqual(abuse(75), ['threat-verdict-red', 'Malicious']);
  assert.deepEqual(abuse(25), ['threat-verdict-yellow', 'Suspicious']);
  assert.deepEqual(abuse(24), ['threat-verdict-green', 'Low risk']);
  const otx = count => verdict(context.renderAlienVaultThreatIntel({ pulse_info: { count } }, '192.0.2.1'));
  assert.deepEqual([otx(5)[0], otx(1)[0], otx(0)[0]], ['threat-verdict-red', 'threat-verdict-yellow', 'threat-verdict-green']);
  for (const colour of ['red', 'yellow', 'green']) assert.ok(css.includes('.threat-verdict-' + colour + ' {'));
});
