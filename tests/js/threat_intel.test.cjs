'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const jsDir = path.join(__dirname, '../../pkg/web/static/js');

function harness() {
  const content = { innerHTML: '' };
  const context = vm.createContext({
    console,
    document: { getElementById: id => (id === 'threatIntelContent' ? content : null) },
    t: (key, fallback) => fallback,
    escapeHtml: value => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
    setThreatIntelContentState() {},
    updateTranslations() {},
    formatDateTime: value => value,
    slugifyId: (a, b) => b + '-' + a
  });
  vm.runInContext(fs.readFileSync(path.join(jsDir, 'threat-intel.js'), 'utf8'), context, { filename: 'threat-intel.js' });
  return { context, content };
}

const listed = {
  provider: 'netapi', ip: '192.0.2.1',
  data: {
    value: '192.0.2.1', type: 'ip', listed_now: true, listed_ever: true,
    first_seen: '2026-12-19', last_seen: '2026-12-19 15:54:54 UTC',
    block_reason: 'NetAPI network sensors: service exploit', threat_type: null,
    note: 'Seen in the compromised feed within the last 48 hours.',
    lists: { page: 'https://netapi.com/compromised-ips/', current: 'javascript:alert(1)' },
    source: 'NetAPI Nightwatch compromised IP feed, updated hourly (CC BY 4.0)'
  }
};

test('NetAPI provider renders a listed address as malicious', () => {
  const h = harness();
  h.context.renderThreatIntelData(listed, '192.0.2.1');
  const html = h.content.innerHTML;
  assert.match(html, /Provider: NetAPI/);
  assert.match(html, /Risk: Malicious/);
  assert.match(html, /threat-intel-card-danger/);
  assert.match(html, /NetAPI network sensors: service exploit/);
  assert.match(html, /href="https:\/\/netapi\.com\/compromised-ips\/"/);
  assert.doesNotMatch(html, /javascript:/);
});

test('NetAPI provider renders an address that is not listed without a risk colour', () => {
  const h = harness();
  h.context.renderThreatIntelData({
    provider: 'netapi', ip: '8.8.8.8',
    data: { value: '8.8.8.8', listed_now: false, listed_ever: false, first_seen: null, last_seen: null, block_reason: null, lists: {} }
  }, '8.8.8.8');
  const html = h.content.innerHTML;
  assert.match(html, /Risk: Not listed/);
  assert.doesNotMatch(html, /threat-intel-card-(danger|safe)/);
});

test('NetAPI provider marks an address listed in the past as suspicious', () => {
  const h = harness();
  const data = Object.assign({}, listed.data, { listed_now: false });
  h.context.renderThreatIntelData({ provider: 'netapi', ip: '192.0.2.1', data }, '192.0.2.1');
  assert.match(h.content.innerHTML, /Risk: Suspicious/);
});
