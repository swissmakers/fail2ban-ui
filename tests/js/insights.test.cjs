'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../pkg/web/static/js/insights-timeline.js'), 'utf8');

function harness() {
  const requests = [];
  const rendered = [];
  const toasts = [];
  const context = vm.createContext({
    RECURRING_IPS_LIMIT: 1000, console: { error() {} }, document: { getElementById: () => null, addEventListener() {} }, window: { addEventListener() {} },
    appPath: url => url, t: (key, fallback) => fallback, showToast: message => toasts.push(message),
    fetch: url => new Promise((resolve, reject) => requests.push({ url, resolve, reject })),
    readJsonResponse: data => data, normalizeInsights: data => data,
    renderInsightsLists: (insights, counts) => rendered.push({ insights, counts })
  });
  vm.runInContext(source, context);
  context.fetchTimelineEvents = () => {};
  context.renderTimelineRangePicker = () => {};
  context.renderTimelineChart = () => {};
  const timeline = vm.runInContext('insightsTimeline', context);
  timeline.active = true;
  const load = (since, until) => {
    timeline.range = { since: new Date(since), until: new Date(until), anchoredToNow: false };
    context.fetchTimelineData();
    return requests.splice(0);
  };
  return { context, timeline, load, rendered, toasts };
}

const lists = requests => requests.filter(request => /insights|stats/.test(request.url));

test('the lists of the insights use both ends of the chosen range', () => {
  const requests = harness().load('2026-12-19T10:00:00Z', '2026-12-20T10:00:00Z');
  assert.deepEqual(requests.map(request => request.url), ['insights', 'stats', 'timeline'].map(name =>
    '/api/events/bans/' + name + '?since=2026-12-19T10%3A00%3A00.000Z&until=2026-12-20T10%3A00%3A00.000Z' + (name === 'insights' ? '&limit=1000' : '')));
});

test('a late answer for the range before does not replace the current lists', async () => {
  const h = harness();
  const first = lists(h.load('2026-12-01T00:00:00Z', '2026-12-08T00:00:00Z'));
  const second = lists(h.load('2026-12-19T00:00:00Z', '2026-12-20T00:00:00Z'));
  second[0].resolve('new');
  second[1].resolve({ counts: { web01: 2 } });
  await new Promise(setImmediate);
  first[0].resolve('old');
  first[1].resolve({ counts: { web01: 9 } });
  await new Promise(setImmediate);
  assert.deepEqual(h.rendered, [{ insights: 'new', counts: { web01: 2 } }]);
});

test('an error is shown only for the range on the screen', async () => {
  const h = harness();
  const first = lists(h.load('2026-12-01T00:00:00Z', '2026-12-08T00:00:00Z'));
  const second = lists(h.load('2026-12-19T00:00:00Z', '2026-12-20T00:00:00Z'));
  first[0].reject(new Error('old'));
  second[0].reject(new Error('new'));
  await new Promise(setImmediate);
  assert.deepEqual(h.toasts, ['new']);
});

test('only bans open in the event list, because an unban has no log lines', () => {
  const h = harness();
  const list = { innerHTML: '' };
  Object.assign(h.context, {
    renderIcon: name => '<svg class="' + name + '"></svg>', renderEventStateLabel: state => state,
    escapeHtml: String, formatDateTime: String, formatNumber: String
  });
  h.context.document.getElementById = id => id === 'timelineEventList' ? list : null;
  h.timeline.events = { items: [{ id: 1, eventType: 'ban', ip: '192.0.2.1' }, { id: 2, eventType: 'unban', ip: '192.0.2.2' }], total: 2, hasMore: false, loading: false, expanded: { 1: true, 2: true } };
  h.context.renderTimelineEventList();
  const [ban, unban] = list.innerHTML.split(/(?=<div><(?:button|div) )/);
  assert.match(ban, /^<div><button [^>]*aria-expanded="true"[\s\S]*id="timelineEventDetail-1"/);
  assert.doesNotMatch(unban, /<button|chevron|timelineEventDetail/);
});
