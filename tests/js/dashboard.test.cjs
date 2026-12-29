'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const jsDir = path.join(__dirname, '../../pkg/web/static/js');
function harness() {
  const requests = [], timers = [];
  let renders = 0;
  const context = vm.createContext({
    console, Date,
    setTimeout: (fn, delay) => { timers.push({ fn, delay }); return timers.length; }, clearTimeout() {},
    appPath: url => url, document: { getElementById: () => null },
    fetch: url => new Promise((resolve, reject) => requests.push({ url, reject, resolve: data => resolve({ ok: true, status: 200, json: async () => data }) })),
    escapeHtml: value => String(value), formatDateTime: value => value
  });
  for (const file of ['globals.js', 'utils.js', 'dashboard.js']) vm.runInContext(fs.readFileSync(path.join(jsDir, file), 'utf8'), context, { filename: file });
  context.scheduleRender = () => { renders++; };
  context.currentServerId = 'a';
  return { context, requests, timers, renders: () => renders };
}
const snapshot = (serverId, extra = {}) => ({ serverId, available: true, stale: false, observedAt: '2026-10-06T10:00:00Z', jails: [{ jailName: 'sshd', totalBanned: 123 }], ...extra });

test('multiple refresh triggers share one request for each server', async () => {
  const h = harness();
  const a = h.context.fetchSummaryData();
  const b = h.context.fetchSummaryData();
  assert.equal(a, b);
  assert.equal(h.requests.length, 1);
  h.requests[0].resolve(snapshot('a'));
  await a;
  assert.equal(h.context.latestSummary.jails[0].totalBanned, 123);
});

test('a slow previous server never overwrites the newly selected server', async () => {
  const h = harness();
  const a = h.context.fetchSummaryData();
  h.context.currentServerId = 'b';
  const b = h.context.fetchSummaryData();
  h.requests[1].resolve(snapshot('b', { jails: [{ jailName: 'httpd', totalBanned: 7 }] }));
  await b;
  h.requests[0].resolve(snapshot('a'));
  await a;
  assert.equal(h.context.latestSummary.serverId, 'b');
  assert.equal(h.context.latestSummary.jails[0].totalBanned, 7);
  assert.equal(h.context.summariesByServer.a.jails[0].totalBanned, 123);
});

test('a failed refresh preserves counts and explains the connection problem', async () => {
  const h = harness();
  let pending = h.context.fetchSummaryData();
  h.requests[0].resolve(snapshot('a'));
  await pending;
  pending = h.context.fetchSummaryData();
  h.requests[1].reject(new Error('SSH unavailable'));
  await pending;
  assert.equal(h.context.latestSummary.jails[0].totalBanned, 123);
  assert.equal(h.context.latestSummary.stale, true);
  assert.equal(h.context.latestSummary.observedAt, '2026-10-06T10:00:00Z');
  assert.match(h.context.renderSummaryStatus(h.context.latestSummary), /Server not responding\. Showing the last received data\./);
  assert.doesNotMatch(h.context.renderSummaryStatus(h.context.latestSummary), /snapshot|Last confirmed|Awaiting|SSH unavailable/);
});

test('normal updates and running changes do not add dashboard status banners', () => {
  const h = harness();
  for (const extra of [
    {},
    { stale: true, refreshing: true, staleReason: 'refresh_pending' },
    { stale: true, refreshing: false, staleReason: 'operation_in_progress' },
    { stale: true, staleReason: 'operation_in_progress', refreshError: 'A daemon query timed out' }
  ]) {
    assert.equal(h.context.renderSummaryStatus(snapshot('a', extra)), '');
  }
});

test('no initial snapshot stays unavailable, not an invented zero or empty jail list', async () => {
  const h = harness();
  const pending = h.context.fetchSummaryData();
  h.requests[0].resolve({ serverId: 'a', available: false, stale: true, refreshing: true, staleReason: 'initializing', jails: null });
  await pending;
  assert.equal(h.context.latestSummary.available, false);
  assert.equal(h.context.latestSummary.jails, null);
  assert.equal(h.context.renderSummaryStatus(h.context.latestSummary), '');
  assert.equal(h.context.summaryStatusFailed(h.context.latestSummary), false);
  assert.equal(h.timers.at(-1).delay, 3000);
});

test('a failed initial read is distinguishable from normal loading without duplicate banners', () => {
  const h = harness();
  const unavailable = { serverId: 'a', available: false, stale: true, staleReason: 'refresh_failed', jails: null };
  assert.equal(h.context.summaryStatusFailed(unavailable), true);
  assert.equal(h.context.renderSummaryStatus(unavailable), '');
});

test('a temporary unavailable response retains an earlier confirmed snapshot', async () => {
  const h = harness();
  let pending = h.context.fetchSummaryData();
  h.requests[0].resolve(snapshot('a'));
  await pending;
  pending = h.context.fetchSummaryData();
  h.requests[1].resolve({ serverId: 'a', available: false, stale: true, refreshing: true, jails: null });
  await pending;
  assert.equal(h.context.latestSummary.available, true);
  assert.equal(h.context.latestSummary.jails[0].totalBanned, 123);
  assert.equal(h.context.latestSummary.stale, true);
});

test('a newly confirmed snapshot invalidates expanded IP pages after missed callbacks', async () => {
  const h = harness();
  h.context.latestSummary = snapshot('a');
  h.context.jailBannedState = { sshd: { ips: ['192.0.2.1'] } };
  const pending = h.context.fetchSummaryData();
  h.requests[0].resolve(snapshot('a', { observedAt: '2026-10-06T10:10:00Z', jails: [] }));
  await pending;
  assert.deepEqual(Object.keys(h.context.jailBannedState), []);
});

test('every banned IP is one line with its own Unban', () => {
  const h = harness();
  h.context.isThreatIntelEnabled = () => false;
  const ips = ['192.0.2.1', '255.255.255.255', '2001:db8:85a3:8d3:1319:8a2e:370:7348'];
  h.context.jailBannedState = { sshd: { ips, total: 5, hasMore: true, loading: false, loadedQuery: '', error: null, lastErrorAt: 0 } };
  const html = h.context.renderBannedIPs('sshd');
  const lines = html.split('<div class="banned-ip-item').slice(1);
  assert.equal(lines.length, ips.length);
  lines.forEach((line, i) => {
    assert.ok(line.includes('data-ip="' + ips[i] + '"'));
    assert.ok(line.includes("unbanIP('sshd', '" + ips[i] + "')"));
    assert.ok(line.includes('aria-label="Unban ' + ips[i] + '"'), 'a screen reader hears which IP the button unbans');
  });
  assert.match(html, /Show 2 more/);
  h.context.jailBannedState.sshd = { ips: [], total: 0, hasMore: false, loading: false, loadedQuery: '', error: 'Timeout', lastErrorAt: 1 };
  assert.match(h.context.renderBannedIPs('sshd'), /Timeout/);
});

test('"Show more" loads exactly as many IPs as its label says', async () => {
  for (const [total, count] of [[6, 1], [13, 8], [55, 50], [180, 50]]) {
    const h = harness();
    h.context.withServerParam = url => url;
    h.context.isThreatIntelEnabled = () => false;
    h.context.renderJailBannedCell = () => {};
    const ips = Array.from({ length: total }, (_, i) => '198.51.100.' + i);
    h.context.jailBannedState = { sshd: { ips: ips.slice(0, 5), total, hasMore: true, loading: false, loadedQuery: '', error: null, lastErrorAt: 0 } };
    assert.match(h.context.renderBannedIPs('sshd'), new RegExp('Show ' + count + ' more'));
    h.context.loadMoreJailBannedIPs('sshd');
    const { url, resolve } = h.requests.at(-1);
    assert.match(url, new RegExp('limit=' + count + '&offset=5$'));
    resolve({ bannedIPs: ips.slice(5, 5 + count), total, hasMore: total > 5 + count });
    await new Promise(done => setImmediate(done));
    const html = h.context.renderBannedIPs('sshd');
    assert.equal(html.split('data-ip="').length - 1, 5 + count);
    if (total > 55) assert.match(html, /Show 50 more/);
    else assert.doesNotMatch(html, /Show \d+ more/);
  }
});

test('the server accepts pages as long as the longest list the dashboard asks for', () => {
  const handler = fs.readFileSync(path.join(__dirname, '../../pkg/web/handlers_bans.go'), 'utf8');
  const limit = handler.slice(handler.indexOf('func ListJailBannedIPsHandler')).match(/maxLimit\s*=\s*(\d+)/)[1];
  assert.equal(harness().context.JAIL_BANNED_MAX_LIMIT, Number(limit));
});

test('an opened list stays open and as long as it is after an unban', async () => {
  const h = harness();
  h.context.withServerParam = url => url;
  h.context.isThreatIntelEnabled = () => false;
  h.context.renderJailBannedCell = h.context.applyJailRowVisibility = () => {};
  const ips = Array.from({ length: 13 }, (_, i) => '198.51.100.' + i), left = ips.filter(ip => ip !== '198.51.100.8');
  const list = n => ({ ips: ips.slice(0, n), total: 13, hasMore: n < 13, loading: false, loadedQuery: '', error: null, lastErrorAt: 0 });
  const next = snapshot('a', { observedAt: '2026-10-06T10:10:00Z', jails: ['sshd', 'httpd'].map(jailName => ({ jailName, totalBanned: 12, bannedIPs: left.slice(0, 5) })) });
  h.context.latestSummary = snapshot('a');
  h.context.jailBannedState = { sshd: list(13), httpd: list(5) };
  const pending = h.context.fetchSummaryData();
  h.requests[0].resolve(next);
  await pending;
  h.context.normalizeJailBannedState(next);
  assert.equal(h.context.jailBannedState.sshd.ips.length, 13, 'the old list stays until the new one is there');
  assert.equal(h.context.jailBannedState.httpd.total, 12, 'a closed list takes the first page of the summary');
  h.context.loadInitialJailBannedPages(next);
  assert.equal(h.requests.length, 2, 'only the opened list is loaded again');
  assert.match(h.requests[1].url, /sshd\/banned\?limit=13&offset=0$/);

  h.requests[1].resolve({ bannedIPs: ips, total: 13, hasMore: false, observedAt: '2026-10-06T10:00:00Z' });
  await new Promise(done => setImmediate(done));
  h.context.loadInitialJailBannedPages(next);
  assert.equal(h.requests.length, 3, 'an answer from before the unban is loaded again');
  h.requests[2].resolve({ bannedIPs: left, total: 12, hasMore: false, observedAt: next.observedAt });
  await new Promise(done => setImmediate(done));
  assert.deepEqual([...h.context.jailBannedState.sshd.ips], left);
  h.context.loadInitialJailBannedPages(next);
  assert.equal(h.requests.length, 3);

  h.context.bannedIPsFilterText = '198';
  h.context.fetchJailBannedIPs('sshd');
  assert.match(h.requests[3].url, /limit=5&offset=0&q=198$/, 'a new search starts with the first page');
});

test('new server data keeps the hits of a search on the screen until the new ones arrive', async () => {
  const h = harness();
  h.context.withServerParam = url => url;
  const hit = { ips: ['192.0.2.1'], total: 1, hasMore: false, loading: false, loadedQuery: '192.0.2.1', error: null, lastErrorAt: 0 };
  h.context.latestSummary = snapshot('a');
  h.context.bannedIPsFilterText = '192.0.2.1';
  h.context.jailBannedState = { sshd: hit };
  const pending = h.context.fetchSummaryData();
  h.requests[0].resolve(snapshot('a', { observedAt: '2026-10-06T10:10:00Z' }));
  await pending;
  assert.deepEqual(h.context.jailBannedState.sshd.ips, ['192.0.2.1']);
  assert.equal(h.context.jailBannedState.sshd.outdated, true);

  const refresh = h.context.fetchJailBannedIPs('sshd', { append: false, skipCellRender: true });
  assert.match(h.context.renderBannedIPs('sshd'), /192\.0\.2\.1/, 'no loading text while the new hits are on their way');
  h.requests[h.requests.length - 1].resolve({ bannedIPs: [], total: 0, hasMore: false });
  await refresh;
  assert.deepEqual(h.context.jailBannedState.sshd.ips, []);
  assert.equal(h.context.jailBannedState.sshd.outdated, false);
});

// One table with two jails: records every change of a cell and of the loading state.
function searchHarness() {
  const h = harness();
  const cells = {}, drawn = [];
  const element = () => ({ style: {}, classList: { toggle() {} }, setAttribute() {}, set innerHTML(html) { this.html = html; }, get innerHTML() { return this.html; } });
  const body = { classes: new Set(), classList: { toggle(name, on) { body.classes[on ? 'add' : 'delete'](name); } }, setAttribute() {} };
  h.context.withServerParam = url => url;
  h.context.isThreatIntelEnabled = () => false;
  h.context.updateTranslations = () => {};
  h.context.document.getElementById = id => id === 'jailsTableBody' ? body : (/^(banned-cell|jail-row)/.test(id) ? (cells[id] ||= element()) : null);
  const state = ip => ({ ips: [ip], total: 1, hasMore: false, loading: false, loadedQuery: '', error: null, lastErrorAt: 0 });
  h.context.jailBannedState = { sshd: state('192.0.2.1'), httpd: state('198.51.100.7') };
  const draw = h.context.renderJailBannedCell;
  h.context.renderJailBannedCell = jail => { drawn.push(jail); draw(jail); };
  const type = text => { h.context.updateBannedIPsSearch(text); return h.context.runBannedIPsSearch(); };
  const row = jail => cells[h.context.slugifyId(jail, 'jail-row')], cell = jail => cells[h.context.slugifyId(jail, 'banned-cell')];
  return { ...h, drawn, body, type, row, cell, dim: () => h.timers.filter(timer => timer.delay === h.context.SEARCH_DIM_MS).at(-1).fn() };
}

test('a search keeps the old list until every jail has answered, then changes all rows at once', async () => {
  const h = searchHarness();
  const search = h.type('192');
  assert.equal(h.requests.length, 2);
  h.requests[0].resolve({ bannedIPs: ['192.0.2.1'], total: 1, hasMore: false });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(h.drawn, [], 'nothing is drawn while one jail is missing');
  assert.equal(h.body.classes.size, 0, 'a fast answer does not dim the list');
  h.requests[1].resolve({ bannedIPs: [], total: 0, hasMore: false });
  await search;
  assert.deepEqual(h.drawn, ['sshd', 'httpd']);
  assert.match(h.cell('sshd').innerHTML, /data-ip="192\.0\.2\.1"/);
  assert.equal(h.row('sshd').style.display, '');
  assert.equal(h.row('httpd').style.display, 'none');
});

test('a slow search dims the list until the result is there', async () => {
  const h = searchHarness();
  const search = h.type('192');
  h.dim();
  assert.ok(h.body.classes.has('opacity-60'));
  h.requests.forEach(request => request.resolve({ bannedIPs: ['192.0.2.1'], total: 1, hasMore: false }));
  await search;
  assert.equal(h.body.classes.size, 0);
});

test('the answer of an older search never replaces the list', async () => {
  const h = searchHarness();
  const page = h.context.fetchJailBannedIPs('sshd', { append: false });
  const first = h.type('19');
  const second = h.type('192.0.2.9');
  h.requests.slice(3).forEach(request => request.resolve({ bannedIPs: ['192.0.2.9'], total: 1, hasMore: false }));
  await second;
  h.requests.slice(0, 3).forEach(request => request.resolve({ bannedIPs: ['203.0.113.5'], total: 1, hasMore: false }));
  await Promise.all([page, first]);
  assert.deepEqual([...h.context.jailBannedState.sshd.ips], ['192.0.2.9']);
  assert.doesNotMatch(h.cell('sshd').innerHTML, /203\.0\.113\.5/);
});

test('a failed search shows the error in the row and no hits of the search before', async () => {
  const h = searchHarness();
  const search = h.type('192');
  h.requests[0].reject(new Error('Timeout'));
  h.requests[1].resolve({ bannedIPs: [], total: 0, hasMore: false });
  await search;
  assert.equal(h.row('sshd').style.display, '');
  assert.match(h.cell('sshd').innerHTML, /Timeout/);
  assert.doesNotMatch(h.cell('sshd').innerHTML, /192\.0\.2\.1/);
});

test('a search in the event history keeps the events until the newest answer is there', async () => {
  const h = harness();
  const drawn = [];
  h.context.renderLogOverviewSection = () => drawn.push([h.context.banEventsLoading, h.context.latestBanEvents.map(event => event.ip).join()]);
  h.context.latestBanEvents = [{ ip: '192.0.2.1' }];
  const first = h.context.refetchBanEvents(), second = h.context.refetchBanEvents();
  assert.deepEqual(drawn, [], 'a fast answer changes nothing before it arrives');
  h.requests[1].resolve({ events: [{ ip: '192.0.2.2' }], total: 1 });
  await second;
  h.requests[0].resolve({ events: [{ ip: '192.0.2.3' }], total: 1 });
  await first;
  assert.deepEqual(drawn, [[false, '192.0.2.2']]);
  const slow = h.context.refetchBanEvents();
  h.timers.filter(timer => timer.delay === h.context.SEARCH_DIM_MS).at(-1).fn();
  assert.deepEqual(drawn.at(-1), [true, '192.0.2.2'], 'a slow answer dims the events');
  h.requests[2].resolve({ events: [], total: 0 });
  await slow;
  assert.deepEqual(drawn.at(-1), [false, '']);
});

test('new server data refreshes an open jail manager without repeated requests for unchanged data', () => {
  const h = harness();
  const refreshes = [];
  let hidden = false;
  h.context.document.getElementById = id => id === 'manageJailsModal'
    ? { classList: { contains: () => hidden } } : null;
  h.context.openManageJailsModal = options => refreshes.push(options);
  h.context.latestSummary = { serverId: 'a', available: false, staleReason: 'initializing', jails: null };
  h.context.summariesByServer.a = snapshot('a');
  h.context.applySelectedSummary('a');
  assert.equal(refreshes.length, 1);
  assert.equal(refreshes[0].silent, true);
  h.context.applySelectedSummary('a');
  assert.equal(refreshes.length, 1, 'unchanged summary must not trigger another jail read');
  h.context.summariesByServer.b = snapshot('b');
  h.context.applySelectedSummary('b');
  assert.equal(refreshes.length, 1, 'another server cannot replace the visible jail list');
  hidden = true;
  h.context.summariesByServer.a = snapshot('a', { observedAt: '2026-10-06T10:10:00Z' });
  h.context.applySelectedSummary('a');
  assert.equal(refreshes.length, 1, 'a closed manager needs no background jail read');
});

test('stored event statistics render while the runtime snapshot request is still pending', async () => {
  const h = harness();
  h.context.serversCache = [{ id: 'a', enabled: true }];
  h.context.fetchBanStatisticsData = async () => { h.context.latestBanStats = { a: 10 }; };
  h.context.fetchBanInsightsData = async () => {};
  h.context.fetchBanEventCountries = async () => {};
  let rendered = false;
  h.context.renderDashboard = () => { rendered = true; };
  h.context.refreshDashboardData();
  await new Promise(setImmediate);
  assert.equal(rendered, true);
  assert.equal(h.requests.length, 1);
  h.requests[0].resolve(snapshot('a'));
  await new Promise(setImmediate);
});

test('the recurring card shows the full number, not the length of the list', async () => {
  const h = harness();
  h.context.withServerParam = url => url + '&serverId=a';
  const loaded = h.context.fetchBanInsightsData();
  assert.equal(h.requests.length, 2);
  for (const request of h.requests) assert.match(request.url, /[?&]limit=1000&/);
  h.requests[0].resolve({ recurring: [{ ip: '192.0.2.1' }], recurringTotal: 1500 });
  h.requests[1].resolve({ recurring: null, recurringTotal: 0 });
  await loaded;
  assert.equal(h.context.recurringIPsLastWeekCount(), 0);
  h.context.latestServerInsights = null;
  assert.equal(h.context.recurringIPsLastWeekCount(), 1500);
});
