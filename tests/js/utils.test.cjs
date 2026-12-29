'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const filename = path.join(__dirname, '../../pkg/web/static/js/utils.js');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(filename, 'utf8'), context, { filename });
const isSuspiciousLogLine = context.isSuspiciousLogLine;
const ip = '192.0.2.1';

const cases = [
  ['JSON status', '{"ip":"192.0.2.1","status":400}', true],
  ['JSON code', '{"ip":"192.0.2.1","code":401}', true],
  ['JSON statusCode', '{"ip":"192.0.2.1","statusCode":503}', true],
  ['JSON key case and whitespace', '{"ip":"192.0.2.1","STATUSCODE" : 503}', true],
  ['JSON quoted status remains unsupported', '{"ip":"192.0.2.1","status":"400"}', false],
  ['JSON success', '{"ip":"192.0.2.1","status":200}', false],
  ['JSON redirect remains highlighted', '{"ip":"192.0.2.1","status":302}', true],
  ['combined log error', '192.0.2.1 - - [29/Sep/2026:12:00:00 +0200] "GET / HTTP/1.1" 503 17', true],
  ['combined log success', '192.0.2.1 - - [29/Sep/2026:12:00:00 +0200] "GET / HTTP/1.1" 200 17', false],
  ['text fallback error', '192.0.2.1 503 17', true],
  ['text fallback success', '192.0.2.1 200 17', false],
  ['numeric prefix must not hide combined log error', '192.0.2.1 200 42 "GET / HTTP/1.1" 503 17', true],
  ['numeric prefix must not flag combined log success', '192.0.2.1 503 42 "GET / HTTP/1.1" 200 17', false],
  ['message numbers must not hide JSON error', '{"ip":"192.0.2.1","message":"received 200 123 bytes","status":503}', true],
  ['message numbers must not flag JSON success', '{"ip":"192.0.2.1","message":"received 503 123 bytes","status":200}', false],
  ['ordinary SSH log without a status', 'sshd: Accepted publickey for admin from 192.0.2.1 port 12345 ssh2', false],
  ['attack indicator still flags a successful request', '192.0.2.1 "GET /etc/passwd HTTP/1.1" 200 17', true],
  ['empty log', '', false]
];

for (const [name, line, expected] of cases) {
  test(name, () => {
    assert.equal(isSuspiciousLogLine(line, ip), expected);
  });
}

test('only highlights the selected IP when one is supplied', () => {
  const line = '{"ip":"192.0.2.2","message":"received 200 123 bytes","status":503}';
  assert.equal(isSuspiciousLogLine(line, ip), false);
  assert.equal(isSuspiciousLogLine(line, ''), true);
});

const translated = vm.createContext({
  translations: {
    'jails.errors.already_exists': 'A jail with this name already exists.',
    'jails.toast.create_success': 'Jail created',
    'servers.toast.restart_failed': 'Failed to restart Fail2ban',
    'common.http_error': 'HTTP {status}',
    'common.unknown_error': 'Something went wrong'
  }
});
vm.runInContext(fs.readFileSync(filename, 'utf8'), translated, { filename });

const apiMessageCases = [
  ['messageKey wins over text', { messageKey: 'jails.errors.already_exists', error: 'jail sshd exists' }, 'A jail with this name already exists.'],
  ['untranslated messageKey falls back to the error text', { messageKey: 'missing.key', error: 'raw error' }, 'raw error'],
  ['untranslated messageKey without text uses the fallback', { messageKey: 'missing.key' }, 'Jail created'],
  ['error text', { error: 'boom' }, 'boom'],
  ['message text', { message: 'Created sshd' }, 'Created sshd'],
  ['no data', null, 'Jail created'],
  ['empty object', {}, 'Jail created']
];

for (const [name, data, expected] of apiMessageCases) {
  test('apiMessage: ' + name, () => {
    assert.equal(translated.apiMessage(data, 'jails.toast.create_success', 'Jail created successfully'), expected);
  });
}

const formatApiErrorCases = [
  ['fallback key plus detail', { error: 'exit 1' }, 'Failed to restart Fail2ban: exit 1'],
  ['messageKey plus detail', { messageKey: 'jails.errors.already_exists', error: 'dup' }, 'A jail with this name already exists.: dup'],
  ['detail equal to the short message', { error: 'Failed to restart Fail2ban' }, 'Failed to restart Fail2ban'],
  ['no detail', {}, 'Failed to restart Fail2ban']
];

for (const [name, data, expected] of formatApiErrorCases) {
  test('formatApiError: ' + name, () => {
    assert.equal(translated.formatApiError(data, 'servers.toast.restart_failed', 'Failed'), expected);
  });
}

test('formatApiError: nothing to show uses the translated unknown error', () => {
  assert.equal(translated.formatApiError(null, '', ''), 'Something went wrong');
});

test('SSH host-key diagnostics are recognized without masking other connection failures', () => {
  for (const message of [
    'remote fail2ban ping error: ssh host key for localhost has changed (presented SHA256:new)',
    '@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @',
    'WARNING: POSSIBLE DNS SPOOFING DETECTED!',
    'ssh host key verification failed for localhost',
    'remote host key SHA256:new does not match the approved fingerprint SHA256:old'
  ]) assert.equal(context.isSSHHostKeyError(message), true, message);
  for (const message of [null, '', 'Permission denied (publickey)', 'ssh: connect to host localhost port 2222: Connection refused', 'fail2ban ping timed out']) {
    assert.equal(context.isSSHHostKeyError(message), false, message);
  }
});

function fakeResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => {
      if (body instanceof Error) throw body;
      return body;
    }
  };
}

test('readJsonResponse: 2xx resolves with the body', async () => {
  assert.deepEqual(await translated.readJsonResponse(fakeResponse(200, { jails: [] })), { jails: [] });
});

test('readJsonResponse: 2xx without JSON resolves with null', async () => {
  assert.equal(await translated.readJsonResponse(fakeResponse(204, new SyntaxError('Unexpected end of JSON input'))), null);
});

test('readJsonResponse: 409 rejects with the translated messageKey', async () => {
  const body = { error: 'jail sshd already exists', messageKey: 'jails.errors.already_exists' };
  await assert.rejects(translated.readJsonResponse(fakeResponse(409, body)), (err) => {
    assert.equal(err.message, 'A jail with this name already exists.');
    assert.equal(err.status, 409);
    assert.deepEqual(err.data, body);
    return true;
  });
});

test('readJsonResponse: 500 rejects with the server error text', async () => {
  await assert.rejects(translated.readJsonResponse(fakeResponse(500, { error: 'SSH connection refused' })), (err) => {
    assert.equal(err.message, 'SSH connection refused');
    assert.equal(err.status, 500);
    return true;
  });
});

test('readJsonResponse: non-JSON 502 rejects with the status', async () => {
  await assert.rejects(translated.readJsonResponse(fakeResponse(502, new SyntaxError('Unexpected token <'))), (err) => {
    assert.equal(err.message, 'HTTP 502');
    assert.equal(err.data, null);
    return true;
  });
});

const display = vm.createContext({ translations: { 'logs.badge.recurring': 'Wiederkehrend' } });
for (const name of ['core.js', 'utils.js']) {
  const file = path.join(__dirname, '../../pkg/web/static/js', name);
  vm.runInContext(fs.readFileSync(file, 'utf8'), display, { filename: file });
}

test('serverDisplayName shows the name, and the ID only for a removed server', () => {
  const servers = [{ id: 'srv-70c1a10117e68021', name: 'web01.example.com' }, { id: 'local', name: '' }];
  assert.equal(display.serverDisplayName('srv-70c1a10117e68021', servers), 'web01.example.com');
  assert.equal(display.serverDisplayName('local', servers), 'local', 'a server without a name falls back to its ID');
  assert.equal(display.serverDisplayName('srv-gone', servers), 'srv-gone');
  assert.equal(display.serverDisplayName('', servers), '');
  assert.equal(display.serverDisplayName(undefined, null), '');
});

test('renderEventStateLabel uses one tint per state and translated, escaped text', () => {
  assert.equal(display.renderEventStateLabel('banned'), '<span class="event-state-label bg-red-100 text-red-800">Banned</span>');
  assert.equal(display.renderEventStateLabel('unbanned'), '<span class="event-state-label bg-green-100 text-green-800">Unbanned</span>');
  assert.equal(display.renderEventStateLabel('recurring'), '<span class="event-state-label bg-yellow-100 text-yellow-800">Wiederkehrend</span>');
  assert.equal(display.renderEventStateLabel('recurring', '3×'), '<span class="event-state-label bg-yellow-100 text-yellow-800">3×</span>');
  assert.match(display.renderEventStateLabel('toString', '<b>'), /bg-red-100 text-red-800">&lt;b&gt;</);
});

test('suspicious log lines are highlighted and the text of the log stays the same', () => {
  const logs = ['192.0.2.1 "GET / HTTP/1.1" 200 17', '192.0.2.1 "GET /<b>.env HTTP/1.1" 404 153', '192.0.2.1 "GET /admin HTTP/1.1" 403 153', ''].join('\n');
  const result = display.buildHighlightedLogsHtml(logs, '192.0.2.1');
  assert.equal(result.highlighted, true);
  const lines = result.html.split('\n');
  assert.equal(lines.length, 4, 'every log line stays on its own line');
  assert.doesNotMatch(lines[0], /<span/);
  assert.equal(lines[1], display.highlightLogText('192.0.2.1 "GET /<b>.env HTTP/1.1" 404 153'));
  assert.match(lines[1], /^<span class="font-semibold text-yellow-300">.*&lt;b&gt;/);
  assert.match(lines[2], /^<span/);
  assert.equal(display.buildHighlightedLogsHtml('Accepted publickey from 192.0.2.1', '192.0.2.1').highlighted, false);
});

test('renderIcon references one sprite symbol and hides it from assistive technology', () => {
  assert.equal(display.renderIcon('x'), '<svg class="icon" aria-hidden="true" focusable="false"><use href="#icon-x"></use></svg>');
  assert.equal(display.renderIcon('menu', 'icon-lg text-white'), '<svg class="icon icon-lg text-white" aria-hidden="true" focusable="false"><use href="#icon-menu"></use></svg>');
});

test('every icon used by the UI exists in the sprite, and the sprite has no unused symbols', () => {
  const template = fs.readFileSync(path.join(__dirname, '../../pkg/web/templates/index.html'), 'utf8');
  const jsDir = path.join(__dirname, '../../pkg/web/static/js');
  const scripts = fs.readdirSync(jsDir).filter(n => n.endsWith('.js')).map(n => fs.readFileSync(path.join(jsDir, n), 'utf8')).join('\n');
  const symbols = [...template.matchAll(/<symbol id="icon-([a-z-]+)"/g)].map(m => m[1]);
  const used = new Set([
    ...[...template.matchAll(/<use href="#icon-([a-z-]+)"/g)].map(m => m[1]),
    ...[...scripts.matchAll(/renderIcon\(\s*'([a-z-]+)'/g)].map(m => m[1]),
    ...[...scripts.matchAll(/'([a-z-]+)' : '([a-z-]+)'/g)].flatMap(m => [m[1], m[2]]).filter(n => symbols.includes(n))
  ]);
  assert.equal(new Set(symbols).size, symbols.length, 'duplicate symbol ids');
  assert.deepEqual([...used].filter(n => !symbols.includes(n)).sort(), []);
  assert.deepEqual(symbols.filter(n => !used.has(n)).sort(), []);
});

test('renderEmptyState renders a heading line, one sentence and one action', () => {
  const html = display.renderEmptyState({
    title: 'No server enabled', titleKey: 'dashboard.no_enabled_servers_title',
    body: 'Enable a server.', action: { label: 'Manage servers', labelKey: 'dashboard.manage_servers', onclick: 'openServerManager()' }
  });
  assert.match(html, /<p class="text-base font-semibold text-gray-800" data-i18n="dashboard.no_enabled_servers_title">No server enabled<\/p>/);
  assert.match(html, /<p class="mt-1 text-sm text-gray-500">Enable a server\.<\/p>/);
  assert.match(html, /<button type="button" class="btn btn-primary mt-4" onclick="openServerManager\(\)" data-i18n="dashboard.manage_servers">Manage servers<\/button>/);
  assert.equal((html.match(/<button/g) || []).length, 1);
  const compact = display.renderEmptyState({ compact: true, title: 'No matching events', body: 'Search "<x>".' });
  assert.match(compact, /text-sm font-semibold/);
  assert.match(compact, /Search &quot;&lt;x&gt;&quot;\./);
  assert.doesNotMatch(compact, /<button/);
});

test('renderEmptyState leaves out an action the user may not use', () => {
  const state = { title: 'No server enabled', action: { label: 'Manage servers', onclick: 'openServerManager()', minAccess: 'admin' } };
  display.hasAccess = () => false;
  assert.doesNotMatch(display.renderEmptyState(state), /<button/);
  display.hasAccess = () => true;
  assert.match(display.renderEmptyState(state), /<button/);
  delete display.hasAccess;
});

test('renderLoadingState is one status line', () => {
  assert.equal(display.renderLoadingState(), '<p class="text-sm text-gray-500" role="status">Loading…</p>');
  assert.equal(display.renderLoadingState('Loading jails…'), '<p class="text-sm text-gray-500" role="status">Loading jails…</p>');
});
