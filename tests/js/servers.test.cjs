'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const jsDir = path.join(__dirname, '../../pkg/web/static/js');
const context = vm.createContext({ translations: { 'servers.health.state.down': 'Nicht erreichbar' } });
for (const name of ['utils.js', 'servers.js']) {
  const filename = path.join(jsDir, name);
  vm.runInContext(fs.readFileSync(filename, 'utf8'), context, { filename });
}
const { serverHealthBadge, aggregateServerHealth, applyServerHealthUpdate, serverSubtitleText } = context;
const plain = value => JSON.parse(JSON.stringify(value));

const subtitleCases = [
  ['a name equal to the hostname is shown once', { name: 'web01.example.com', type: 'local', hostname: 'web01.example.com' }, 'web01.example.com - LOCAL'],
  ['the hostname comparison ignores case', { name: 'Web01.example.com', type: 'local', hostname: 'web01.example.com' }, 'Web01.example.com - LOCAL'],
  ['a different hostname is kept', { name: 'Edge proxy', type: 'local', hostname: 'proxy01.example.com' }, 'Edge proxy - LOCAL - proxy01.example.com'],
  ['no hostname', { name: 'Fail2ban', type: 'local' }, 'Fail2ban - LOCAL'],
  ['a missing type means local and a missing name the ID', { id: 'local' }, 'local - LOCAL'],
  ['SSH with port', { name: 'Mail', type: 'ssh', host: 'mail01.example.com', port: 3082 }, 'Mail - SSH - mail01.example.com:3082'],
  ['an SSH host equal to the name keeps only the port', { name: 'mail01.example.com', type: 'ssh', host: 'mail01.example.com', port: 22 }, 'mail01.example.com - SSH - Port 22'],
  ['agent', { name: 'web02.example.com', type: 'agent', agentUrl: 'https://web02.example.com:9700' }, 'web02.example.com - AGENT']
];

for (const [name, server, expected] of subtitleCases) {
  test('serverSubtitleText: ' + name, () => {
    assert.equal(serverSubtitleText(server), expected);
  });
}

const badgeCases = [
  ['ok', { state: 'ok' }, { state: 'ok', dotClass: 'bg-green-500', textClass: 'text-green-600', label: 'Healthy' }],
  ['degraded', { state: 'degraded' }, { state: 'degraded', dotClass: 'bg-yellow-500', textClass: 'text-yellow-600', label: 'Degraded' }],
  ['down uses the translation', { state: 'down' }, { state: 'down', dotClass: 'bg-red-500', textClass: 'text-red-600', label: 'Nicht erreichbar' }],
  ['unknown', { state: 'unknown' }, { state: 'unknown', dotClass: 'bg-gray-400', textClass: 'text-gray-500', label: 'Unknown' }],
  ['busy', { state: 'busy' }, { state: 'busy', dotClass: 'bg-yellow-500', textClass: 'text-yellow-600', label: 'Busy applying changes' }],
  ['unexpected state renders as unknown', { state: 'exploded' }, { state: 'unknown', dotClass: 'bg-gray-400', textClass: 'text-gray-500', label: 'Unknown' }],
  ['prototype key is not a state', { state: 'toString' }, { state: 'unknown', dotClass: 'bg-gray-400', textClass: 'text-gray-500', label: 'Unknown' }],
  ['missing state', {}, { state: 'unknown', dotClass: 'bg-gray-400', textClass: 'text-gray-500', label: 'Unknown' }]
];

for (const [name, health, expected] of badgeCases) {
  test('serverHealthBadge: ' + name, () => {
    assert.deepEqual(plain(serverHealthBadge(health)), expected);
  });
}

test('serverHealthBadge: no health (disabled server) gives no badge', () => {
  assert.equal(serverHealthBadge(undefined), null);
  assert.equal(serverHealthBadge(null), null);
});

const server = (state, enabled = true) => ({ enabled, health: state === undefined ? undefined : { state } });

const aggregateCases = [
  ['no servers', [], { state: 'unknown', down: 0, degraded: 0, busy: 0 }],
  ['nothing checked yet', [server('unknown'), server('unknown')], { state: 'unknown', down: 0, degraded: 0, busy: 0 }],
  ['all ok', [server('ok'), server('ok')], { state: 'ok', down: 0, degraded: 0, busy: 0 }],
  ['ok beats unknown', [server('ok'), server('unknown')], { state: 'ok', down: 0, degraded: 0, busy: 0 }],
  ['degraded beats ok', [server('ok'), server('degraded')], { state: 'degraded', down: 0, degraded: 1, busy: 0 }],
  ['down beats degraded', [server('degraded'), server('down'), server('down')], { state: 'down', down: 2, degraded: 1, busy: 0 }],
  ['busy is separate from unavailable', [server('ok'), server('busy')], { state: 'busy', down: 0, degraded: 0, busy: 1 }],
  ['failure is not hidden by busy', [server('down'), server('busy')], { state: 'down', down: 1, degraded: 0, busy: 1 }],
  ['disabled servers are ignored', [server('down', false), server('ok')], { state: 'ok', down: 0, degraded: 0, busy: 0 }],
  ['servers without health are ignored', [server(undefined), server('degraded')], { state: 'degraded', down: 0, degraded: 1, busy: 0 }],
  ['null entries are ignored', [null, server('ok')], { state: 'ok', down: 0, degraded: 0, busy: 0 }]
];

for (const [name, servers, expected] of aggregateCases) {
  test('aggregateServerHealth: ' + name, () => {
    assert.deepEqual(plain(aggregateServerHealth(servers)), expected);
  });
}

test('aggregateServerHealth: missing list', () => {
  assert.deepEqual(plain(aggregateServerHealth(undefined)), { state: 'unknown', down: 0, degraded: 0, busy: 0 });
});

test('applyServerHealthUpdate patches state and time, keeps the details', () => {
  const servers = [
    { id: 'a', enabled: true, health: { state: 'ok', checkedAt: 't0', error: 'old', fail2banOk: true } },
    { id: 'b', enabled: true, health: { state: 'ok' } }
  ];
  const patched = applyServerHealthUpdate(servers, { serverId: 'a', state: 'down', checkedAt: 't1' });
  assert.equal(patched, servers[0]);
  assert.deepEqual(plain(servers[0].health), { state: 'down', checkedAt: 't1', error: 'old', fail2banOk: true });
  assert.deepEqual(plain(servers[1].health), { state: 'ok' });
});

test('applyServerHealthUpdate creates health for a server that had none', () => {
  const servers = [{ id: 'a', enabled: true }];
  applyServerHealthUpdate(servers, { serverId: 'a', state: 'ok', checkedAt: 't1' });
  assert.deepEqual(plain(servers[0].health), { state: 'ok', checkedAt: 't1' });
});

for (const [name, msg] of [
  ['unknown server', { serverId: 'zzz', state: 'down' }],
  ['missing server id', { state: 'down' }],
  ['missing message', null]
]) {
  test('applyServerHealthUpdate ignores ' + name, () => {
    const servers = [{ id: 'a', enabled: true, health: { state: 'ok' } }];
    assert.equal(applyServerHealthUpdate(servers, msg), null);
    assert.deepEqual(plain(servers[0].health), { state: 'ok' });
  });
}

// The dialog with plain element stubs: ids, classes, values and the focus are enough for its logic.
function dialogHarness(servers, options = {}) {
  const document = { activeElement: null, body: {} };
  const elements = {};
  const element = id => {
    const classes = new Set();
    return elements[id] = {
      id, value: '', checked: false, innerHTML: '', textContent: '', scrollTop: 0, attributes: {}, visible: true,
      classList: {
        contains: name => classes.has(name), add: name => classes.add(name), remove: name => classes.delete(name),
        toggle: (name, on) => on ? classes.add(name) : classes.delete(name)
      },
      contains(other) { return !!other && (other === this || other.parent === this); },
      getAttribute(name) { return this.attributes[name]; },
      setAttribute(name, value) { this.attributes[name] = value; },
      addEventListener() {},
      querySelector() { return this.openDiagnostics ? { getAttribute: () => this.openDiagnostics } : null; },
      getClientRects() { return this.visible ? [{}] : []; },
      focus() { document.activeElement = this; }
    };
  };
  for (const id of ['serverManager', 'serverManagerBody', 'serverManagerList', 'serverManagerPage', 'serverDetails', 'serverFormView',
    'serverFormTitle', 'serverId', 'serverName', 'serverType', 'serverHost', 'serverPort', 'serverSocket', 'serverConfigPath',
    'serverHostname', 'serverSSHUser', 'serverSSHKey', 'serverSSHKeySelect', 'serverSSHKeyPathGroup', 'serverAgentUrl',
    'serverAgentSecret', 'serverTags', 'serverDefault', 'serverEnabled', 'serverReverseTunnel', 'serverTunnelPort',
    'serverConfigPathGroup', 'serverTunnelPortGroup']) element(id);
  document.getElementById = id => elements[id] || null;
  document.querySelectorAll = () => [];
  const asked = [];
  const context = vm.createContext({
    document, translations: {}, serversCache: servers, sshKeysCache: [], currentServerId: options.currentServerId || null,
    window: { localStorage: { getItem() { return null; }, removeItem() {} } },
    escapeHtml: value => String(value).replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char])),
    formatDateTime: value => value || '', formatDateTimeShort: value => value || '', sortServersForDisplay: values => values,
    updateTranslations() {}, showLoading() {}, showToast() {}, appPath: value => value, markModalSaved() {},
    confirmAction: () => Promise.resolve(true),
    confirmDiscard: id => { asked.push(id); return Promise.resolve(options.discard !== false); }
  });
  for (const name of ['utils.js', 'servers.js']) {
    vm.runInContext(fs.readFileSync(path.join(jsDir, name), 'utf8'), context);
  }
  return {
    context, document, asked, element, find: id => elements[id],
    view: () => elements.serverManager.attributes['data-view'],
    details: () => elements.serverDetails.innerHTML,
    marked: () => [...elements.serverManagerList.innerHTML.matchAll(/id="serverItem-([^"]+)"[^>]*aria-current/g)].map(match => match[1]),
    isForm: () => !elements.serverFormView.classList.contains('hidden')
  };
}

const sshHostKeyDiagnostic = 'remote fail2ban ping error: ssh host key for localhost has changed '
  + '(presented SHA256:newkey) (output: @@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! '
  + '</pre><img src=x onerror="bad()"> Host key verification failed.)';

test('changed SSH key has one actionable warning and escaped collapsed diagnostics', () => {
  const h = dialogHarness([]);
  const html = h.context.renderServerHealthDetails({
    id: 'ssh', hostKeyError: true, hostKeyFingerprint: 'SHA256:new<key>',
    health: { state: 'down', error: sshHostKeyDiagnostic, fail2banOk: false, callbackOk: false, checkedAt: 'now' },
    configSync: { pending: true, error: sshHostKeyDiagnostic }
  });
  const visible = html.replace(/<details\b[^>]*>[\s\S]*?<\/details>/g, '');
  assert.equal((html.match(/SSH host key changed/g) || []).length, 1);
  assert.match(visible, /Connection blocked/);
  assert.match(visible, /Verify the new fingerprint on the server before accepting it/);
  assert.match(visible, /select-all break-all">SHA256:new&lt;key&gt;/);
  assert.doesNotMatch(visible, /@@@|remote fail2ban|not responding|cannot reach the callback|automatic retry/);
  assert.match(html, /<details[^>]*data-server-diagnostics="ssh">/);
  assert.doesNotMatch(html, /<details[^>]*\bopen\b|<img/);
  assert.match(html, /max-h-40 max-w-full overflow-y-auto whitespace-pre-wrap break-all/);
  assert.match(html, /&lt;\/pre&gt;&lt;img src=x onerror=&quot;bad\(\)&quot;&gt;/);
  assert.equal((html.match(/remote fail2ban ping error/g) || []).length, 1);
});

test('host-key health or sync errors are recognized before host-key metadata is refreshed', () => {
  for (const detail of [
    { health: { state: 'down', error: sshHostKeyDiagnostic, fail2banOk: false } },
    { health: { state: 'down', fail2banOk: false }, configSync: { pending: true, error: sshHostKeyDiagnostic } }
  ]) {
    const h = dialogHarness([{ id: 'ssh', type: 'ssh', enabled: true, ...detail }]);
    h.context.renderServerManager();
    assert.match(h.details(), /SSH host key changed/);
    assert.doesNotMatch(h.details(), /Fail2ban is not responding|tries again|acceptHostKey\(/);
    assert.match(h.find('serverManagerList').innerHTML, /server-item-note">Connection blocked</);
  }
});

test('unrelated Fail2ban and callback failures remain visible', () => {
  const h = dialogHarness([]);
  const html = h.context.renderServerHealthDetails({
    health: { state: 'down', error: 'Connection refused', fail2banOk: false, callbackOk: false },
    configSync: { pending: true, error: 'Write failed' }
  });
  assert.match(html, /Connection refused/);
  assert.match(html, /Fail2ban is not responding/);
  assert.match(html, /cannot reach the callback URL/);
  assert.match(html, /Settings not sent yet/);
  assert.match(html, /<details[\s\S]*Write failed/);
  assert.doesNotMatch(html, /SSH host key changed|cannot reach this server/);
});

test('only a failed connection says that the server cannot be reached; the raw text stays in the details', () => {
  const h = dialogHarness([]);
  const render = health => h.context.renderServerHealthDetails({ id: 's', health: { state: 'down', fail2banOk: false, ...health }, configSync: { pending: true } });
  const ssh = render({ error: 'ssh command failed: exit status 255 (output: ssh: connect to host 10.0.0.9 port 22: Host is unreachable)' });
  assert.match(ssh, /cannot reach this server/);
  assert.match(ssh, /<details[\s\S]*Host is unreachable/);
  assert.doesNotMatch(ssh.split('<details')[0], /exit status|Settings not sent yet/);
  assert.match(render({ transportOk: false, error: 'dial tcp: timeout' }), /cannot reach this server/);
  for (const health of [{ transportOk: true, error: 'ssh: connect to host' }, { error: 'exit status 255: Failed to access socket path' }]) {
    const html = render(health);
    assert.match(html, /Fail2ban is not responding on this server/);
    assert.doesNotMatch(html, /cannot reach this server/);
  }
});

test('a newer successful connection supersedes an old host-key error while configuration retries', () => {
  const h = dialogHarness([]);
  const server = {
    health: { state: 'ok', transportOk: true, fail2banOk: true, checkedAt: '2026-10-08T12:00:10Z' },
    configSync: { pending: true, lastAttempt: '2026-10-08T12:00:00Z', error: sshHostKeyDiagnostic }
  };
  assert.equal(h.context.serverHasSSHHostKeyError(server), false);
  const html = h.context.renderServerHealthDetails(server);
  assert.match(html, /Healthy/);
  assert.match(html, /Settings not sent yet/);
  assert.doesNotMatch(html, /Connection blocked|SSH host key changed|@@@|REMOTE HOST/);
  server.health = { ...server.health, state: 'busy', fail2banOk: false };
  assert.equal(h.context.serverHasSSHHostKeyError(server), false, 'a successful transport check also proves SSH trust was restored');
  server.health.checkedAt = '2026-10-08T11:59:59Z';
  assert.equal(h.context.serverHasSSHHostKeyError(server), true, 'older checks cannot dismiss a newer SSH failure');
  server.health.checkedAt = '2026-10-08T12:00:10Z';
  server.hostKeyError = 'changed again';
  assert.equal(h.context.serverHasSSHHostKeyError(server), true, 'a currently recorded key issue still blocks the connection');
});

test('the page of a server has every action, and the list names its state', () => {
  const h = dialogHarness([{
    id: 'ssh', name: 'Test <SSH>', type: 'ssh', host: 'localhost', port: 2222, enabled: true, isDefault: true, restartNeeded: true,
    hostKeyError: true, hostKeyFingerprint: 'SHA256:' + 'x'.repeat(43),
    health: { state: 'down', error: sshHostKeyDiagnostic }
  }]);
  h.context.renderServerManager();
  for (const action of ['editServer', 'setServerEnabled', 'restartFail2banServer', 'acceptHostKey', 'testServerConnection', 'deleteServer']) {
    assert.match(h.details(), new RegExp('onclick="' + action + "\\('ssh'"));
  }
  assert.match(h.find('serverManagerList').innerHTML, /server-item-name">Test &lt;SSH&gt;<\/span><span class="server-item-note">Connection blocked - Default - Restart required</);
  assert.doesNotMatch(h.details() + h.find('serverManagerList').innerHTML, /<SSH>/);
});

test('the page of a server shows its saved values and leaves out what is empty or the default', () => {
  const h = dialogHarness([]);
  const rows = server => plain(h.context.serverDetailRows(server)).map(([, label, value]) => label + ': ' + value);
  assert.deepEqual(rows({ id: 'l', type: 'local', enabled: true, hostname: 'web01', socketPath: '/var/run/fail2ban/fail2ban.sock', configPath: '/etc/fail2ban', tags: ['prod', 'web'] }),
    ['Connection type: Local (same host)', 'Server hostname: web01', 'Tags: prod, web', 'Server-ID: l']);
  assert.deepEqual(rows({ id: 'l2', type: 'local', socketPath: '/run/second.sock', configPath: '/etc/fail2ban-second' }),
    ['Connection type: Local (same host)', 'Fail2ban socket path: /run/second.sock', 'Fail2ban configuration mount path: /etc/fail2ban-second', 'Server-ID: l2']);
  assert.deepEqual(rows({ id: 's', type: 'ssh', host: 'mail01', port: 3082, sshUser: 'sa', sshKeyPath: '/k', reverseTunnelEnabled: true, tunnelPort: 9000 }),
    ['Connection type: SSH', 'Hostname / IP: mail01:3082', 'SSH user: sa', 'Private key: /k', 'Reverse tunnel: On - Port 9000', 'Server-ID: s']);
  assert.ok(rows({ id: 's', type: 'ssh', host: 'mail01' }).includes('Reverse tunnel: Off'));
  assert.deepEqual(rows({ id: 'a', type: 'agent', agentUrl: 'https://a:9700', agentSecret: 'secret' }),
    ['Connection type: API agent', 'Agent URL: https://a:9700', 'Server-ID: a'], 'the secret is never shown');
});

test('a disabled server says why, and keeps the time of its last configuration', () => {
  const h = dialogHarness([{ id: 'off', name: 'Off', type: 'local', enabled: false, disabledReason: 'Socket <missing>', configSync: { lastApplied: '2026-10-01T08:00:00Z' } }]);
  h.context.renderServerManager();
  assert.match(h.details(), /servers\.badge\.disabled/);
  assert.match(h.details(), /Disabled reason: Socket &lt;missing&gt;/);
  assert.match(h.details(), /Configuration last applied: 2026-10-01T08:00:00Z/);
  assert.match(h.details(), /servers\.actions\.enable/);
  assert.doesNotMatch(h.details(), /restartFail2banServer|server-status/);
});

test('an opened diagnostics section stays open during background refreshes, but not for another server', () => {
  const h = dialogHarness([{ id: 'ssh', enabled: true, hostKeyError: true, health: { state: 'down', error: sshHostKeyDiagnostic } }]);
  h.context.renderServerManager();
  assert.doesNotMatch(h.details(), /data-server-diagnostics="ssh" open>/);
  h.find('serverDetails').openDiagnostics = 'other';
  h.context.renderServerManager();
  assert.doesNotMatch(h.details(), /data-server-diagnostics="ssh" open>/);
  h.find('serverDetails').openDiagnostics = 'ssh';
  h.context.renderServerManager();
  assert.match(h.details(), /data-server-diagnostics="ssh" open>/);
});

test('testing a changed SSH key shows one concise warning and refreshes its server details', async () => {
  const h = dialogHarness([]);
  const toasts = [];
  let refreshed = 0;
  h.context.showToast = (...args) => toasts.push(args);
  h.context.showLoading = () => {};
  h.context.appPath = value => value;
  h.context.fetch = async () => ({ json: async () => ({ error: sshHostKeyDiagnostic }) });
  h.context.refreshServerHealth = async () => { refreshed++; };
  await h.context.testServerConnection('ssh');
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /SSH host key.*changed/);
  assert.match(toasts[0][0], /Verify the new fingerprint/);
  assert.doesNotMatch(toasts[0][0], /@@@|output:|remote fail2ban/);
  assert.equal(toasts[0][1], 'warning');
  assert.equal(refreshed, 1);
});

test('server save warnings do not duplicate a host-key failure as an action-file error', () => {
  const h = dialogHarness([]);
  const toasts = [];
  h.context.showToast = (...args) => toasts.push(args);
  h.context.showServerResponseWarnings({ hostKeyError: true, actionFileWarning: sshHostKeyDiagnostic });
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /Verify the new fingerprint/);
  assert.doesNotMatch(toasts[0][0], /@@@/);
  toasts.length = 0;
  h.context.showServerResponseWarnings({ actionFileWarning: 'Write permission denied' });
  assert.equal(toasts.length, 1);
  assert.equal(toasts[0][0], 'Write permission denied');
  toasts.length = 0;
  h.context.showServerResponseWarnings({ hostKeyError: true, actionFileWarning: 'Write permission denied' });
  assert.equal(toasts.length, 2);
  assert.equal(toasts[0][0], 'Write permission denied');
});

const editableServers = () => [
  { id: 'a', name: 'First server', type: 'local', enabled: true },
  { id: 'b', name: 'Second server', type: 'agent', enabled: true, isDefault: true }
];

test('the dialog opens with the server of the dashboard, or with the first one', () => {
  for (const [currentServerId, expected] of [['b', 'b'], [null, 'a'], ['gone', 'a']]) {
    const h = dialogHarness(editableServers(), { currentServerId });
    h.context.showServerList();
    assert.equal(h.view(), 'list');
    assert.deepEqual(h.marked(), [expected]);
    assert.match(h.details(), new RegExp("deleteServer\\('" + expected + "'"));
    assert.equal(h.isForm(), false);
  }
  const empty = dialogHarness([]);
  empty.context.showServerList();
  assert.equal(empty.view(), 'empty');
  assert.match(empty.details(), /No server added/);
});

test('Edit opens the form of the selected server; Cancel and New server lead back to where they came from', () => {
  const h = dialogHarness(editableServers());
  h.context.showServer('b');
  assert.equal(h.view(), 'server');
  h.context.editServer('b');
  assert.equal(h.view(), 'form');
  assert.equal(h.isForm(), true);
  assert.equal(h.find('serverId').value, 'b');
  assert.equal(h.find('serverDefault').checked, true);
  assert.equal(h.find('serverFormTitle').textContent, 'Edit server');
  assert.deepEqual(h.marked(), ['b']);
  h.context.cancelServerForm();
  assert.equal(h.view(), 'server');
  assert.equal(h.find('serverId').value, '');
  assert.deepEqual(h.marked(), ['b']);
  h.context.newServer();
  assert.equal(h.find('serverFormTitle').textContent, 'New server');
  assert.deepEqual(h.marked(), [], 'a new server is not in the list yet');
  h.context.cancelServerForm();
  assert.equal(h.view(), 'list');
  assert.deepEqual(h.marked(), ['b']);
});

test('leaving a changed form for another server asks first', async () => {
  for (const discard of [false, true]) {
    const h = dialogHarness(editableServers(), { discard });
    h.context.editServer('b');
    h.find('serverName').value = 'Draft';
    await h.context.selectServer('a');
    assert.deepEqual(h.asked, ['serverManagerModal']);
    assert.equal(h.view(), discard ? 'server' : 'form');
    assert.deepEqual(h.marked(), [discard ? 'a' : 'b']);
    assert.equal(h.find('serverName').value, 'Draft');
  }
});

test('background refreshes keep the open form with its typed values and the focus', () => {
  const h = dialogHarness(editableServers());
  h.context.editServer('b');
  const input = h.find('serverName');
  input.value = 'Unsaved name';
  input.focus();
  h.find('serverManagerBody').scrollTop = 450;
  h.context.renderServerManager();
  assert.equal(h.isForm(), true);
  assert.equal(input.value, 'Unsaved name');
  assert.equal(h.document.activeElement, input);
  assert.equal(h.find('serverManagerBody').scrollTop, 450);
  h.context.cancelServerForm();
  assert.equal(h.find('serverManagerBody').scrollTop, 0, 'another view starts at the top');
});

test('the focus moves to the visible side when its element disappears', () => {
  const h = dialogHarness(editableServers());
  const item = h.element('serverItem-a');
  item.focus();
  h.context.showServer('a');
  assert.equal(h.document.activeElement, item, 'beside the page the list keeps the focus');
  item.visible = false;
  h.context.showServer('a');
  assert.equal(h.document.activeElement, h.find('serverManagerPage'));
  h.find('serverManagerPage').visible = false;
  h.context.showServerList();
  assert.equal(h.document.activeElement, item);
});

test('a server that was deleted elsewhere cannot stay open or in the form', () => {
  for (const open of ['editServer', 'showServer']) {
    const h = dialogHarness(editableServers());
    h.context[open]('b');
    h.context.serversCache = [h.context.serversCache[0]];
    h.context.renderServerManager();
    assert.equal(h.view(), 'list');
    assert.equal(h.isForm(), false);
    assert.equal(h.find('serverId').value, '');
    assert.deepEqual(h.marked(), ['a']);
  }
});

test('deleting a server does not close the form of another one opened while waiting', async () => {
  for (const switchWhileWaiting of [false, true]) {
    const h = dialogHarness(editableServers());
    let complete;
    h.context.fetch = () => new Promise(resolve => { complete = resolve; });
    h.context.reloadServerViews = async () => {
      h.context.serversCache = h.context.serversCache.filter(server => server.id !== 'b');
      h.context.renderServerManager();
    };
    h.context.showServer('b');
    const pending = h.context.deleteServer('b');
    await new Promise(setImmediate);
    if (switchWhileWaiting) h.context.editServer('a');
    complete({ json: async () => ({}) });
    await pending;
    assert.equal(h.view(), switchWhileWaiting ? 'form' : 'list');
    assert.equal(h.find('serverId').value, switchWhileWaiting ? 'a' : '');
    assert.deepEqual(h.marked(), ['a']);
  }
});

test('the form shows only the fields that apply', () => {
  const h = dialogHarness([{ id: 's', type: 'ssh', host: 'h', sshKeyPath: '/keys/a', reverseTunnelEnabled: true }]);
  const hidden = id => h.find(id).classList.contains('hidden');
  h.context.editServer('s');
  assert.equal(hidden('serverTunnelPortGroup'), false);
  h.find('serverType').value = 'agent';
  h.context.onServerTypeChange('agent');
  assert.equal(hidden('serverTunnelPortGroup'), true, 'only SSH has a tunnel');
  h.context.populateSSHKeySelect(['/keys/a'], '/keys/a');
  assert.equal(hidden('serverSSHKeyPathGroup'), true, 'a file from the list needs no path');
  h.context.populateSSHKeySelect(['/keys/a'], '');
  assert.equal(hidden('serverSSHKeyPathGroup'), false);
});

test('late SSH-key responses cannot overwrite another server, a closed form, or a manual key draft', async () => {
  const h = dialogHarness([
    { id: 'a', type: 'ssh', sshKeyPath: '/keys/a' },
    { id: 'b', type: 'ssh', sshKeyPath: '/keys/b' }
  ]);
  const requests = [];
  const populated = [];
  h.context.sshKeysCache = null;
  h.context.fetch = () => new Promise(resolve => requests.push(resolve));
  h.context.populateSSHKeySelect = (keys, selected) => populated.push({ keys: Array.from(keys), selected });
  const tick = () => new Promise(resolve => setImmediate(resolve));
  h.context.editServer('a');
  h.context.editServer('b');
  requests[0]({ json: async () => ({ keys: ['/keys/a'] }) });
  await tick();
  assert.equal(populated.length, 0, 'the response for the previous server is ignored');
  requests[1]({ json: async () => ({ keys: ['/keys/b'] }) });
  await tick();
  assert.deepEqual(populated, [{ keys: ['/keys/b'], selected: '/keys/b' }]);
  h.context.sshKeysCache = null;
  h.context.editServer('a');
  h.find('serverSSHKey').value = '/keys/manual-draft';
  requests[2]({ json: async () => ({ keys: ['/keys/a'] }) });
  await tick();
  assert.equal(populated.length, 1, 'manual key input is not replaced');
  assert.equal(h.find('serverSSHKey').value, '/keys/manual-draft');
  h.context.sshKeysCache = null;
  h.context.editServer('b');
  h.context.cancelServerForm();
  const afterCancel = populated.length;
  requests[3]({ json: async () => ({ keys: ['/keys/b'] }) });
  await tick();
  assert.equal(populated.length, afterCancel, 'a response cannot change a form that was closed');
});
