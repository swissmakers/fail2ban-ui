// Server management javascript functions for Fail2ban UI
"use strict";

// =========================================================================
//  "Selected server persistence" for the browser server-dropdown
// =========================================================================

var SELECTED_SERVER_KEY = 'fail2ban-ui.selectedServerId';

function getStoredServerId() {
  try {
    return window.localStorage.getItem(SELECTED_SERVER_KEY) || null;
  } catch (e) {
    return null;
  }
}

function setStoredServerId(id) {
  try {
    if (id) {
      window.localStorage.setItem(SELECTED_SERVER_KEY, id);
    } else {
      window.localStorage.removeItem(SELECTED_SERVER_KEY);
    }
  } catch (e) {
  }
}

function clearStoredServerId() {
  try {
    window.localStorage.removeItem(SELECTED_SERVER_KEY);
  } catch (e) {
  }
}

// =========================================================================
//  Server data loading
// =========================================================================

var serversLoadPromise = null;

function loadServers() {
  if (serversLoadPromise) return serversLoadPromise;
  serversLoadPromise = fetch(appPath('/api/servers'))
    .then(readJsonResponse)
    .then(function(data) {
      serversCache = (data && data.servers) || [];
      var enabledServers = serversCache.filter(function(s) { return s.enabled; });
      if (!enabledServers.length) {
        currentServerId = null;
        currentServer = null;
      } else {
        var desired = currentServerId;
        if (!desired) {
          var stored = getStoredServerId();
          if (stored) {
            if (enabledServers.some(function(s) { return s.id === stored; })) {
              desired = stored;
            } else {
              clearStoredServerId();
            }
          }
        }
        var selected = desired ? enabledServers.find(function(s) { return s.id === desired; }) : null;
        if (!selected) {
          var def = enabledServers.find(function(s) { return s.isDefault; });
          selected = def || enabledServers[0];
        }
        currentServer = selected;
        currentServerId = selected ? selected.id : null;
      }
      renderServerState();
    })
    .catch(function(err) {
      console.error('Error loading servers:', err);
      // A failed background refresh keeps the last known servers and selection.
      if (serversCache.length) {
        return;
      }
      currentServerId = null;
      currentServer = null;
      renderServerState();
    }).finally(function() { serversLoadPromise = null; });
  return serversLoadPromise;
}

// Reloads the server list and every view that depends on it.
function reloadServerViews() {
  return loadServers().then(function() {
    renderServerManager();
    return refreshData({ silent: true });
  });
}

function renderServerState() {
  renderServerSelector();
  renderServerSubtitle();
  updateStatusIndicator();
  if (typeof renderOperations === 'function') renderOperations();
  if (typeof syncFilterSectionServer === 'function') syncFilterSectionServer();
}

function isServerManagerOpen() {
  var modal = document.getElementById('serverManagerModal');
  return !!modal && !modal.classList.contains('hidden');
}

// =========================================================================
//  Server health
// =========================================================================

var SERVER_HEALTH_STYLES = {
  ok: { dotClass: 'bg-green-500', textClass: 'text-green-600', key: 'servers.health.state.ok', fallback: 'Healthy' },
  degraded: { dotClass: 'bg-yellow-500', textClass: 'text-yellow-600', key: 'servers.health.state.degraded', fallback: 'Degraded' },
  busy: { dotClass: 'bg-yellow-500', textClass: 'text-yellow-600', key: 'servers.health.state.busy', fallback: 'Busy applying changes' },
  down: { dotClass: 'bg-red-500', textClass: 'text-red-600', key: 'servers.health.state.down', fallback: 'Down' },
  unknown: { dotClass: 'bg-gray-400', textClass: 'text-gray-500', key: 'servers.health.state.unknown', fallback: 'Unknown' }
};
var SERVER_HEALTH_REFRESH_DELAY_MS = 2000;
var serverHealthRefreshTimer = null;

// Display attributes for a health object; null when the server reports none (disabled).
function serverHealthBadge(health) {
  if (!health) {
    return null;
  }
  var state = Object.prototype.hasOwnProperty.call(SERVER_HEALTH_STYLES, health.state) ? health.state : 'unknown';
  var style = SERVER_HEALTH_STYLES[state];
  return { state: state, dotClass: style.dotClass, textClass: style.textClass, label: t(style.key, style.fallback) };
}

// Worst state over enabled servers; unknown only when none has been checked yet.
function aggregateServerHealth(servers) {
  var result = { state: 'unknown', down: 0, degraded: 0, busy: 0 };
  var checked = 0;
  (servers || []).forEach(function(server) {
    if (!server || !server.enabled || !server.health) {
      return;
    }
    var state = server.health.state;
    if (state === 'down') {
      result.down++;
    } else if (state === 'degraded') {
      result.degraded++;
    } else if (state === 'busy') {
      result.busy++;
    } else if (state !== 'ok') {
      return;
    }
    checked++;
  });
  if (result.down) {
    result.state = 'down';
  } else if (result.degraded) {
    result.state = 'degraded';
  } else if (result.busy) {
    result.state = 'busy';
  } else if (checked) {
    result.state = 'ok';
  }
  return result;
}

// Patches a server_health WS message into the cached list; returns the server or null.
function applyServerHealthUpdate(servers, msg) {
  if (!msg || !msg.serverId) {
    return null;
  }
  var server = (servers || []).find(function(s) { return s && s.id === msg.serverId; });
  if (!server) {
    return null;
  }
  server.health = Object.assign({}, server.health, { state: msg.state, checkedAt: msg.checkedAt });
  return server;
}

function serverHealthDot(badge) {
  return '<span class="inline-block w-2 h-2 rounded-full flex-shrink-0 ' + badge.dotClass + '"'
    + ' title="' + escapeHtml(badge.label) + '" aria-label="' + escapeHtml(badge.label) + '"></span>';
}

// State of a server in one word. A changed host key counts more than the health it causes.
function serverStateBadge(server) {
  if (server.enabled === false) {
    return { dotClass: 'bg-gray-300', textClass: 'text-gray-500', label: t('servers.badge.disabled', 'Disabled') };
  }
  if (serverHasSSHHostKeyError(server)) {
    return { dotClass: 'bg-red-500', textClass: 'text-red-600', label: t('servers.health.state.connection_blocked', 'Connection blocked') };
  }
  return serverHealthBadge(server.health || {});
}

function handleServerHealthMessage(msg) {
  if (!applyServerHealthUpdate(serversCache, msg)) {
    return;
  }
  renderServerState();
  if (isServerManagerOpen()) {
    renderServerManager();
  }
  // Only admins get the detail fields (errors, sync state) the message does not carry.
  if (hasAccess('admin')) {
    clearTimeout(serverHealthRefreshTimer);
    serverHealthRefreshTimer = setTimeout(refreshServerHealth, SERVER_HEALTH_REFRESH_DELAY_MS);
  }
}

function refreshServerHealth() {
  return loadServers().then(function() {
    if (isServerManagerOpen()) {
      renderServerManager();
    }
  });
}

// =========================================================================
//  Views rendering
// =========================================================================

function renderServerSelector() {
  var container = document.getElementById('serverSelectorContainer');
  if (!container) return;
  var enabledServers = sortServersForDisplay(serversCache.filter(function(s) { return s.enabled; }));
  if (!enabledServers.length) {
    container.innerHTML = '';
    return;
  }

  var options = enabledServers.map(function(server) {
    var label = server.name || server.id;
    if (server.type) {
      label += ' (' + server.type.toUpperCase() + ')';
    }
    var badge = serverHealthBadge(server.health);
    if (badge && (badge.state === 'down' || badge.state === 'degraded')) {
      label += ' - ' + badge.label;
    }
    return '<option value="' + escapeHtml(server.id) + '">' + escapeHtml(label) + '</option>';
  }).join('');

  container.innerHTML = ''
    + '<label for="serverSelect" class="text-sm text-gray-500" data-i18n="servers.selector.label">Server</label>'
    + '<select id="serverSelect" class="border border-gray-300 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-blue-500">'
    +   options
    + '</select>';

  var select = document.getElementById('serverSelect');
  if (select) {
    select.value = currentServerId || '';
    select.addEventListener('change', function(e) {
      setCurrentServer(e.target.value);
    });
  }
  updateTranslations();
}

function renderServerSubtitle() {
  var subtitle = document.getElementById('currentServerSubtitle');
  if (!subtitle) return;
  // Without a server the dashboard itself explains what is missing.
  subtitle.textContent = currentServer ? serverSubtitleText(currentServer) : '';
}

// State of a view that needs a server while none is enabled. The body names what
// the view needs; the action opens Manage servers, where the user can fix it.
function renderNoServerState(body, bodyKey, onclick) {
  var none = !serversCache.length;
  return renderEmptyState({
    title: none ? 'No server added' : 'No server enabled',
    titleKey: none ? 'dashboard.no_servers_title' : 'dashboard.no_enabled_servers_title',
    body: body || (none
      ? 'Add a Fail2ban server to see its jails and banned IP addresses.'
      : 'Enable a server or add a new one to see its jails and banned IP addresses.'),
    bodyKey: bodyKey || (none ? 'dashboard.no_servers_body' : 'dashboard.no_enabled_servers_body'),
    action: { label: 'Manage servers', labelKey: 'dashboard.manage_servers', onclick: onclick || 'openServerManager()', minAccess: 'admin' }
  });
}

// Address of a server. An address equal to the name is left out, only its port stays.
function serverAddressText(server) {
  var name = server.name || server.id || '';
  var host = server.host || server.hostname || '';
  var sameAsName = host.toLowerCase() === name.toLowerCase();
  if (server.host && server.port) {
    return sameAsName ? t('servers.form.port', 'Port') + ' ' + server.port : host + ':' + server.port;
  }
  return sameAsName ? '' : host;
}

function serverTypeText(server) {
  return server.type ? server.type.toUpperCase() : 'LOCAL';
}

// Name, connection type and address, each shown once.
function serverSubtitleText(server) {
  return [server.name || server.id || '', serverTypeText(server), serverAddressText(server)].filter(Boolean).join(' - ');
}

function serverHasSSHHostKeyError(server) {
  if (!server) return false;
  var health = server.health || {};
  if (server.hostKeyError || isSSHHostKeyError(health.error) || isSSHHostKeyError(server.disabledReason)) return true;
  var sync = server.configSync;
  if (!sync || !sync.pending || !isSSHHostKeyError(sync.error)) return false;
  // A failed sync keeps its last error while retrying. A newer successful SSH
  // check proves that accepting the key has already restored the connection.
  var connectionRecovered = (health.transportOk === true || health.fail2banOk === true)
    && Date.parse(health.checkedAt) > Date.parse(sync.lastAttempt);
  return !connectionRecovered;
}

// The raw message of the connection, closed until someone needs it.
function renderServerDiagnostics(server, messages, detailsOpen) {
  var lines = messages.filter(function(text, index) { return text && messages.indexOf(text) === index; });
  if (!lines.length) return '';
  return '<details class="mt-1 min-w-0 text-xs text-gray-500" data-server-diagnostics="' + escapeHtml(server.id || '') + '"' + (detailsOpen ? ' open' : '') + '>'
    + '<summary class="cursor-pointer">' + escapeHtml(t('servers.card.connection_details', 'Connection details')) + '</summary>'
    + '<pre class="mt-2 max-h-40 max-w-full overflow-y-auto whitespace-pre-wrap break-all text-xs">' + escapeHtml(lines.join('\n')) + '</pre></details>';
}

// Keep the actionable cause visible and the full SSH output available on demand.
function renderServerHostKeyDetails(server, detailsOpen) {
  var html = '<div class="mt-2 text-xs text-red-600">'
    + '<p class="font-semibold">' + escapeHtml(t('servers.card.host_key_error', 'SSH host key changed')) + '</p>'
    + '<p class="mt-1">' + escapeHtml(t('servers.card.host_key_blocked', 'Connection blocked. Verify the new fingerprint on the server before accepting it.')) + '</p>';
  if (server.hostKeyFingerprint) {
    html += '<p class="mt-2 text-gray-500">' + escapeHtml(t('servers.card.host_key_fingerprint', 'New fingerprint')) + '</p>'
      + '<code class="block mt-1 px-2 py-1 bg-red-50 rounded select-all break-all">' + escapeHtml(server.hostKeyFingerprint) + '</code>';
  }
  var diagnostic = server.health && server.health.error
    || server.configSync && server.configSync.error
    || server.disabledReason
    || typeof server.hostKeyError === 'string' && server.hostKeyError;
  if (diagnostic) {
    html += '<details class="mt-2 min-w-0 text-gray-500" data-server-diagnostics="' + escapeHtml(server.id || '') + '"' + (detailsOpen ? ' open' : '') + '>'
      + '<summary class="cursor-pointer">' + escapeHtml(t('servers.card.connection_details', 'Connection details')) + '</summary>'
      + '<pre class="mt-2 max-h-40 max-w-full overflow-y-auto whitespace-pre-wrap break-all text-xs">' + escapeHtml(diagnostic) + '</pre>'
      + '</details>';
  }
  return html + '</div>';
}

// Short time in the status line, the full one with seconds as tooltip.
function serverStatusTime(key, fallback, value) {
  var short = formatDateTimeShort(value);
  if (!short) return '';
  return '<span class="text-gray-500" title="' + escapeHtml(formatDateTime(value)) + '">' + escapeHtml(t(key, fallback)) + ': ' + escapeHtml(short) + '</span>';
}

// Status and connection details of a server.
function renderServerHealthDetails(server, detailsOpen) {
  var html = '';
  var health = server.health;
  var applied = serverStatusTime('servers.health.last_applied', 'Configuration last applied', server.configSync && server.configSync.lastApplied);
  var hostKeyBlocked = serverHasSSHHostKeyError(server);
  var sync = server.configSync;
  var unreachable = !!health && health.state === 'down' && isServerUnreachable(health);
  var badge = health ? serverStateBadge(server) : null;
  if (badge) {
    html += '<p class="server-status mt-2 text-xs flex flex-wrap items-center gap-x-4">'
      + '<span class="inline-flex items-center gap-2">' + serverHealthDot(badge)
      + '<span class="font-semibold ' + badge.textClass + '">' + escapeHtml(badge.label) + '</span></span>'
      + serverStatusTime('servers.health.checked_at', 'Last checked', health.checkedAt)
      + applied
      + '</p>';
    if (unreachable && !hostKeyBlocked) {
      html += '<p class="mt-1 text-sm text-gray-700">' + escapeHtml(t('servers.card.unreachable', 'Fail2ban-UI cannot reach this server. Changed settings are sent as soon as it answers again.')) + '</p>';
    } else if (health.fail2banOk === false && health.state !== 'busy' && !hostKeyBlocked) {
      html += '<p class="mt-1 text-sm text-gray-700">' + escapeHtml(t('servers.health.fail2ban_down', 'Fail2ban is not responding on this server.')) + '</p>';
    }
    if (health.callbackOk === false && !hostKeyBlocked) {
      html += '<p class="mt-1 text-xs text-yellow-600">' + escapeHtml(t('servers.health.callback_down', 'The server cannot reach the callback URL; ban events are not recorded.')) + '</p>';
    }
  }
  if (sync && sync.pending && !hostKeyBlocked && !unreachable) {
    html += '<p class="mt-1 text-xs text-yellow-600">' + escapeHtml(t('servers.card.sync_waiting', 'Settings not sent yet. Fail2ban-UI tries again by itself.')) + '</p>';
  }
  if (hostKeyBlocked) {
    html += renderServerHostKeyDetails(server, detailsOpen);
  } else {
    var syncError = sync && sync.pending && !isSSHHostKeyError(sync.error) ? sync.error : '';
    html += renderServerDiagnostics(server, [badge && health.error, syncError], detailsOpen);
  }
  // A server without a health state, for example a disabled one, has no status line to carry the time.
  if (!badge && applied) {
    html += '<p class="mt-2 text-xs">' + applied + '</p>';
  }
  return html;
}

// =========================================================================
//  Manage servers: the list and, beside it, one server or the form
// =========================================================================

// A phone shows one side at a time: 'list', or the page with 'server' or 'form'.
var serverManagerView = 'list';
var selectedServerId = '';
var serverEditorRevision = 0;

function setServerManagerView(view) {
  serverManagerView = view;
  if (view !== 'form') {
    serverEditorRevision++;
    document.getElementById('serverId').value = '';
    markModalSaved('serverManagerModal');
  }
  renderServerManager();
  document.getElementById('serverManagerBody').scrollTop = 0;
  focusServerManagerView();
}

function showServerList() {
  setServerManagerView('list');
}

function showServer(serverId) {
  selectedServerId = serverId;
  setServerManagerView('server');
}

function selectServer(serverId) {
  return leaveServerForm(function() { showServer(serverId); });
}

// The list stays reachable while the form is open, so typed values need a question first.
function leaveServerForm(next) {
  return confirmDiscard('serverManagerModal').then(function(confirmed) { if (confirmed) next(); });
}

function cancelServerForm() {
  setServerManagerView(document.getElementById('serverId').value ? 'server' : 'list');
}

// The focused element can disappear together with its side of the dialog.
function focusServerManagerView() {
  var active = document.activeElement;
  if (active && active !== document.body && active.getClientRects().length) return;
  var item = serverManagerView === 'list' ? document.getElementById('serverItem-' + selectedServerId) : null;
  (item || document.getElementById('serverManagerPage')).focus({ preventScroll: true });
}

function renderServerManager() {
  var list = document.getElementById('serverManagerList');
  var details = document.getElementById('serverDetails');
  if (!list || !details) return;
  var servers = sortServersForDisplay(serversCache);
  var editingId = document.getElementById('serverId').value;
  var exists = function(id) { return servers.some(function(server) { return server.id === id; }); };
  // The server in the form was deleted in the meantime.
  if (editingId && !exists(editingId)) {
    showServerList();
    return;
  }
  if (!exists(selectedServerId)) {
    selectedServerId = exists(currentServerId) ? currentServerId : (servers.length ? servers[0].id : '');
    if (serverManagerView === 'server') serverManagerView = 'list';
  }

  var isForm = serverManagerView === 'form';
  document.getElementById('serverManager').setAttribute('data-view', servers.length || isForm ? serverManagerView : 'empty');
  document.getElementById('serverFormView').classList.toggle('hidden', !isForm);
  details.classList.toggle('hidden', isForm);

  var focus = captureFocusState(list) || captureFocusState(details);
  var openDiagnostics = details.querySelector('details[data-server-diagnostics][open]');
  var openId = openDiagnostics ? openDiagnostics.getAttribute('data-server-diagnostics') : '';
  var shownId = isForm ? editingId : selectedServerId;
  list.innerHTML = servers.map(function(server) { return renderServerListItem(server, server.id === shownId); }).join('');
  var selected = servers.find(function(server) { return server.id === selectedServerId; });
  details.innerHTML = selected
    ? renderServerPage(selected, openId === selected.id)
    : renderEmptyState({
      title: 'No server added', titleKey: 'dashboard.no_servers_title',
      body: 'Add a Fail2ban server to see its jails and banned IP addresses.', bodyKey: 'dashboard.no_servers_body'
    });
  restoreFocusState(focus);
  updateTranslations();
}

function renderServerListItem(server, isShown) {
  var id = escapeHtml(server.id);
  var name = escapeHtml(server.name || server.id);
  var state = serverStateBadge(server);
  var note = [
    state.label,
    server.isDefault ? t('servers.badge.default', 'Default') : '',
    server.restartNeeded ? t('servers.badge.restart_needed', 'Restart required') : ''
  ].filter(Boolean).join(' - ');
  return '<button type="button" id="serverItem-' + id + '" class="server-item"' + (isShown ? ' aria-current="true"' : '') + ' title="' + name + '" onclick="selectServer(\'' + id + '\')">'
    + '<span class="server-item-dot ' + state.dotClass + '"></span>'
    + '<span class="min-w-0"><span class="server-item-name">' + name + '</span><span class="server-item-note">' + escapeHtml(note) + '</span></span>'
    + '</button>';
}

function renderServerPage(server, detailsOpen) {
  var id = escapeHtml(server.id);
  var reason = !server.enabled && server.disabledReason && !isSSHHostKeyError(server.disabledReason) ? server.disabledReason : '';
  return '<div class="flex flex-wrap items-baseline gap-2">'
    + '<h4 class="text-lg font-semibold text-gray-900 min-w-0 break-words">' + escapeHtml(server.name || server.id) + '</h4>'
    + (server.isDefault ? '<span class="text-xs font-semibold text-blue-600" data-i18n="servers.badge.default">Default</span>' : '')
    + (server.restartNeeded ? '<span class="text-xs font-semibold text-yellow-600" data-i18n="servers.badge.restart_needed">Restart required</span>' : '')
    + '</div>'
    + (server.enabled ? '' : '<p class="mt-2 text-xs font-semibold text-gray-500" data-i18n="servers.badge.disabled">Disabled</p>')
    + (reason ? '<p class="mt-1 text-xs text-red-600 break-words">' + escapeHtml(t('servers.card.disabled_reason', 'Disabled reason')) + ': ' + escapeHtml(reason) + '</p>' : '')
    + renderServerHealthDetails(server, detailsOpen)
    + '<div class="server-actions">' + renderServerActions(server) + '</div>'
    + '<dl>' + serverDetailRows(server).map(function(row) {
      return '<div class="server-row"><dt data-i18n="' + row[0] + '">' + row[1] + '</dt><dd>' + escapeHtml(row[2]) + '</dd></div>';
    }).join('') + '</dl>'
    + '<p class="server-delete"><button type="button" class="btn-link btn-link-danger" onclick="deleteServer(\'' + id + '\')" data-i18n="servers.confirm.delete_title">Delete server</button></p>';
}

function renderServerActions(server) {
  var id = escapeHtml(server.id);
  var isLocal = server.type === 'local';
  var html = '';
  if (server.hostKeyError && server.hostKeyFingerprint) {
    html += '<button type="button" id="serverAcceptHostKey" class="btn btn-danger-quiet" onclick="acceptHostKey(\'' + id + '\')" data-i18n="servers.actions.accept_hostkey">Accept new host key</button>';
  }
  html += '<button type="button" id="serverEdit" class="btn btn-secondary" onclick="editServer(\'' + id + '\')" data-i18n="servers.actions.edit">Edit</button>'
    + '<button type="button" id="serverTest" class="btn btn-secondary" onclick="testServerConnection(\'' + id + '\')" data-i18n="servers.actions.test">Test connection</button>';
  if (server.enabled) {
    html += '<button type="button" id="serverRestart" class="btn btn-secondary" onclick="restartFail2banServer(\'' + id + '\')"' + (isLocal
      ? ' data-i18n="servers.actions.reload" data-i18n-title="servers.actions.reload_tooltip" title="' + escapeHtml(t('servers.actions.reload_tooltip', 'For local connectors, only a configuration reload is possible via the socket connection. The container cannot restart the Fail2ban service using systemctl. To perform a full restart, run \'systemctl restart fail2ban\' directly on the host system.')) + '">Reload Fail2ban'
      : ' data-i18n="servers.actions.restart">Restart Fail2ban') + '</button>';
  }
  return html + '<button type="button" id="serverToggle" class="btn btn-secondary" onclick="setServerEnabled(\'' + id + '\', ' + !server.enabled + ')" '
    + (server.enabled ? 'data-i18n="servers.actions.disable">Disable' : 'data-i18n="servers.actions.enable">Enable') + '</button>';
}

// Saved values as [text key, fallback, value]. Empty values are left out.
function serverDetailRows(server) {
  var type = server.type || 'local';
  var typeText = type === 'agent' ? t('servers.type.agent', 'API agent')
    : type === 'ssh' ? t('servers.type.ssh', 'SSH') : t('servers.type.local', 'Local (same host)');
  var rows = [['servers.form.type', 'Connection type', typeText]];
  if (type === 'agent') rows.push(['servers.form.agent_url', 'Agent URL', server.agentUrl]);
  if (type === 'ssh') {
    var tunnel = server.reverseTunnelEnabled ? t('servers.value.on', 'On') : t('servers.value.off', 'Off');
    if (server.reverseTunnelEnabled && server.tunnelPort) tunnel += ' - ' + t('servers.form.port', 'Port') + ' ' + server.tunnelPort;
    rows.push(
      ['servers.form.host', 'Hostname / IP', server.host && server.port ? server.host + ':' + server.port : server.host],
      ['servers.form.ssh_user', 'SSH user', server.sshUser],
      ['servers.form.select_key', 'Private key', server.sshKeyPath],
      ['servers.form.reverse_tunnel', 'Reverse tunnel', tunnel]
    );
  }
  if (type === 'local') rows.push(['servers.form.hostname', 'Server hostname', server.hostname]);
  // A path only gets a line when it differs from the default.
  if (type !== 'agent' && server.socketPath !== '/var/run/fail2ban/fail2ban.sock') rows.push(['servers.form.socket_path', 'Fail2ban socket path', server.socketPath]);
  if (type === 'local' && server.configPath !== '/etc/fail2ban') rows.push(['servers.form.config_path', 'Fail2ban configuration mount path', server.configPath]);
  rows.push(['servers.form.tags', 'Tags', (server.tags || []).join(', ')], ['servers.card.server_id', 'Server-ID', server.id]);
  return rows.filter(function(row) { return row[2]; });
}

function setCurrentServer(serverId) {
  if (!serverId) {
    currentServerId = null;
    currentServer = null;
  } else {
    var next = serversCache.find(function(s) { return s.id === serverId && s.enabled; });
    currentServer = next || null;
    currentServerId = currentServer ? currentServer.id : null;
  }
  // We remember the manual choice so it can be autoselected after page reload
  if (currentServerId) {
    setStoredServerId(currentServerId);
  } else {
    clearStoredServerId();
  }
  jailBannedState = {};
  latestSummary = typeof summariesByServer !== 'undefined' && summariesByServer[currentServerId] || null;
  latestSummaryServerId = currentServerId;
  latestSummaryError = latestSummary && latestSummary.staleReason || null;
  latestServerInsights = null;
  renderServerState();
  renderDashboard();
  refreshData({ silent: true });
}

// =========================================================================
//  Server manager form actions
// =========================================================================

function newServer() {
  serverEditorRevision++;
  markModalSaved('serverManagerModal');
  document.getElementById('serverId').value = '';
  document.getElementById('serverName').value = '';
  document.getElementById('serverType').value = 'local';
  document.getElementById('serverHost').value = '';
  document.getElementById('serverPort').value = '';
  document.getElementById('serverSocket').value = '/var/run/fail2ban/fail2ban.sock';
  document.getElementById('serverConfigPath').value = '';
  document.getElementById('serverHostname').value = '';
  document.getElementById('serverSSHUser').value = '';
  document.getElementById('serverSSHKey').value = '';
  document.getElementById('serverAgentUrl').value = '';
  document.getElementById('serverAgentSecret').value = '';
  document.getElementById('serverTags').value = '';
  document.getElementById('serverDefault').checked = false;
  document.getElementById('serverEnabled').checked = false;
  document.getElementById('serverReverseTunnel').checked = false;
  document.getElementById('serverTunnelPort').value = '';
  populateSSHKeySelect(sshKeysCache || [], '');
  onServerTypeChange('local');
  setI18nText(document.getElementById('serverFormTitle'), 'servers.form.new_server', 'New server');
  setServerManagerView('form');
}

function editServer(serverId) {
  var server = serversCache.find(function(s) { return s.id === serverId; });
  if (!server) return;
  serverEditorRevision++;
  markModalSaved('serverManagerModal');
  document.getElementById('serverId').value = server.id || '';
  document.getElementById('serverName').value = server.name || '';
  document.getElementById('serverType').value = server.type || 'local';
  document.getElementById('serverHost').value = server.host || '';
  document.getElementById('serverPort').value = server.port || '';
  document.getElementById('serverSocket').value = server.socketPath || '/var/run/fail2ban/fail2ban.sock';
  document.getElementById('serverConfigPath').value = server.configPath || '/etc/fail2ban';
  document.getElementById('serverHostname').value = server.hostname || '';
  document.getElementById('serverSSHUser').value = server.sshUser || '';
  document.getElementById('serverSSHKey').value = server.sshKeyPath || '';
  document.getElementById('serverAgentUrl').value = server.agentUrl || '';
  document.getElementById('serverAgentSecret').value = server.agentSecret || '';
  document.getElementById('serverTags').value = (server.tags || []).join(',');
  document.getElementById('serverDefault').checked = !!server.isDefault;
  document.getElementById('serverEnabled').checked = !!server.enabled;
  document.getElementById('serverReverseTunnel').checked = !!server.reverseTunnelEnabled;
  document.getElementById('serverTunnelPort').value = server.tunnelPort || '';
  onServerTypeChange(server.type || 'local');
  setI18nText(document.getElementById('serverFormTitle'), 'servers.form.edit_server', 'Edit server');
  selectedServerId = server.id;
  setServerManagerView('form');
}

// The port belongs to the tunnel, and the tunnel only to SSH.
function onReverseTunnelToggle() {
  var isUsed = document.getElementById('serverType').value === 'ssh' && document.getElementById('serverReverseTunnel').checked;
  document.getElementById('serverTunnelPortGroup').classList.toggle('hidden', !isUsed);
}

function onServerTypeChange(type) {
  serverEditorRevision++;
  document.querySelectorAll('[data-server-fields]').forEach(function(el) {
    var values = (el.getAttribute('data-server-fields') || '').split(/\s+/);
    if (values.indexOf(type) !== -1) {
      el.classList.remove('hidden');
    } else {
      el.classList.add('hidden');
    }
  });
  onReverseTunnelToggle();
  var enabledToggle = document.getElementById('serverEnabled');
  if (!enabledToggle) return;
  var isEditing = !!document.getElementById('serverId').value;
  updateLocalConnectorGuidance(type, isEditing);
  if (!isEditing) {
    enabledToggle.checked = type !== 'local';
  }
  if (type === 'ssh') {
    var portInput = document.getElementById('serverPort');
    if (!isEditing && portInput && !portInput.value.trim()) {
      portInput.value = '22';
    }
    var revision = serverEditorRevision;
    var selectedKey = document.getElementById('serverSSHKey').value;
    loadSSHKeys().then(function(keys) {
      if (revision === serverEditorRevision && document.getElementById('serverType').value === 'ssh'
          && document.getElementById('serverSSHKey').value === selectedKey) {
        populateSSHKeySelect(keys, selectedKey);
      }
    });
  } else if (!isEditing && type === 'agent') {
    var sshPortInput = document.getElementById('serverPort');
    if (sshPortInput) {
      sshPortInput.value = '';
    }
  } else if (!isEditing) {
    populateSSHKeySelect([], '');
  }
}

function normalizeAgentUrlInput(raw) {
  var val = (raw || '').trim();
  if (!val) return '';
  if (val.indexOf('://') !== -1) {
    return val;
  }
  try {
    var parsed = new URL('http://' + val);
    if (!parsed.port) {
      parsed.port = '9700';
    }
    return parsed.toString();
  } catch (e) {
    return val;
  }
}

function normalizePathForCompare(value) {
  var trimmed = (value || '').trim();
  if (!trimmed) return '';
  return trimmed.replace(/\/+$/, '') || '/';
}

function normalizeNameForCompare(value) {
  return (value || '').trim().toLowerCase();
}

function getOtherLocalServers(currentId) {
  return (serversCache || []).filter(function(server) {
    return (server.type || '').toLowerCase() === 'local' && server.id !== currentId;
  });
}

function updateLocalConnectorGuidance(type, isEditing) {
  var configPathGroup = document.getElementById('serverConfigPathGroup');
  var configPathInput = document.getElementById('serverConfigPath');
  var currentId = document.getElementById('serverId').value;
  var otherLocalCount = getOtherLocalServers(currentId).length;
  var showConfigPath = type === 'local' && (isEditing || otherLocalCount > 0);

  if (configPathGroup) {
    configPathGroup.classList.toggle('hidden', !showConfigPath);
  }
  if (configPathInput && !showConfigPath && !configPathInput.value.trim()) {
    configPathInput.value = '/etc/fail2ban';
  }
}

function submitServerForm(event) {
  event.preventDefault();
  var editingId = document.getElementById('serverId').value || '';
  var payload = {
    id: editingId || undefined,
    name: document.getElementById('serverName').value.trim(),
    type: document.getElementById('serverType').value,
    host: document.getElementById('serverHost').value.trim(),
    port: document.getElementById('serverPort').value ? parseInt(document.getElementById('serverPort').value, 10) : undefined,
    socketPath: document.getElementById('serverSocket').value.trim(),
    configPath: document.getElementById('serverConfigPath').value.trim(),
    hostname: document.getElementById('serverHostname').value.trim(),
    sshUser: document.getElementById('serverSSHUser').value.trim(),
    sshKeyPath: document.getElementById('serverSSHKey').value.trim(),
    agentUrl: document.getElementById('serverAgentUrl').value.trim(),
    agentSecret: document.getElementById('serverAgentSecret').value.trim(),
    tags: document.getElementById('serverTags').value
      ? document.getElementById('serverTags').value.split(',').map(function(tag) { return tag.trim(); }).filter(Boolean)
      : [],
    enabled: document.getElementById('serverEnabled').checked,
    reverseTunnelEnabled: document.getElementById('serverReverseTunnel').checked,
    tunnelPort: document.getElementById('serverTunnelPort').value ? parseInt(document.getElementById('serverTunnelPort').value, 10) : 0
  };
  if (payload.type === 'ssh' && payload.tunnelPort && (payload.tunnelPort < 1024 || payload.tunnelPort > 65535)) {
    showToast(t('servers.validation.tunnel_port_range', 'Tunnel port must be between 1024 and 65535.'), 'error');
    return;
  }
  var nameKey = normalizeNameForCompare(payload.name);
  if (!nameKey) {
    showToast(t('servers.validation.name_required', 'Server name is required.'), 'error');
    return;
  }
  var duplicateName = (serversCache || []).some(function(server) {
    return server.id !== editingId && normalizeNameForCompare(server.name || '') === nameKey;
  });
  if (duplicateName) {
    showToast(t('servers.validation.duplicate_name', 'A server with this name already exists.'), 'error');
    return;
  }

  if (payload.type === 'local') {
    var socketKey = normalizePathForCompare(payload.socketPath || '/var/run/fail2ban/fail2ban.sock');
    var configKey = normalizePathForCompare(payload.configPath || '/etc/fail2ban');
    var localConflicts = getOtherLocalServers(editingId);
    var socketConflict = localConflicts.some(function(server) {
      return normalizePathForCompare(server.socketPath || '/var/run/fail2ban/fail2ban.sock') === socketKey;
    });
    if (socketConflict) {
      showToast(t('servers.validation.duplicate_socket', 'A local connector with this socket path already exists.'), 'error');
      return;
    }
    var configConflict = localConflicts.some(function(server) {
      return normalizePathForCompare(server.configPath || '/etc/fail2ban') === configKey;
    });
    if (configConflict) {
      showToast(t('servers.validation.duplicate_config_path', 'A local connector with this configuration path already exists.'), 'error');
      return;
    }
  }

  showLoading(true);
  if (!payload.socketPath) delete payload.socketPath;
  if (!payload.configPath) delete payload.configPath;
  if (!payload.hostname) delete payload.hostname;
  if (!payload.agentUrl) delete payload.agentUrl;
  if (!payload.agentSecret) delete payload.agentSecret;
  if (!payload.sshUser) delete payload.sshUser;
  if (!payload.sshKeyPath) delete payload.sshKeyPath;
  if (document.getElementById('serverDefault').checked) {
    payload.isDefault = true;
  }

  if (payload.type !== 'local' && payload.type !== 'ssh') {
    delete payload.socketPath;
  }
  if (payload.type !== 'local') {
    delete payload.configPath;
  }
  if (payload.type !== 'ssh') {
    delete payload.sshUser;
    delete payload.sshKeyPath;
    delete payload.reverseTunnelEnabled;
    delete payload.tunnelPort;
  }
  if (payload.type !== 'agent') {
    delete payload.agentUrl;
    delete payload.agentSecret;
  } else {
    payload.agentUrl = normalizeAgentUrlInput(payload.agentUrl);
    if (!payload.agentUrl || !payload.agentSecret) {
      showToast(t('servers.validation.agent_required', 'Agent URL and Agent secret are required for API agent servers.'), 'error');
      showLoading(false);
      return;
    }
    delete payload.host;
    delete payload.port;
  }

  fetch(appPath('/api/servers'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  })
    .then(function(res) { return res.json(); })
    .then(function(data) {
      if (data.error) {
        showToast(formatApiError(data, 'servers.toast.save_error', 'Error saving server'), 'error');
        return;
      }
      showToast(t('servers.form.success', 'Server saved successfully.'), 'success');
      markModalSaved('serverManagerModal');
      showServerResponseWarnings(data);
      var saved = data.server || {};
      currentServerId = saved.id || currentServerId;
      return reloadServerViews().then(function() { showServer(saved.id || editingId); });
    })
    .catch(function(err) {
      showToast(t('servers.toast.save_error', 'Error saving server') + ': ' + err.message, 'error');
    })
    .finally(function() {
      showLoading(false);
    });
}

// Shows the optional warnings a server save/test response may carry.
function showServerResponseWarnings(data) {
  var hostKeyBlocked = data.hostKeyError || isSSHHostKeyError(data.actionFileWarning);
  if (data.jailLocalWarning) {
    showToast(t('servers.jail_local_warning', 'Warning: jail.local is not managed by Fail2ban-UI. Move each jail into its own file under jail.d/ and delete jail.local so Fail2ban-UI can recreate it (hit once save on the settings page to write the file). See docs for permissions.'), 'warning', 12000);
  }
  if (data.actionFileWarning && !isSSHHostKeyError(data.actionFileWarning)) {
    showToast(data.actionFileWarning, 'warning', 12000);
  }
  if (hostKeyBlocked) {
    showToast(t('servers.errors.host_key_changed', 'The SSH host key of this server has changed. Verify the new fingerprint before accepting it.'), 'warning', 12000);
  }
}

function populateSSHKeySelect(keys, selected) {
  var select = document.getElementById('serverSSHKeySelect');
  if (!select) return;
  var options = '<option value="" data-i18n="servers.form.select_key_placeholder">Other file…</option>';
  var selectedInList = false;
  if (keys && keys.length) {
    keys.forEach(function(key) {
      var safe = escapeHtml(key);
      if (selected && key === selected) {
        selectedInList = true;
      }
      options += '<option value="' + safe + '">' + safe + '</option>';
    });
  } else {
    options += '<option value="" disabled data-i18n="servers.form.no_keys">No SSH keys found; enter path manually</option>';
  }
  if (selected && !selectedInList) {
    var safeSelected = escapeHtml(selected);
    options += '<option value="' + safeSelected + '">' + safeSelected + '</option>';
  }
  select.innerHTML = options;
  if (selected) {
    select.value = selected;
  } else {
    select.value = '';
  }
  updateTranslations();
  syncSSHKeyPathField();
  initSSHKeySelectHandler();
}

// The path is only typed for a file that the list does not have.
function syncSSHKeyPathField() {
  document.getElementById('serverSSHKeyPathGroup').classList.toggle('hidden', !!document.getElementById('serverSSHKeySelect').value);
}

var _sshKeySelectHandlerBound = false;
function initSSHKeySelectHandler() {
  if (_sshKeySelectHandlerBound) return;
  var select = document.getElementById('serverSSHKeySelect');
  if (!select) return;
  _sshKeySelectHandlerBound = true;
  select.addEventListener('change', function() {
    var input = document.getElementById('serverSSHKey');
    if (!input) return;
    if (select.value) {
      input.value = select.value;
    }
    syncSSHKeyPathField();
  });
}

function loadSSHKeys() {
  if (sshKeysCache !== null) {
    return Promise.resolve(sshKeysCache);
  }
  return fetch(appPath('/api/ssh/keys'))
    .then(function(res) { return res.json(); })
    .then(function(data) {
      sshKeysCache = data.keys || [];
      return sshKeysCache;
    })
    .catch(function(err) {
      console.error('Error loading SSH keys:', err);
      sshKeysCache = [];
      return sshKeysCache;
    });
}

// =========================================================================
//  Server Actions
// =========================================================================

function setServerEnabled(serverId, enabled) {
  var server = serversCache.find(function(s) { return s.id === serverId; });
  if (!server) {
    return;
  }
  var payload = Object.assign({}, server, { enabled: enabled });
  showLoading(true);
  fetch(appPath('/api/servers'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  })
    .then(function(res) { return res.json(); })
    .then(function(data) {
      if (data.error) {
        showToast(formatApiError(data, 'servers.toast.save_error', 'Error saving server'), 'error');
        return;
      }
      if (!enabled) {
        if (getStoredServerId() === serverId) {
          clearStoredServerId();
        }
        if (currentServerId === serverId) {
          currentServerId = null;
          currentServer = null;
        }
      }
      showServerResponseWarnings(data);
      return reloadServerViews();
    })
    .catch(function(err) {
      showToast(t('servers.toast.save_error', 'Error saving server') + ': ' + err.message, 'error');
    })
    .finally(function() {
      showLoading(false);
    });
}

function testServerConnection(serverId) {
  if (!serverId) return;
  showLoading(true);
  return fetch(appPath('/api/servers/' + encodeURIComponent(serverId) + '/test'), {
    method: 'POST'
  })
    .then(function(res) { return res.json(); })
    .then(function(data) {
      if (data.error) {
        if (data.hostKeyError || data.messageKey === 'servers.errors.host_key_changed' || isSSHHostKeyError(data.error)) {
          showToast(t('servers.errors.host_key_changed', 'The SSH host key of this server has changed. Verify the new fingerprint before accepting it.'), 'warning', 12000);
          return refreshServerHealth();
        }
        showToast(formatApiError(data, 'servers.actions.test_failure', 'Connection failed'), 'error');
        return;
      }
      showToast(apiMessage(data, 'servers.actions.test_success', 'Connection successful'), 'success');
      showServerResponseWarnings(data);
    })
    .catch(function(err) {
      showToast(t('servers.actions.test_failure', 'Connection failed') + ': ' + err.message, 'error');
    })
    .finally(function() {
      showLoading(false);
    });
}

function acceptHostKey(serverId) {
  var server = serversCache.find(function(s) { return s.id === serverId; });
  if (!server || !server.hostKeyFingerprint) {
    showToast(t('servers.actions.accept_hostkey_failed', 'Failed to accept the new host key'), 'error');
    return;
  }
  var message = t('servers.confirm.accept_hostkey',
    'Only accept this host key if you have verified the fingerprint on the server (ssh-keygen -lf /etc/ssh/ssh_host_*.pub). Accept and trust this new SSH host key?');
  return confirmAction({
    title: t('servers.confirm.accept_hostkey_title', 'Accept new SSH host key'),
    message: message + '\n\n' + server.hostKeyFingerprint,
    confirmLabel: t('servers.actions.accept_hostkey', 'Accept new host key'),
    danger: true
  }).then(function(confirmed) {
    if (!confirmed) return;
    showLoading(true);
    return fetch(appPath('/api/servers/' + encodeURIComponent(serverId) + '/hostkey/accept'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fingerprint: server.hostKeyFingerprint })
    })
      .then(function(res) { return res.json(); })
      .then(function(data) {
        if (data.error) {
          showToast(formatApiError(data, 'servers.actions.accept_hostkey_failed', 'Failed to accept the new host key'), 'error');
          return loadServers().then(function() { renderServerManager(); });
        }
        return reloadServerViews().then(function() {
          showToast(t('servers.actions.accept_hostkey_success', 'New host key accepted and stored'), 'success');
        });
      })
      .catch(function(err) {
        showToast(t('servers.actions.accept_hostkey_failed', 'Failed to accept the new host key') + ': ' + err.message, 'error');
      })
      .finally(function() {
        showLoading(false);
      });
  });
}

function deleteServer(serverId) {
  if (!serverId || !serversCache.some(function(server) { return server.id === serverId; })) return;
  var server = serversCache.find(function(s) { return s.id === serverId; });
  return confirmAction({
    title: t('servers.confirm.delete_title', 'Delete server'),
    message: t('servers.actions.delete_confirm', 'Delete the server "{name}" from Fail2ban-UI?').replace('{name}', server.name || server.id),
    confirmLabel: t('servers.confirm.delete_title', 'Delete server'),
    danger: true
  }).then(function(confirmed) {
    if (!confirmed) return;
    showLoading(true);
    return fetch(appPath('/api/servers/' + encodeURIComponent(serverId)), { method: 'DELETE' })
      .then(function(res) { return res.json(); })
      .then(function(data) {
        if (data.error) {
          showToast(formatApiError(data, 'servers.toast.delete_error', 'Error deleting server'), 'error');
          return;
        }
        if (getStoredServerId() === serverId) {
          clearStoredServerId();
        }
        if (currentServerId === serverId) {
          currentServerId = null;
          currentServer = null;
        }
        return reloadServerViews().then(function() {
          focusServerManagerView();
          showToast(t('servers.actions.delete_success', 'Server removed'), 'success');
        });
      })
      .catch(function(err) {
        showToast(t('servers.toast.delete_error', 'Error deleting server') + ': ' + err.message, 'error');
      })
      .finally(function() {
        showLoading(false);
      });
  });
}

function restartFail2banServer(serverId) {
  if (!serverId) {
    showToast(t('servers.toast.none_selected', 'No server selected'), 'error');
    return;
  }
  var server = serversCache.find(function(s) { return s.id === serverId; });
  var isLocal = server && server.type === 'local';
  var confirmMsg = (isLocal
    ? t('servers.confirm.reload_local', 'Reload the Fail2ban configuration on "{name}" now? The service keeps running.')
    : t('servers.confirm.restart_remote', 'Restart Fail2ban on "{name}" now? While Fail2ban restarts, it reads no logs and bans no IP addresses. The restart takes some time.'))
    .replace('{name}', server ? (server.name || server.id) : serverId);
  var actionLabel = isLocal ? t('servers.actions.reload', 'Reload Fail2ban') : t('servers.actions.restart', 'Restart Fail2ban');
  return confirmAction({
    title: actionLabel,
    message: confirmMsg,
    confirmLabel: actionLabel
  }).then(function(confirmed) {
    if (!confirmed) return;
    return fetch(appPath('/api/fail2ban/restart?serverId=' + encodeURIComponent(serverId)), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    })
      .then(readJsonResponse)
      .then(function(data) {
        if (data.error) {
          showToast(formatApiError(data, 'servers.toast.restart_failed', 'Failed to restart Fail2ban'), 'error');
          return;
        }
        var mode = data.mode || 'restart';
        var key, fallback;
        if (mode === 'reload') {
          key = 'restart_banner.reload_success';
          fallback = 'Fail2ban configuration reloaded successfully';
        } else {
          key = 'restart_banner.restart_success';
          fallback = 'Fail2ban service restarted and passed health check';
        }
        return loadServers().then(function() {
          if (!data.operationId) showToast(t(key, fallback), 'success');
          return refreshData({ silent: true });
        });
      })
      .catch(function(err) {
        if (!err.operation) showToast(t('servers.toast.restart_failed', 'Failed to restart Fail2ban') + ': ' + err.message, 'error');
      });
  });
}
