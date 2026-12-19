"use strict";
// Dashboard data fetching and rendering.

var threatIntelProvider = 'none';
var dashboardRenderScheduled = false;

// life-saver if it should somehow happen that a race or function wants to render multible times.
function scheduleRender() {
  if (dashboardRenderScheduled) {
    return;
  }
  dashboardRenderScheduled = true;
  var raf = (typeof requestAnimationFrame === 'function')
    ? requestAnimationFrame
    : function(cb) { setTimeout(cb, 0); };
  raf(function() {
    dashboardRenderScheduled = false;
    renderDashboard();
  });
}

// =========================================================================
//  Data Fetching
// =========================================================================

function refreshData(options) {
  options = options || {};
  var enabledServers = serversCache.filter(function(s) { return s.enabled; });
  var summaryPromise;
  if (!serversCache.length || !enabledServers.length || !currentServerId) {
    latestSummary = null;
    latestSummaryError = null;
    summaryPromise = Promise.resolve();
  } else {
    summaryPromise = fetchSummaryData();
  }

  if (!options.silent) {
    Object.keys(jailBannedState || {}).forEach(function(jailName) {
      if (jailBannedState[jailName]) {
        jailBannedState[jailName].lastErrorAt = 0;
      }
    });
  }

  if (!options.summaryOnly) {
    banEventsLoading = true;
    Promise.all([
      fetchBanStatisticsData(),
      fetchBanEventsData(),
      fetchBanInsightsData(),
      fetchBanEventCountries()
    ])
      .catch(function(err) {
        console.error('Error loading ban events/insights:', err);
      })
      .finally(function() {
        banEventsLoading = false;
        scheduleRender();
      });
  }

  return Promise.all(options.summaryOnly ? [summaryPromise] : [
    summaryPromise,
    fetchThreatIntelProviderData()
  ])
    .then(function() {
      scheduleRender();
    })
    .catch(function(err) {
      console.error('Error refreshing data:', err);
      latestSummaryError = err ? String(err.message || err) : t('common.unknown_error', 'Unknown error');
      scheduleRender();
    });
}

function fetchThreatIntelProviderData() {
  return getSettings()
    .then(function(data) {
      var provider = data && data.threatIntel && data.threatIntel.provider
        ? String(data.threatIntel.provider).toLowerCase()
        : 'none';
      threatIntelProvider = provider;
    })
    .catch(function() {
      threatIntelProvider = 'none';
    });
}

function fetchBanStatisticsData() {
  return fetch(appPath('/api/events/bans/stats'))
    .then(function(res) { return res.json(); })
    .then(function(data) {
      latestBanStats = data && data.counts ? data.counts : {};
    })
    .catch(function(err) {
      console.error('Error fetching ban statistics:', err);
      latestBanStats = latestBanStats || {};
    });
}

var summariesByServer = Object.create(null);
var summaryRequests = Object.create(null);
var summaryRefreshTimer = null;
var summaryPollingEnabled = true;

function applySelectedSummary(serverId) {
  if (serverId !== currentServerId) return;
  var next = summariesByServer[serverId];
  var changed = next && (!latestSummary || latestSummary.serverId !== serverId ||
    next.observedAt !== latestSummary.observedAt || next.available !== latestSummary.available ||
    next.staleReason !== latestSummary.staleReason);
  if (next && (!latestSummary || next.observedAt !== latestSummary.observedAt)) jailBannedState = {};
  latestSummary = summariesByServer[serverId] || null;
  latestSummaryServerId = serverId;
  latestSummaryError = latestSummary && latestSummary.staleReason || null;
  jailLocalWarning = !!(latestSummary && latestSummary.jailLocalWarning);
  if (changed && typeof openManageJailsModal === 'function') {
    var modal = document.getElementById('manageJailsModal');
    if (modal && !modal.classList.contains('hidden')) openManageJailsModal({ silent: true });
  }
}

function fetchSummaryData() {
  var serverId = currentServerId;
  if (!serverId || !summaryPollingEnabled) return Promise.resolve();
  if (summaryRequests[serverId]) return summaryRequests[serverId];
  clearTimeout(summaryRefreshTimer);
  var url = appPath('/api/summary?serverId=' + encodeURIComponent(serverId));
  summaryRequests[serverId] = fetch(url)
    .then(readJsonResponse)
    .then(function(data) {
      if (!data || data.error) throw new Error(formatApiError(data, 'dashboard.errors.summary_failed', 'Failed to load summary from server.'));
      if (data.serverId && data.serverId !== serverId) throw new Error(t('common.invalid_response', 'Unexpected response from the server'));
      data.serverId = serverId;
      var cached = summariesByServer[serverId];
      if (data.available === false && cached && cached.available !== false) {
        data = Object.assign({}, cached, { stale: true, refreshing: data.refreshing, staleReason: data.staleReason || data.message || '' });
      }
      summariesByServer[serverId] = data;
    })
    .catch(function(err) {
      var cached = summariesByServer[serverId];
      summariesByServer[serverId] = Object.assign({}, cached || { serverId: serverId, available: false, jails: null }, {
        stale: true, refreshing: false, staleReason: err.message || String(err)
      });
    })
    .finally(function() {
      delete summaryRequests[serverId];
      if (currentServerId !== serverId) return;
      applySelectedSummary(serverId);
      scheduleRender();
      if (typeof updateJailChangeProgress === 'function') updateJailChangeProgress();
      var snapshot = summariesByServer[serverId];
      if (summaryPollingEnabled) summaryRefreshTimer = setTimeout(fetchSummaryData, snapshot && (snapshot.refreshing || snapshot.available === false) ? 3000 : 15000);
    });
  return summaryRequests[serverId];
}

function summaryStatusFailed(summary) {
  if (!summary || summary.staleReason === 'operation_in_progress') return false;
  return !!(summary.refreshError || summary.error || (summary.staleReason &&
    ['initializing', 'refresh_pending'].indexOf(summary.staleReason) === -1));
}

function renderSummaryStatus(summary) {
  // Routine refreshes and running changes need no dashboard notice. Keep the
  // last received numbers visible, and explain only an actual connection error.
  if (!summaryStatusFailed(summary) || summary.available === false) return '';
  return '<p class="mb-4 text-sm text-yellow-700" role="status">'
    + escapeHtml(t('dashboard.status.connection_lost', 'Server not responding. Showing the last received data.'))
    + '</p>';
}

function normalizeJailBannedState(summary) {
  var nextState = {};
  var existing = jailBannedState || {};
  var jails = summary && Array.isArray(summary.jails) ? summary.jails : [];
  var activeQuery = (bannedIPsFilterText || '').trim();
  jails.forEach(function(jail) {
    var jailName = jail && jail.jailName ? String(jail.jailName) : '';
    if (!jailName) {
      return;
    }
    var prev = existing[jailName];
    var preview = Array.isArray(jail.bannedIPs) ? jail.bannedIPs : null;
    var canSeed = !activeQuery && preview !== null &&
      (!prev || (!prev.loading && prev.ips.length <= preview.length));
    if (canSeed) {
      var total = typeof jail.totalBanned === 'number' ? jail.totalBanned : preview.length;
      nextState[jailName] = {
        ips: preview.slice(),
        total: total,
        hasMore: total > preview.length,
        loading: false,
        loadedQuery: '',
        error: null,
        lastErrorAt: 0
      };
      return;
    }
    if (prev) {
      nextState[jailName] = prev;
      return;
    }
    nextState[jailName] = {
      ips: [],
      total: 0,
      hasMore: false,
      loading: false,
      loadedQuery: null,
      error: null,
      lastErrorAt: 0
    };
  });
  jailBannedState = nextState;
}

function getJailBannedState(jailName) {
  if (!jailBannedState[jailName]) {
    jailBannedState[jailName] = {
      ips: [],
      total: 0,
      hasMore: false,
      loading: false,
      loadedQuery: null,
      error: null,
      lastErrorAt: 0
    };
  }
  return jailBannedState[jailName];
}

function buildJailBannedQuery(jailName, offset, limit) {
  var cappedLimit = Math.min(Math.max(limit || JAIL_BANNED_PAGE_SIZE, 1), JAIL_BANNED_MAX_LIMIT);
  var params = [
    'limit=' + encodeURIComponent(cappedLimit),
    'offset=' + encodeURIComponent(Math.max(offset || 0, 0))
  ];
  var query = (bannedIPsFilterText || '').trim();
  if (query) {
    params.push('q=' + encodeURIComponent(query));
  }
  var path = '/api/jails/' + encodeURIComponent(jailName) + '/banned?' + params.join('&');
  return withServerParam(path);
}

function isActiveBannedSearchToken(token) {
  return !token || token === bannedSearchRequestToken;
}

function setJailsSearchLoadingState(active) {
  isBannedSearchLoading = !!active;
  var wrapper = document.getElementById('jailsTableBody');
  if (!wrapper) {
    return;
  }
  wrapper.classList.toggle('opacity-60', isBannedSearchLoading);
  wrapper.classList.toggle('pointer-events-none', isBannedSearchLoading);
  wrapper.setAttribute('aria-busy', isBannedSearchLoading ? 'true' : 'false');
}

function updateSearchLoadingCounter(delta) {
  bannedSearchPendingCount += delta;
  if (bannedSearchPendingCount < 0) {
    bannedSearchPendingCount = 0;
  }
  setJailsSearchLoadingState(bannedSearchPendingCount > 0);
}

function summaryMatchesCurrentServer() {
  if (!latestSummaryServerId || !currentServerId) {
    return true;
  }
  return latestSummaryServerId === currentServerId;
}

function fetchJailBannedIPs(jailName, options) {
  if (!summaryMatchesCurrentServer()) {
    return Promise.resolve();
  }
  options = options || {};
  var serverId = currentServerId;
  var append = options.append === true;
  var searchToken = options.searchToken || null;
  var skipCellRender = options.skipCellRender === true;
  var state = getJailBannedState(jailName);
  var activeQuery = (bannedIPsFilterText || '').trim();
  if (state.loading) {
    return Promise.resolve();
  }
  state.loading = true;
  state.error = null;
  var offset = append ? state.ips.length : 0;
  var url = buildJailBannedQuery(jailName, offset, JAIL_BANNED_PAGE_SIZE);
  return fetch(url)
    .then(readJsonResponse)
    .then(function(data) {
      if (serverId !== currentServerId || !isActiveBannedSearchToken(searchToken)) {
        return;
      }
      if (!data || data.available === false || data.error) throw new Error(data && data.error || t('dashboard.banned.unavailable', 'Banned IPs are not available yet.'));
      var ips = Array.isArray(data && data.bannedIPs) ? data.bannedIPs : [];
      if (append) {
        state.ips = state.ips.concat(ips);
      } else {
        state.ips = ips;
      }
      state.total = typeof data.total === 'number' ? data.total : state.ips.length;
      state.hasMore = data && data.hasMore === true;
      state.loadedQuery = activeQuery;
      state.stale = !!data.stale;
      state.observedAt = data.observedAt;
      state.error = data && data.error ? formatApiError(data, '', '') : null;
      state.lastErrorAt = state.error ? Date.now() : 0;
    })
    .catch(function(err) {
      if (serverId !== currentServerId || !isActiveBannedSearchToken(searchToken)) {
        return;
      }
      state.error = err ? String(err.message || err) : t('common.unknown_error', 'Unknown error');
      state.lastErrorAt = Date.now();
      state.loadedQuery = activeQuery;
    })
    .finally(function() {
      state.loading = false;
      if (serverId !== currentServerId || !isActiveBannedSearchToken(searchToken)) {
        return;
      }
      if (!skipCellRender) {
        renderJailBannedCell(jailName);
      }
    });
}

function loadInitialJailBannedPages(summary) {
  if (!summaryMatchesCurrentServer() || (summary && (summary.stale || summary.available === false))) {
    return;
  }
  var jails = summary && Array.isArray(summary.jails) ? summary.jails : [];
  jails.forEach(function(jail) {
    var jailName = jail && jail.jailName ? String(jail.jailName) : '';
    if (!jailName) {
      return;
    }
    var state = getJailBannedState(jailName);
    var activeQuery = (bannedIPsFilterText || '').trim();
    if (state.loading) {
      applyJailRowVisibility(jailName);
      return;
    }
    if (state.loadedQuery === activeQuery && state.ips.length > 0) {
      applyJailRowVisibility(jailName);
      return;
    }
    if (state.loadedQuery === activeQuery && state.total === 0 && !state.error) {
      applyJailRowVisibility(jailName);
      return;
    }
    if (state.error && state.lastErrorAt && (Date.now() - state.lastErrorAt < JAIL_BANNED_ERROR_RETRY_MS)) {
      applyJailRowVisibility(jailName);
      return;
    }
    fetchJailBannedIPs(jailName, { append: false });
  });
}

function fetchBanInsightsData() {
  var requestedServerId = currentServerId;
  var sevenDaysAgo = new Date(Date.now() - (7 * 24 * 60 * 60 * 1000)).toISOString();
  var sinceQuery = '?since=' + encodeURIComponent(sevenDaysAgo);
  var globalPromise = fetch(appPath('/api/events/bans/insights' + sinceQuery))
    .then(function(res) { return res.json(); })
    .then(function(data) {
      latestBanInsights = normalizeInsights(data);
    })
    .catch(function(err) {
      console.error('Error fetching ban insights:', err);
      if (!latestBanInsights) {
        latestBanInsights = normalizeInsights(null);
      }
    });
  var serverPromise;
  if (currentServerId) {
    serverPromise = fetch(withServerParam('/api/events/bans/insights' + sinceQuery))
      .then(function(res) { return res.json(); })
      .then(function(data) {
        if (currentServerId === requestedServerId) latestServerInsights = normalizeInsights(data);
      })
      .catch(function(err) {
        console.error('Error fetching server-specific ban insights:', err);
        if (currentServerId === requestedServerId) latestServerInsights = null;
      });
  } else {
    latestServerInsights = null;
    serverPromise = Promise.resolve();
  }
  return Promise.all([globalPromise, serverPromise]);
}

function fetchBanEventsData(options) {
  options = options || {};
  var append = options.append === true;
  var offset = append ? Math.min(latestBanEvents.length, BAN_EVENTS_MAX_LOADED) : 0;
  if (append && offset >= BAN_EVENTS_MAX_LOADED) {
    return Promise.resolve();
  }
  var url = buildBanEventsQuery(offset, append);
  return fetch(url)
    .then(function(res) { return res.json(); })
    .then(function(data) {
      var events = data && data.events ? data.events : [];
      if (append) {
        latestBanEvents = latestBanEvents.concat(events);
      } else {
        latestBanEvents = events;
      }
      banEventsHasMore = data.hasMore === true;
      if (offset === 0 && typeof data.total === 'number') {
        banEventsTotal = data.total;
      }
      if (wsManager && typeof wsManager.rememberBanEvent === 'function') {
        events.forEach(function(event) { wsManager.rememberBanEvent(event); });
      }
    })
    .catch(function(err) {
      console.error('Error fetching ban events:', err);
      if (!append) {
        latestBanEvents = latestBanEvents || [];
        banEventsTotal = null;
        banEventsHasMore = false;
      }
    });
}

// =========================================================================
//  Triggers Ban / Unban Actions from the dashboard
// =========================================================================

// Sends request to ban an IP in a jail.
function banIP(jail, ip) {
  var confirmMsg = t(lotrI18nKey('dashboard.ban.confirm'), 'Block IP {ip} in jail {jail}?')
    .replace('{ip}', ip)
    .replace('{jail}', jail);
  var actionServerId = currentServerId;
  var url = '/api/jails/' + encodeURIComponent(jail) + '/ban/' + encodeURIComponent(ip);
  return confirmAction({
    title: t('dashboard.ban.confirm_title', 'Block IP address'),
    message: confirmMsg,
    confirmLabel: t('dashboard.manual_block.button', 'Block IP')
  }).then(function(confirmed) {
    if (!confirmed) return false;
    return fetch(withServerParam(url), {
      method: 'POST',
      headers: serverHeaders()
    })
      .then(readJsonResponse)
      .then(function(data) {
        if (data && data.error) {
          if (!data.operationId) showToast(formatApiError(data, 'dashboard.toast.block_error', 'Error blocking IP'), 'error');
          return;
        }
        if (!data.operationId) showToast(t('dashboard.manual_block.success', 'IP blocked successfully'), 'success');
        if (currentServerId === actionServerId) refreshAfterManualAction(jail);
      })
      .catch(function(err) {
        if (!err.operation) showToast(t('dashboard.toast.block_error', 'Error blocking IP') + ': ' + err.message, 'error');
      });
  });
}

// Refreshes the sections affected by a manual ban/unban
function refreshAfterManualAction(jail) {
  return Promise.all([
    fetchSummaryData(),
    fetchJailBannedIPs(jail, { append: false }),
    fetchBanEventsData()
  ]).then(function() {
    jailListLastRefreshAt[jail] = Date.now();
    lastDashboardRefreshAt = Date.now();
    if ((bannedIPsFilterText || '').trim()) {
      updateSummaryCountersFromLatestSummary();
      updateJailRowCountersFromSummary(jail);
      renderJailBannedCell(jail);
      renderLogOverviewSection();
    } else {
      scheduleRender();
    }
  }).catch(function(err) {
    console.error('Error refreshing after manual action:', err);
  });
}

// Sends request to unban an IP from a jail.
function unbanIP(jail, ip) {
  var confirmMsg = t(lotrI18nKey('dashboard.unban.confirm'), 'Unban IP {ip} from jail {jail}?')
    .replace('{ip}', ip)
    .replace('{jail}', jail);
  var actionServerId = currentServerId;
  var url = '/api/jails/' + encodeURIComponent(jail) + '/unban/' + encodeURIComponent(ip);
  return confirmAction({
    title: t('dashboard.unban.confirm_title', 'Unban IP address'),
    message: confirmMsg,
    confirmLabel: t('dashboard.unban', 'Unban')
  }).then(function(confirmed) {
    if (!confirmed) return;
    return fetch(withServerParam(url), {
      method: 'POST',
      headers: serverHeaders()
    })
      .then(readJsonResponse)
      .then(function(data) {
        if (data && data.error) {
          if (!data.operationId) showToast(formatApiError(data, 'dashboard.toast.unban_error', 'Error unbanning IP'), 'error');
          return;
        }
        if (currentServerId === actionServerId) refreshAfterManualAction(jail);
      })
      .catch(function(err) {
        if (!err.operation) showToast(t('dashboard.toast.unban_error', 'Error unbanning IP') + ': ' + err.message, 'error');
      });
  });
}

// =========================================================================
//  Main Dashboard Rendering Function
// =========================================================================

function renderDashboard() {
  var container = document.getElementById('dashboard');
  if (!container) return;
  var focusState = captureFocusState(container);
  var enabledServers = serversCache.filter(function(s) { return s.enabled; });
  if (!enabledServers.length) {
    container.innerHTML = '<div class="bg-white rounded-lg shadow p-6 mb-6">' + renderNoServerState() + '</div>';
    updateTranslations();
    restoreFocusState(focusState);
    return;
  }
  var summary = summaryMatchesCurrentServer() ? latestSummary : null;
  if (summary && summary.jails && summary.jails.length > 0) {
    normalizeJailBannedState(summary);
  }
  var html = '';
  // Persistent warning banner when jail.local is not managed by Fail2ban-UI
  if (jailLocalWarning) {
    html += ''
      + '<div class="bg-red-100 border-l-4 border-red-500 text-red-800 px-4 py-3 rounded mb-4 flex items-start gap-3" role="alert">'
      + '  ' + renderIcon('exclamation-circle', 'mt-1 text-red-600')
      + '  <div>'
      + '    <p class="font-semibold" data-i18n="dashboard.jail_local_warning_title">jail.local not managed by Fail2ban-UI</p>'
      + '    <p class="text-sm mt-1" data-i18n="dashboard.jail_local_warning_body">The file /etc/fail2ban/jail.local on the selected server exists but is not managed by Fail2ban-UI. The callback action (ui-custom-action) is missing, which means ban/unban events will not be recorded and no email alerts will be sent. To fix this, move each jail section from jail.local into its own file under /etc/fail2ban/jail.d/ (use jailname.conf to keep a default or jailname.local to override an existing .conf). Then delete jail.local so Fail2ban-UI can create its own managed version. Ensure Fail2ban-UI has write permissions to /etc/fail2ban/  -  see the documentation for details.</p>'
      + '  </div>'
      + '</div>';
  }
  html += renderSummaryStatus(summary);
  if (latestSummaryError && !summary) {
    html += ''
      + '<div class="bg-red-100 border border-red-400 text-red-700 px-4 py-3 rounded relative mb-4">'
      + escapeHtml(latestSummaryError)
      + '</div>';
  }
  if (!summary || summary.available === false) {
    html += ''
      + '<div class="bg-white rounded-lg shadow p-6 mb-6">'
      + (summaryStatusFailed(summary)
        ? renderEmptyState({
          title: 'Server not reachable', titleKey: 'dashboard.status.unavailable_title',
          body: 'Unable to load server status. Check the server connection.', bodyKey: 'dashboard.status.unavailable',
          action: { label: 'Manage servers', labelKey: 'dashboard.manage_servers', onclick: 'openServerManager()', minAccess: 'admin' }
        })
        : renderLoadingState(t('dashboard.status.loading', 'Loading server status…')))
      + '</div>';
  } else {
    var totalBanned = summary.jails ? summary.jails.reduce(function(sum, j) { return sum + (j.totalBanned || 0); }, 0) : 0;
    var newLastHour = summary.jails ? summary.jails.reduce(function(sum, j) { return sum + (j.newInLastHour || 0); }, 0) : 0;
    var recurringWeekCount = recurringIPsLastWeekCount();
    html += ''
      + '<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">'
      + renderStatCard({ variant: 'card', labelKey: 'dashboard.cards.active_jails', label: 'Active Jails', id: 'summaryActiveJails', value: summary.jails ? summary.jails.length : 0 })
      + renderStatCard({ variant: 'card', labelKey: 'dashboard.cards.total_banned', label: 'Total Banned IPs', id: 'summaryTotalBanned', value: totalBanned })
      + renderStatCard({ variant: 'card', labelKey: 'dashboard.cards.new_last_hour', label: 'New Last Hour', id: 'summaryNewLastHour', value: newLastHour })
      + renderStatCard({ variant: 'card', labelKey: 'dashboard.cards.recurring_week', label: 'Recurring IPs', id: 'summaryRecurringWeek', value: recurringWeekCount, subKey: 'dashboard.cards.recurring_hint', sub: 'Keep an eye on repeated offenders across all servers.' })
      + '</div>'
      + '<div class="bg-white rounded-lg shadow p-6 mb-6">'
      + '  <div class="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">'
      + '    <div>'
      + '      <h3 class="text-lg font-medium text-gray-900 mb-2" data-i18n="dashboard.overview">Overview active Jails and Blocks</h3>'
      + '      <p class="text-sm text-gray-500" data-i18n="dashboard.overview_hint">Use the search to filter banned IPs and click a jail to edit its configuration.</p>'
      + '      <p class="text-sm text-gray-500 mt-1" data-i18n="dashboard.overview_detail">Lists do not need to be expanded to search for an IP.</p>'
      + '    </div>'
      + '    <div class="w-full md:w-80 md:shrink-0">'
      + '      <label for="ipSearch" class="block text-sm font-medium text-gray-700 mb-2" data-i18n="dashboard.search_label">Search Banned IPs</label>'
      + '      <input type="text" id="ipSearch" class="w-full border border-gray-300 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-blue-500" data-i18n-placeholder="dashboard.search_placeholder" placeholder="Enter IP address to search" value="' + escapeHtml(bannedIPsFilterText) + '" oninput="filterIPs()">'
      + '    </div>'
      + '  </div>';
    if (!summary.jails || summary.jails.length === 0) {
      html += '<div class="mt-6">' + renderEmptyState({
        title: 'No active jails', titleKey: 'dashboard.no_jails',
        body: 'Fail2ban runs no jail on this server. Enable a jail to start blocking attacks.', bodyKey: 'dashboard.no_jails_body',
        action: { label: 'Manage jails', labelKey: 'dashboard.manage_jails', onclick: 'openManageJailsModal()', minAccess: 'admin' }
      }) + '</div>';
    } else {
      html += ''
        + '<div id="jailsTableWrapper" class="overflow-x-auto mt-4">'
        + '  <table class="min-w-full divide-y divide-gray-200 text-sm sm:text-base" id="jailsTable">'
        + '    <thead class="bg-gray-50">'
        + '      <tr>'
        + '        <th class="px-2 py-1 sm:px-6 sm:py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="dashboard.table.jail">Jail</th>'
        + '        <th class="hidden sm:table-cell px-2 py-1 sm:px-6 sm:py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="dashboard.table.total_banned">Total Banned</th>'
        + '        <th class="hidden sm:table-cell px-2 py-1 sm:px-6 sm:py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="dashboard.table.new_last_hour">New Last Hour</th>'
        + '        <th class="px-2 py-1 sm:px-6 sm:py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="dashboard.table.banned_ips">Banned IPs</th>'
        + '      </tr>'
        + '    </thead>'
        + '    <tbody id="jailsTableBody" class="bg-white divide-y divide-gray-200 transition-opacity duration-150">';
      summary.jails.forEach(function(jail) {
        var jailName = jail.jailName || '';
        var rowId = slugifyId(jailName, 'jail-row');
        var cellId = slugifyId(jailName, 'banned-cell');
        var totalId = slugifyId(jailName, 'total-banned');
        var newLastHourId = slugifyId(jailName, 'new-last-hour');
        var bannedHTML = renderBannedIPs(jailName);
        html += ''
          + '<tr class="jail-row hover:bg-gray-50" id="' + rowId + '">'
          + '  <td class="px-2 py-1 sm:px-6 sm:py-4 whitespace-normal break-words">'
          + '    <a href="#" onclick="openJailConfigModal(\'' + escapeHtml(jailName) + '\')" class="text-blue-600 hover:text-blue-800">'
          +        escapeHtml(jailName)
          + '    </a>'
          + '  </td>'
          + '  <td id="' + totalId + '" class="hidden sm:table-cell px-2 py-1 sm:px-6 sm:py-4 whitespace-normal break-words">' + (jail.totalBanned || 0) + '</td>'
          + '  <td id="' + newLastHourId + '" class="hidden sm:table-cell px-2 py-1 sm:px-6 sm:py-4 whitespace-normal break-words">' + (jail.newInLastHour || 0) + '</td>'
          + '  <td class="px-2 py-1 sm:px-6 sm:py-4 whitespace-normal break-words" id="' + cellId + '">' + bannedHTML + '</td>'
          + '</tr>';
      });

      html += '    </tbody></table>';
      html += '</div>';
      html += '<div id="bannedSearchEmpty" class="hidden mt-4" role="status"></div>';
    }
    html += '</div>';
  }
  if (summary && summary.jails && summary.jails.length > 0) {
    var enabledJails = summary.jails.filter(function(j) { return j.enabled !== false; });
    if (enabledJails.length > 0) {
      if (!enabledJails.some(function(j) { return j.jailName === manualBlockState.jail; })) {
        manualBlockState.jail = '';
      }
      html += ''
        + '<div class="bg-white rounded-lg shadow p-6 mb-6">'
        + '  <div class="cursor-pointer hover:bg-gray-50 -m-6 p-6 rounded-lg transition-colors" onclick="toggleManualBlockSection()">'
        + '    <div class="flex items-center justify-between">'
        + '      <div class="flex-1">'
        + '        <h3 class="text-lg font-medium text-gray-900 mb-2" data-i18n="dashboard.manual_block.title">Manual Block IP</h3>'
        + '        <p class="text-sm text-gray-500" data-i18n="dashboard.manual_block.subtitle">Manually block an IP address in a specific jail.</p>'
        + '        <p class="text-xs text-gray-400 mt-1" data-i18n="dashboard.manual_block.expand_hint">Click to expand and block an IP address</p>'
        + '      </div>'
        + '      <div id="manualBlockToggleIcon" class="ml-4">'
        + '        ' + renderIcon(manualBlockState.expanded ? 'chevron-up' : 'chevron-down', 'text-gray-400')
        + '      </div>'
        + '    </div>'
        + '  </div>'
        + '  <div id="manualBlockFormContainer" class="' + (manualBlockState.expanded ? '' : 'hidden') + '" style="margin-top: 35px;">'
        + '    <form id="manualBlockForm" onsubmit="return false;">'
        + '      <div class="grid grid-cols-1 md:grid-cols-3 gap-4">'
        + '        <div>'
        + '          <label for="blockJailSelect" class="block text-sm font-medium text-gray-700 mb-2" data-i18n="dashboard.manual_block.jail_label">Select Jail</label>'
        + '          <select id="blockJailSelect" class="w-full border border-gray-300 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-blue-500" onchange="manualBlockState.jail = this.value" required>'
        + '            <option value="" data-i18n="dashboard.manual_block.jail_placeholder">Choose a jail...</option>';

      enabledJails.forEach(function(jail) {
        var selected = jail.jailName === manualBlockState.jail ? ' selected' : '';
        html += '            <option value="' + escapeHtml(jail.jailName) + '"' + selected + '>' + escapeHtml(jail.jailName) + '</option>';
      });
      html += ''
        + '          </select>'
        + '        </div>'
        + '        <div>'
        + '          <label for="blockIPInput" class="block text-sm font-medium text-gray-700 mb-2" data-i18n="dashboard.manual_block.ip_label">IP Address</label>'
        + '          <input type="text" id="blockIPInput" class="w-full border border-gray-300 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-blue-500" data-i18n-placeholder="dashboard.manual_block.ip_placeholder" placeholder="e.g., 88.76.21.123" value="' + escapeHtml(manualBlockState.ip) + '" oninput="manualBlockState.ip = this.value" required>'
        + '        </div>'
        + '        <div class="flex items-end">'
        + '          <button type="button" onclick="handleManualBlock()" class="w-full bg-red-600 text-white px-4 py-2 rounded hover:bg-red-700 transition-colors flex items-center justify-center gap-2">'
        + '            ' + renderIcon('ban')
        + '            <span data-i18n="dashboard.manual_block.button">Block IP</span>'
        + '          </button>'
        + '        </div>'
        + '      </div>'
        + '    </form>'
        + '  </div>'
        + '</div>';
    }
  }
  html += '<div id="logOverview">' + renderLogOverviewContent() + '</div>';
  container.innerHTML = html;
  restoreFocusState(focusState);
  initializeSearch();
  updateTranslations();
  setJailsSearchLoadingState(isBannedSearchLoading);
  if (summary && summary.jails && summary.jails.length > 0) {
    applyAllJailRowVisibility();
    loadInitialJailBannedPages(summary);
  }
}

// =========================================================================
//  Rendering the colapsable "Banned IPs per jail" section
// =========================================================================

function renderBannedIPs(jailName) {
  var state = getJailBannedState(jailName);
  var query = (bannedIPsFilterText || '').trim();
  var content = '<div class="space-y-2">';
  if (state.loadedQuery === null || (state.loading && (!state.ips || state.ips.length === 0))) {
    return content + renderLoadingState(t('dashboard.banned.loading', 'Loading banned IPs…')) + '</div>';
  }
  if (state.error) {
    content += '<em class="text-red-600">' + escapeHtml(state.error) + '</em>';
    if (!state.ips || !state.ips.length) return content + '</div>';
  }
  if (!state.ips || state.ips.length === 0) {
    if (query) {
      return content + '<p class="text-sm text-gray-500">' + escapeHtml(t('dashboard.banned.no_matches', 'No matching IPs')) + '</p></div>';
    }
    return content + '<p class="text-sm text-gray-500" data-i18n="dashboard.no_banned_ips">No banned IPs</p></div>';
  }
  function bannedIpRow(ip) {
    var safeIp = escapeHtml(ip);
    var encodedIp = encodeURIComponent(ip);
    var ipLabel = '';
    var ipText = query ? highlightQueryMatch(ip, query) : safeIp;
    if (isThreatIntelEnabled()) {
      ipLabel = ''
        + '<span class="text-sm text-blue-600 hover:text-blue-800 cursor-pointer decoration-dotted"'
        + '    data-ip-value="' + encodedIp + '"'
        + '    role="button" tabindex="0"'
        + '    onclick="openThreatIntelModal(decodeURIComponent(this.getAttribute(\'data-ip-value\')))"'
        + '    onkeydown="if(event.key===\'Enter\'||event.key===\' \'){event.preventDefault();openThreatIntelModal(decodeURIComponent(this.getAttribute(\'data-ip-value\')));}">' + ipText + '</span>';
    } else {
      ipLabel = '<span class="text-sm" data-ip-value="' + encodedIp + '">' + ipText + '</span>';
    }
    return ''
      + '<div class="flex items-center justify-between banned-ip-item" data-ip="' + safeIp + '">'
      + ipLabel
      + '  <button class="bg-yellow-500 text-white px-3 py-1 rounded text-sm hover:bg-yellow-600 transition-colors"'
      + '    onclick="unbanIP(\'' + escapeHtml(jailName) + '\', \'' + escapeHtml(ip) + '\')">'
      + '    <span data-i18n="dashboard.unban">Unban</span>'
      + '  </button>'
      + '</div>';
  }
  state.ips.forEach(function(ip) {
    content += bannedIpRow(ip);
  });
  if (state.hasMore) {
    var loadMoreLabel = t('dashboard.banned.show_more', 'Show more');
    content += ''
      + '<button type="button" class="text-xs font-semibold text-blue-600 hover:text-blue-800 banned-ip-toggle"'
      + ' onclick="loadMoreJailBannedIPs(\'' + escapeHtml(jailName) + '\')">'
      + escapeHtml(loadMoreLabel)
      + '</button>';
  }
  content += '</div>';
  return content;
}

// =========================================================================
//  Internal Log Overview Section Functions
// =========================================================================

function renderLogOverviewContent() {
  var html = ''
    + '<div class="bg-white rounded-lg shadow p-6 mb-6">'
    + '  <div class="flex flex-col gap-2 md:flex-row md:items-center md:justify-between mb-4">'
    + '    <div>'
    + '      <h3 class="text-lg font-medium text-gray-900" data-i18n="logs.overview.title">Event history</h3>'
    + '      <p class="text-sm text-gray-500" data-i18n="logs.overview.subtitle">Ban and unban events from all servers.</p>'
    + '    </div>'
    + '    <button class="text-sm text-blue-600 hover:text-blue-800" onclick="refreshData()" data-i18n="logs.overview.refresh">Refresh data</button>'
    + '  </div>';
  var statsKeys = Object.keys(latestBanStats || {});
  statsKeys.sort(function(a, b) {
    return (latestBanStats[b] || 0) - (latestBanStats[a] || 0);
  });
  var totalStored = totalStoredBans();
  var todayCount = totalBansToday();
  var weekCount = totalBansWeek();
  if (statsKeys.length > 0 || totalStored > 0) {
    html += ''
      + '<div class="grid grid-cols-1 md:grid-cols-2 gap-4 mb-6">'
      + '  <div class="border border-gray-200 rounded-lg p-4 flex flex-col gap-4 bg-gray-50">'
      + '    <div class="flex items-start justify-between gap-4">'
      + '      <div>'
      + '        <p class="text-sm text-gray-500" data-i18n="logs.overview.total_events">Total stored events</p>'
      + '        <p class="text-2xl font-semibold text-gray-800">' + totalStored + '</p>'
      + '      </div>'
      + '      <button type="button" class="inline-flex items-center px-3 py-1 text-sm rounded border border-blue-200 text-blue-600 hover:bg-blue-50" onclick="openBanInsightsModal()" data-i18n="logs.overview.open_insights">Open insights</button>'
      + '    </div>'
      + '    <div class="grid grid-cols-2 gap-4 text-sm">'
      + '      <div>'
      + '        <p class="text-gray-500" data-i18n="logs.overview.total_today">Today</p>'
      + '        <p class="text-lg font-semibold text-gray-900">' + todayCount + '</p>'
      + '      </div>'
      + '      <div>'
      + '        <p class="text-gray-500" data-i18n="logs.overview.total_week">Last 7 days</p>'
      + '        <p class="text-lg font-semibold text-gray-900">' + weekCount + '</p>'
      + '      </div>'
      + '    </div>'
      + '  </div>'
      + '  <div class="border border-gray-200 rounded-lg p-4 overflow-x-auto bg-gray-50">'
      + '    <p class="text-sm text-gray-500 mb-2" data-i18n="logs.overview.per_server">Events per server</p>'
      + '    <table class="min-w-full text-sm">'
      + '      <thead>'
      + '        <tr class="text-left text-xs text-gray-500 uppercase tracking-wider">'
      + '          <th class="pr-4" data-i18n="logs.table.server">Server</th>'
      + '          <th data-i18n="logs.table.count">Count</th>'
      + '        </tr>'
      + '      </thead>'
      + '      <tbody>';
    if (!statsKeys.length) {
      html += '<tr><td colspan="2" class="py-2 text-sm text-gray-500" data-i18n="logs.overview.per_server_empty">No per-server data available yet.</td></tr>';
    } else {
      statsKeys.forEach(function(serverId) {
        var count = latestBanStats[serverId] || 0;
        html += ''
          + '        <tr>'
          + '          <td class="pr-4 py-1">' + escapeHtml(serverDisplayName(serverId, serversCache)) + '</td>'
          + '          <td class="py-1">' + count + '</td>'
          + '        </tr>';
      });
    }
    html += '      </tbody></table></div></div>';
  }
  html += '<div class="flex items-center justify-between mb-3">'
      + '<h4 class="text-md font-semibold text-gray-800" data-i18n="logs.overview.recent_events_title">Recent stored events</h4>'
      + '<button type="button" class="px-3 py-1.5 text-xs rounded border border-red-300 text-red-600 hover:bg-red-50" onclick="clearStoredBanEvents()" data-i18n="logs.overview.clear_events">Clear</button>'
      + '</div>';
  var countries = getBanEventCountries();
  var recurringMap = getRecurringIPMap();
  var searchQuery = (banEventsFilterText || '').trim();
  var totalLabel = banEventsTotal != null ? banEventsTotal : ' - ';
  if (searchQuery && banEventsTotal != null && banEventsTotal > BAN_EVENTS_SEARCH_COUNT_CAP) {
    totalLabel = BAN_EVENTS_SEARCH_COUNT_CAP + '+';
  }
  html += ''
    + '<div class="flex flex-col sm:flex-row gap-3 mb-4">'
    + '  <div class="flex-1">'
    + '    <label for="recentEventsSearch" class="block text-sm font-medium text-gray-700 mb-1" data-i18n="logs.search.label">Search events</label>'
    + '    <input type="text" id="recentEventsSearch" class="w-full border border-gray-300 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-blue-500" data-i18n-placeholder="logs.search.placeholder" placeholder="' + escapeHtml(t('logs.search.placeholder', 'Search IP, jail or server')) + '" value="' + escapeHtml(banEventsFilterText) + '" oninput="updateBanEventsSearch(this.value)">'
    + '  </div>'
    + '  <div class="w-full sm:w-48">'
    + '    <label for="recentEventsServer" class="block text-sm font-medium text-gray-700 mb-1" data-i18n="logs.search.server_label">Server</label>'
    + '    <select id="recentEventsServer" class="w-full border border-gray-300 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-blue-500" onchange="updateBanEventsServer(this.value)">'
    + '      <option value="all"' + (banEventsFilterServer === 'all' ? ' selected' : '') + ' data-i18n="logs.search.server_all">All servers</option>';
  sortServersForDisplay(serversCache.filter(function(server) { return server.enabled; })).forEach(function(server) {
    var selected = banEventsFilterServer === server.id ? ' selected' : '';
    html += '<option value="' + escapeHtml(server.id) + '"' + selected + '>' + escapeHtml(server.name || server.id) + '</option>';
  });
  html += '    </select>'
    + '  </div>'
    + '  <div class="w-full sm:w-48">'
    + '    <label for="recentEventsCountry" class="block text-sm font-medium text-gray-700 mb-1" data-i18n="logs.search.country_label">Country</label>'
    + '    <select id="recentEventsCountry" class="w-full border border-gray-300 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-blue-500" onchange="updateBanEventsCountry(this.value)">'
    + '      <option value="all"' + (banEventsFilterCountry === 'all' ? ' selected' : '') + ' data-i18n="logs.search.country_all">All countries</option>';
    countries.forEach(function(country) {
    var value = (country || '').trim();
    var optionValue = value ? value.toLowerCase() : '__unknown__';
    var label = value || t('logs.search.country_unknown', 'Unknown');
    var selected = banEventsFilterCountry.toLowerCase() === optionValue ? ' selected' : '';
    html += '<option value="' + optionValue + '"' + selected + '>' + escapeHtml(label) + '</option>';
  });
  html += '    </select>'
    + '  </div>'
    + '</div>'
    + '<p class="text-xs text-gray-500 mb-3">' + t('logs.overview.recent_count_label', 'Events shown') + ': ' + latestBanEvents.length + ' / ' + totalLabel
    + (banEventsLoading ? ' <span class="inline-block h-3 w-3 align-middle border-2 border-blue-500 border-t-transparent rounded-full animate-spin"></span>' : '')
    + '</p>'
    + '<div class="overflow-x-auto' + (banEventsLoading && latestBanEvents.length ? ' opacity-60' : '') + '"' + (banEventsLoading ? ' aria-busy="true"' : '') + '>'
    + '  <table class="min-w-full divide-y divide-gray-200 text-sm">'
    + '    <thead class="bg-gray-50">'
    + '      <tr>'
    + '        <th class="px-2 py-2 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="logs.table.time">Time</th>'
    + '        <th class="px-2 py-2 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="logs.table.server">Server</th>'
    + '        <th class="hidden sm:table-cell px-2 py-2 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="logs.table.jail">Jail</th>'
    + '        <th class="px-2 py-2 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="logs.table.ip">IP</th>'
    + '        <th class="hidden md:table-cell px-2 py-2 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="logs.table.country">Country</th>'
    + '        <th class="px-2 py-2 text-left text-xs font-medium text-gray-500 uppercase tracking-wider" data-i18n="logs.table.actions">Actions</th>'
    + '      </tr>'
    + '    </thead>'
    + '    <tbody class="bg-white divide-y divide-gray-200">';
  if (!latestBanEvents.length && banEventsLoading) {
    html += '<tr><td colspan="6" class="px-2 py-6">' + renderLoadingState() + '</td></tr>';
  } else if (!latestBanEvents.length) {
    html += '<tr><td colspan="6" class="px-2 py-6">' + (hasBanEventsFilter()
      ? renderEmptyState({
        compact: true,
        title: 'No matching events', titleKey: 'logs.overview.recent_filtered_empty_title',
        body: 'Change the search or the filters to see other events.', bodyKey: 'logs.overview.recent_filtered_empty',
        action: { label: 'Clear filters', labelKey: 'logs.overview.clear_filters', onclick: 'clearBanEventsFilters()' }
      })
      : renderEmptyState({
        compact: true,
        title: 'No events yet', titleKey: 'logs.overview.recent_empty',
        body: 'Fail2ban-UI stores an event each time a server bans or unbans an IP address.', bodyKey: 'logs.overview.recent_empty_body'
      })) + '</td></tr>';
  } else {
    latestBanEvents.forEach(function(event, index) {
      var hasWhois = !!event.hasWhois || (event.whois && event.whois.trim().length > 0);
      var hasLogs = !!event.hasLogs || (event.logs && event.logs.trim().length > 0);
      var serverValue = event.serverName || event.serverId || '';
      var jailValue = event.jail || '';
      var ipValue = event.ip || '';
      var serverCell = highlightQueryMatch(serverValue, searchQuery);
      var jailCell = highlightQueryMatch(jailValue, searchQuery);
      var ipCell = highlightQueryMatch(ipValue, searchQuery);
      var ipCellInteractive = renderThreatIntelIPTrigger(ipValue, ipCell);
      if (event.ip && recurringMap[event.ip]) {
        ipCellInteractive += ' ' + renderEventStateLabel('recurring');
      }
      var eventTypeBadge = ' ' + renderEventStateLabel(event.eventType === 'unban' ? 'unbanned' : 'banned');
      html += ''
        + '      <tr class="hover:bg-gray-50">'
        + '        <td class="px-2 py-2 whitespace-nowrap">' + escapeHtml(formatDateTime(event.occurredAt || event.createdAt)) + '</td>'
        + '        <td class="px-2 py-2 whitespace-nowrap">' + serverCell + '</td>'
        + '        <td class="hidden sm:table-cell px-2 py-2 whitespace-nowrap">' + jailCell + '</td>'
        + '        <td class="px-2 py-2 whitespace-nowrap">' + ipCellInteractive + eventTypeBadge + '</td>'
        + '        <td class="hidden md:table-cell px-2 py-2 whitespace-nowrap">' + escapeHtml(event.country || ' - ') + '</td>'
        + '        <td class="px-2 py-2 whitespace-nowrap">'
        + '          <div class="flex gap-2">'
        + (hasWhois ? '            <button onclick="openWhoisModal(' + index + ')" class="px-2 py-1 text-xs bg-blue-600 text-white rounded hover:bg-blue-700" data-i18n="logs.actions.whois">Whois</button>' : '            <button disabled class="px-2 py-1 text-xs bg-gray-300 text-gray-500 rounded cursor-not-allowed" data-i18n="logs.actions.whois">Whois</button>')
        + (hasLogs ? '            <button onclick="openLogsModal(' + index + ')" class="px-2 py-1 text-xs bg-green-600 text-white rounded hover:bg-green-700" data-i18n="logs.actions.logs">Logs</button>' : '            <button disabled class="px-2 py-1 text-xs bg-gray-300 text-gray-500 rounded cursor-not-allowed" data-i18n="logs.actions.logs">Logs</button>')
        + '          </div>'
        + '        </td>'
        + '      </tr>';
    });
  }
  html += '    </tbody></table></div>';
  if (banEventsHasMore && latestBanEvents.length > 0 && latestBanEvents.length < BAN_EVENTS_MAX_LOADED) {
    var loadMoreLabel = t('logs.overview.load_more', 'Load more');
    var loadingMoreLabel = t('logs.overview.loading_more', 'Loading..');
    var buttonDisabled = isBanEventsLoadingMore ? ' disabled aria-busy="true"' : '';
    var buttonClass = 'px-4 py-2 text-sm font-medium border rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500';
    buttonClass += isBanEventsLoadingMore
      ? ' text-gray-500 bg-gray-100 border-gray-200 cursor-not-allowed'
      : ' text-blue-600 bg-blue-50 border-blue-200 hover:bg-blue-100';
    var buttonContent = isBanEventsLoadingMore
      ? '<span class="inline-flex items-center gap-2"><span class="inline-block h-3 w-3 border-2 border-gray-400 border-t-transparent rounded-full animate-spin"></span>' + escapeHtml(loadingMoreLabel) + '</span>'
      : escapeHtml(loadMoreLabel);
    html += '<div class="mt-3 text-center">'
      + '<button type="button" class="' + buttonClass + '" onclick="loadMoreBanEvents()"' + buttonDisabled + '>' + buttonContent + '</button>'
      + '</div>';
  }
  html += '</div>';
  return html;
}

function renderThreatIntelIPTrigger(ipValue, labelHTML) {
  if (!ipValue || !isThreatIntelEnabled()) {
    return labelHTML || '';
  }
  var encodedIp = encodeURIComponent(ipValue);
  return ''
    + '<button type="button" class="text-blue-600 hover:text-blue-800 decoration-dotted"'
    + ' data-ip-value="' + encodedIp + '"'
    + ' onclick="openThreatIntelModal(decodeURIComponent(this.getAttribute(\'data-ip-value\')))">'
    + (labelHTML || escapeHtml(ipValue))
    + '</button>';
}

function isThreatIntelEnabled() {
  return threatIntelProvider === 'alienvault' || threatIntelProvider === 'abuseipdb' || threatIntelProvider === 'netapi';
}

// =========================================================================
//  Search and Filtering Functions
// =========================================================================

function updateBanEventsSearch(value) {
  banEventsFilterText = value || '';
  scheduleBanEventsRefetch();
}

function refetchBanEvents() {
  banEventsLoading = true;
  renderLogOverviewSection();
  return fetchBanEventsData().finally(function() {
    banEventsLoading = false;
    renderLogOverviewSection();
  });
}

function updateBanEventsCountry(value) {
  banEventsFilterCountry = value || 'all';
  refetchBanEvents();
}

function updateBanEventsServer(value) {
  banEventsFilterServer = value || 'all';
  refetchBanEvents();
}

function hasBanEventsFilter() {
  return (banEventsFilterText || '').trim().length > 0
    || (banEventsFilterCountry || 'all').trim() !== 'all'
    || (banEventsFilterServer || 'all') !== 'all';
}

function clearBanEventsFilters() {
  clearTimeout(banEventsFilterDebounce);
  banEventsFilterText = '';
  banEventsFilterCountry = 'all';
  banEventsFilterServer = 'all';
  refetchBanEvents();
}

function loadMoreBanEvents() {
  if (latestBanEvents.length >= BAN_EVENTS_MAX_LOADED || !banEventsHasMore || isBanEventsLoadingMore) {
    return;
  }
  isBanEventsLoadingMore = true;
  renderLogOverviewSection();
  fetchBanEventsData({ append: true }).finally(function() {
    isBanEventsLoadingMore = false;
    renderLogOverviewSection();
  });
}

function updateBannedIPsSearch(value) {
  var nextValue = value || '';
  if (nextValue === bannedIPsFilterText) {
    return;
  }
  bannedIPsFilterText = nextValue;
  scheduleBannedIPsRefetch();
}

function scheduleBannedIPsRefetch() {
  if (bannedIPsFilterDebounce) {
    clearTimeout(bannedIPsFilterDebounce);
  }
  bannedIPsFilterDebounce = setTimeout(function() {
    bannedIPsFilterDebounce = null;
    bannedSearchRequestToken += 1;
    var token = bannedSearchRequestToken;
    bannedSearchPendingCount = 0;
    var jailNames = Object.keys(jailBannedState || {});
    if (jailNames.length === 0) {
      setJailsSearchLoadingState(false);
      return;
    }
    jailNames.forEach(function(jailName) {
      var state = jailBannedState[jailName];
      state.loading = false;
      state.ips = [];
      state.total = 0;
      state.hasMore = false;
      state.loadedQuery = null;
      state.error = null;
      renderJailBannedCell(jailName);
      updateSearchLoadingCounter(1);
      fetchJailBannedIPs(jailName, { append: false, searchToken: token, skipCellRender: true })
        .finally(function() {
          if (!isActiveBannedSearchToken(token)) {
            return;
          }
          renderJailBannedCell(jailName);
          updateSearchLoadingCounter(-1);
        });
    });
  }, 300);
}

function loadMoreJailBannedIPs(jailName) {
  var state = getJailBannedState(jailName);
  if (state.loading || !state.hasMore) {
    return;
  }
  fetchJailBannedIPs(jailName, { append: true });
}

function clearStoredBanEvents() {
  return confirmAction({
    title: t('logs.overview.clear_events_title', 'Clear event history'),
    message: t('logs.overview.clear_events_confirm',
      'This will permanently delete all stored ban events. Statistics, insights, and the event history will be reset to zero.\n\nThis action cannot be undone. Continue?'),
    confirmLabel: t('logs.overview.clear_events_button', 'Clear events'),
    danger: true
  }).then(function(confirmed) {
    if (!confirmed) return;
    return fetch(appPath('/api/events/bans'), { method: 'DELETE' })
      .then(readJsonResponse)
      .then(function() {
        showToast(t('logs.overview.clear_events_success', 'All stored ban events cleared.'), 'success');
        latestBanEvents = [];
        latestBanStats = {};
        latestBanInsights = null;
        banEventsTotal = 0;
        banEventsHasMore = false;
        if (typeof resetInsightsTimeline === 'function') {
          resetInsightsTimeline();
        }
        renderLogOverviewSection();
      })
      .catch(function(err) { showToast(err.message, 'error'); });
  });
}

function filterIPs() {
  var input = document.getElementById('ipSearch');
  updateBannedIPsSearch(input ? input.value : '');
}

// =========================================================================
//  Helper Functions
// =========================================================================

function toggleManualBlockSection() {
  var container = document.getElementById('manualBlockFormContainer');
  var icon = document.getElementById('manualBlockToggleIcon');
  if (!container || !icon) {
    return;
  }
  manualBlockState.expanded = container.classList.contains("hidden");
  if (manualBlockState.expanded) {
    container.classList.remove("hidden");
  } else {
    container.classList.add("hidden");
  }
  icon.innerHTML = renderIcon(manualBlockState.expanded ? 'chevron-up' : 'chevron-down', 'text-gray-400');
}

function handleManualBlock() {
  var jailSelect = document.getElementById('blockJailSelect');
  var ipInput = document.getElementById('blockIPInput');
  if (!jailSelect || !ipInput) {
    return;
  }
  var jail = jailSelect.value;
  var ip = ipInput.value.trim();
  if (!jail) {
    showToast(t('dashboard.manual_block.jail_required', 'Please select a jail'), 'error');
    jailSelect.focus();
    return;
  }
  if (!ip) {
    showToast(t('dashboard.manual_block.ip_required', 'Please enter an IP address'), 'error');
    ipInput.focus();
    return;
  }
  // IPv4 / IPv6 validation
  if (!isValidIP(ip)) {
    showToast(t('dashboard.manual_block.invalid_ip', 'Please enter a valid IP address'), 'error');
    ipInput.focus();
    return;
  }
  banIP(jail, ip).then(function(result) {
    if (result === false) return;
    ipInput.value = '';
    jailSelect.value = '';
    manualBlockState.jail = '';
    manualBlockState.ip = '';
  });
}

function renderLogOverviewSection() {
  var target = document.getElementById('logOverview');
  if (!target) return;
  var focusState = captureFocusState(target);
  target.innerHTML = renderLogOverviewContent();
  restoreFocusState(focusState);
  updateTranslations();
}

function renderJailBannedCell(jailName) {
  var cellId = slugifyId(jailName || 'jail', 'banned-cell');
  var rowId = slugifyId(jailName || 'jail', 'jail-row');
  var cell = document.getElementById(cellId);
  var row = document.getElementById(rowId);
  if (!cell || !row) {
    return;
  }
  cell.innerHTML = renderBannedIPs(jailName);
  applyJailRowVisibility(jailName);
  updateTranslations();
}

function applyJailRowVisibility(jailName) {
  var rowId = slugifyId(jailName || 'jail', 'jail-row');
  var row = document.getElementById(rowId);
  if (!row) {
    return;
  }
  var query = (bannedIPsFilterText || '').trim();
  var state = getJailBannedState(jailName);
  row.style.display = (!query || state.loading || state.total > 0) ? '' : 'none';
  updateBannedSearchEmptyState();
}

// A search that no jail matches hides every row, so the table explains it below.
function updateBannedSearchEmptyState() {
  var target = document.getElementById('bannedSearchEmpty');
  if (!target) {
    return;
  }
  var query = (bannedIPsFilterText || '').trim();
  var names = Object.keys(jailBannedState || {});
  var noMatch = !!query && names.length > 0 && names.every(function(name) {
    var state = jailBannedState[name];
    return !state.loading && !state.error && state.loadedQuery === query && state.total === 0;
  });
  target.classList.toggle('hidden', !noMatch);
  target.innerHTML = noMatch ? renderEmptyState({
    compact: true,
    title: 'No banned IP matches', titleKey: 'dashboard.banned.search_empty_title',
    body: t('dashboard.banned.search_empty', 'No jail on this server bans an IP address that matches "{query}".').replace('{query}', query),
    action: { label: 'Clear search', labelKey: 'dashboard.banned.clear_search', onclick: 'clearBannedIPsSearch()' }
  }) : '';
}

function clearBannedIPsSearch() {
  var input = document.getElementById('ipSearch');
  if (input) {
    input.value = '';
  }
  updateBannedIPsSearch('');
}

function applyAllJailRowVisibility() {
  Object.keys(jailBannedState || {}).forEach(function(jailName) {
    applyJailRowVisibility(jailName);
  });
}

function updateSummaryCountersFromLatestSummary() {
  if (!latestSummary || !Array.isArray(latestSummary.jails)) {
    return;
  }
  var totalBanned = latestSummary.jails.reduce(function(sum, j) { return sum + (j.totalBanned || 0); }, 0);
  var newLastHour = latestSummary.jails.reduce(function(sum, j) { return sum + (j.newInLastHour || 0); }, 0);
  var activeJails = latestSummary.jails.length;
  var recurringWeek = recurringIPsLastWeekCount();

  var activeNode = document.getElementById('summaryActiveJails');
  var totalNode = document.getElementById('summaryTotalBanned');
  var newNode = document.getElementById('summaryNewLastHour');
  var recurringNode = document.getElementById('summaryRecurringWeek');
  if (activeNode) activeNode.textContent = String(activeJails);
  if (totalNode) totalNode.textContent = String(totalBanned);
  if (newNode) newNode.textContent = String(newLastHour);
  if (recurringNode) recurringNode.textContent = String(recurringWeek);
}

function updateJailRowCountersFromSummary(jailName) {
  if (!latestSummary || !Array.isArray(latestSummary.jails) || !jailName) {
    return;
  }
  var jail = latestSummary.jails.find(function(item) {
    return item && item.jailName === jailName;
  });
  if (!jail) {
    return;
  }
  var totalNode = document.getElementById(slugifyId(jailName, 'total-banned'));
  var newNode = document.getElementById(slugifyId(jailName, 'new-last-hour'));
  if (totalNode) totalNode.textContent = String(jail.totalBanned || 0);
  if (newNode) newNode.textContent = String(jail.newInLastHour || 0);
}

function buildBanEventsQuery(offset, append) {
  var params = [
    'limit=' + BAN_EVENTS_PAGE_SIZE,
    'offset=' + (append ? Math.min(latestBanEvents.length, BAN_EVENTS_MAX_LOADED) : 0)
  ];
  var search = (banEventsFilterText || '').trim();
  if (search) {
    params.push('search=' + encodeURIComponent(search));
  }
  var country = (banEventsFilterCountry || 'all').trim();
  if (country && country !== 'all') {
    params.push('country=' + encodeURIComponent(country));
  }
  if (banEventsFilterServer && banEventsFilterServer !== 'all') {
    params.push('serverId=' + encodeURIComponent(banEventsFilterServer));
  }
  return appPath('/api/events/bans?' + params.join('&'));
}

var DASHBOARD_REFRESH_MIN_INTERVAL_MS = 10000;
var dashboardRefreshTimer = null;
var lastDashboardRefreshAt = 0;

function scheduleDashboardRefresh() {
  if (dashboardRefreshTimer) {
    return;
  }
  var elapsed = Date.now() - lastDashboardRefreshAt;
  var delay = Math.max(DASHBOARD_REFRESH_MIN_INTERVAL_MS - elapsed, 0);
  dashboardRefreshTimer = setTimeout(function() {
    dashboardRefreshTimer = null;
    refreshDashboardData();
  }, delay);
}

// Completes a live-added row once the async whois/GeoIP enrichment finished:
// fills in country and enables the whois button without a page reload.
function updateBanEventFromWebSocket(event) {
  if (!event || !event.id) {
    return;
  }
  var updated = false;
  latestBanEvents.forEach(function(existing) {
    if (existing.id !== event.id) {
      return;
    }
    existing.country = event.country || existing.country;
    existing.hasWhois = !!event.hasWhois || !!existing.hasWhois;
    existing.hasLogs = !!event.hasLogs || !!existing.hasLogs;
    updated = true;
  });
  if (updated) {
    renderLogOverviewSection();
  }
}

var JAIL_LIST_REFRESH_MIN_INTERVAL_MS = 3000;
var jailListLastRefreshAt = {};

function refreshJailBannedListLive(jailName) {
  if (!jailName || typeof fetchJailBannedIPs !== 'function') {
    return;
  }
  var now = Date.now();
  if (jailListLastRefreshAt[jailName] && now - jailListLastRefreshAt[jailName] < JAIL_LIST_REFRESH_MIN_INTERVAL_MS) {
    return;
  }
  jailListLastRefreshAt[jailName] = now;
  fetchJailBannedIPs(jailName, { append: false });
}

function addBanEventFromWebSocket(event) {
  var matchesCurrentServer = !!(event && event.serverId && currentServerId && event.serverId === currentServerId);
  if (event && event.jail && matchesCurrentServer) {
    refreshJailBannedListLive(event.jail);
  }
  // Server-filtered view must not receive live rows from other servers.
  if (banEventsFilterServer !== 'all' && event && event.serverId !== banEventsFilterServer) {
    if (typeof showBanEventToast === 'function') {
      showBanEventToast(event);
    }
    scheduleDashboardRefresh();
    return;
  }
  var hasSearch = (banEventsFilterText || '').trim().length > 0;
  if (hasSearch) {
    if (typeof showBanEventToast === 'function') {
      showBanEventToast(event);
    }
    scheduleDashboardRefresh();
    return;
  }
  var exists = false;
  if (event.id) {
    exists = latestBanEvents.some(function(e) { return e.id === event.id; });
  } else {
    exists = latestBanEvents.some(function(e) {
      return e.ip === event.ip && e.jail === event.jail && e.eventType === event.eventType && e.occurredAt === event.occurredAt;
    });
  }
  if (!exists) {
    if (!event.eventType) {
      event.eventType = 'ban';
    }
    latestBanEvents.unshift(event);
    if (latestBanEvents.length > BAN_EVENTS_MAX_LOADED) {
      latestBanEvents = latestBanEvents.slice(0, BAN_EVENTS_MAX_LOADED);
    }
    if (typeof showBanEventToast === 'function') {
      showBanEventToast(event);
    }
    scheduleDashboardRefresh();
  }
}

function refreshDashboardData() {
  lastDashboardRefreshAt = Date.now();
  var enabledServers = serversCache.filter(function(s) { return s.enabled; });
  var summaryPromise;
  if (serversCache.length && enabledServers.length && currentServerId) {
    summaryPromise = fetchSummaryData();
  } else {
    summaryPromise = Promise.resolve();
  }
  summaryPromise.then(scheduleRender);
  Promise.all([
    fetchBanStatisticsData(),
    fetchBanInsightsData(),
    fetchBanEventCountries()
  ]).then(function() {
    if ((bannedIPsFilterText || '').trim()) {
      updateSummaryCountersFromLatestSummary();
      Object.keys(jailBannedState || {}).forEach(function(jailName) {
        updateJailRowCountersFromSummary(jailName);
        renderJailBannedCell(jailName);
      });
      applyAllJailRowVisibility();
      return;
    }
    renderDashboard();
  }).catch(function(err) {
    console.error('Error refreshing dashboard data:', err);
    if ((bannedIPsFilterText || '').trim()) {
      applyAllJailRowVisibility();
      return;
    }
    renderDashboard();
  });
}

function insightsTotals() {
  var totals = (latestBanInsights && latestBanInsights.totals) || {};
  var overall = (typeof totals.overall === 'number') ? totals.overall : null;
  if (overall === null) {
    overall = latestBanStats ? Object.keys(latestBanStats).reduce(function(sum, key) {
      return sum + (latestBanStats[key] || 0);
    }, 0) : 0;
  }
  return {
    overall: overall,
    today: (typeof totals.today === 'number') ? totals.today : 0,
    week: (typeof totals.week === 'number') ? totals.week : 0
  };
}

function totalStoredBans() {
  return insightsTotals().overall;
}

function totalBansToday() {
  return insightsTotals().today;
}

function totalBansWeek() {
  return insightsTotals().week;
}

function recurringIPsLastWeekCount() {
  var source = latestServerInsights || latestBanInsights;
  if (!source || !Array.isArray(source.recurring)) {
    return 0;
  }
  return source.recurring.length;
}

// Loads the full country list from the backend so the dropdown offers every
// known country regardless of the currently applied filters.
function fetchBanEventCountries() {
  return fetch(appPath('/api/events/bans/countries'))
    .then(function(res) { return res.json(); })
    .then(function(data) {
      if (data && Array.isArray(data.countries)) {
        banEventsCountryOptions = data.countries;
      }
    })
    .catch(function(err) {
      console.error('Error fetching event countries:', err);
    });
}

function getBanEventCountries() {
  if (Array.isArray(banEventsCountryOptions)) {
    return banEventsCountryOptions;
  }
  // Fallback until the backend list has loaded
  var countries = {};
  latestBanEvents.forEach(function(event) {
    var country = (event.country || '').trim();
    var key = country.toLowerCase();
    if (!countries[key]) {
      countries[key] = country;
    }
  });
  var keys = Object.keys(countries);
  keys.sort();
  return keys.map(function(key) {
    return countries[key];
  });
}

function scheduleBanEventsRefetch() {
  if (banEventsFilterDebounce) {
    clearTimeout(banEventsFilterDebounce);
  }
  banEventsFilterDebounce = setTimeout(function() {
    banEventsFilterDebounce = null;
    refetchBanEvents();
  }, 300);
}

function getRecurringIPMap() {
  var map = {};
  if (latestBanInsights && Array.isArray(latestBanInsights.recurring)) {
    latestBanInsights.recurring.forEach(function(stat) {
      if (stat && stat.ip) {
        map[stat.ip] = stat;
      }
    });
  }
  return map;
}
