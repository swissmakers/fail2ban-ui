// Modal management for Fail2ban UI
"use strict";

// =========================================================================
//  Modal Lifecycle
// =========================================================================

function updateBodyScrollLock() {
  if (openModalCount > 0) {
    document.body.classList.add('modal-open');
  } else {
    document.body.classList.remove('modal-open');
  }
}

function closeModal(modalId) {
  var modal = document.getElementById(modalId);
  if (!modal || modal.classList.contains('hidden')) {
    return;
  }
  if (modalId === 'banInsightsModal') {
    if (typeof destroyInsightsGlobe === 'function') {
      destroyInsightsGlobe();
    }
    if (typeof destroyInsightsTimeline === 'function') {
      destroyInsightsTimeline();
    }
  }
  modal.classList.add('hidden');
  openModalCount = Math.max(0, openModalCount - 1);
  updateBodyScrollLock();
}

function openModal(modalId) {
  var modal = document.getElementById(modalId);
  if (!modal || !modal.classList.contains('hidden')) {
    updateBodyScrollLock();
    return;
  }
  modal.classList.remove('hidden');
  openModalCount += 1;
  updateBodyScrollLock();
}

// =========================================================================
//  Confirmation Dialog
// =========================================================================

var CONFIRM_BUTTON_BASE_CLASS = 'w-full inline-flex justify-center rounded-md border border-transparent shadow-sm px-4 py-2 text-base font-medium text-white focus:outline-none focus:ring-2 focus:ring-offset-2 sm:ml-3 sm:w-auto sm:text-sm';
var confirmDialogPending = null;

function confirmButtonClass(danger) {
  return CONFIRM_BUTTON_BASE_CLASS + (danger
    ? ' bg-red-600 hover:bg-red-700 focus:ring-red-500'
    : ' bg-blue-600 hover:bg-blue-700 focus:ring-blue-500');
}

// Index of the button that receives focus on Tab, so focus never leaves the dialog.
function confirmFocusIndex(count, current, backwards) {
  if (count < 1) return -1;
  if (current < 0) return backwards ? count - 1 : 0;
  return (current + (backwards ? count - 1 : 1)) % count;
}

// Asks in the app instead of the browser. Resolves true only when the user confirms.
function confirmAction(options) {
  options = options || {};
  var modal = document.getElementById('confirmActionModal');
  if (!modal) return Promise.resolve(false);
  if (confirmDialogPending) confirmDialogPending.finish(false);
  var title = document.getElementById('confirmActionTitle');
  var message = document.getElementById('confirmActionMessage');
  var confirmButton = document.getElementById('confirmActionConfirm');
  var cancelButton = document.getElementById('confirmActionCancel');
  var opener = document.activeElement;
  title.textContent = options.title || '';
  message.textContent = options.message || '';
  confirmButton.textContent = options.confirmLabel || '';
  confirmButton.className = confirmButtonClass(!!options.danger);
  if (options.cancelLabel) {
    cancelButton.removeAttribute('data-i18n');
    cancelButton.textContent = options.cancelLabel;
  } else {
    setI18nText(cancelButton, 'modal.cancel', 'Cancel');
  }

  return new Promise(function(resolve) {
    function onKeydown(event) {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        finish(false);
      } else if (event.key === 'Tab') {
        var buttons = [cancelButton, confirmButton];
        event.preventDefault();
        buttons[confirmFocusIndex(buttons.length, buttons.indexOf(document.activeElement), event.shiftKey)].focus();
      }
    }
    function onConfirm() { finish(true); }
    function onCancel() { finish(false); }
    function finish(confirmed) {
      if (confirmDialogPending !== pending) return;
      confirmDialogPending = null;
      document.removeEventListener('keydown', onKeydown, true);
      confirmButton.removeEventListener('click', onConfirm);
      cancelButton.removeEventListener('click', onCancel);
      closeModal('confirmActionModal');
      if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
      resolve(confirmed);
    }
    var pending = { finish: finish };
    confirmDialogPending = pending;
    document.addEventListener('keydown', onKeydown, true);
    confirmButton.addEventListener('click', onConfirm);
    cancelButton.addEventListener('click', onCancel);
    openModal('confirmActionModal');
    cancelButton.focus();
  });
}

// =========================================================================
//  Whois and Logs Modal
// =========================================================================

// We fetch whois/logs fields on demand here
function ensureBanEventDetail(event) {
  if (!event) {
    return Promise.reject(new Error('missing event'));
  }
  if (event._detailLoaded) {
    return Promise.resolve(event);
  }
  // Events pushed over the websocket already carry whois/logs; no fetch needed.
  if ((event.whois && event.whois.trim()) || (event.logs && event.logs.trim())) {
    event._detailLoaded = true;
    return Promise.resolve(event);
  }
  if (event.id === undefined || event.id === null) {
    event._detailLoaded = true;
    return Promise.resolve(event);
  }
  return fetch(appPath('/api/events/bans/' + encodeURIComponent(event.id)))
    .then(readJsonResponse)
    .then(function(data) {
      if (data && data.event) {
        event.whois = data.event.whois || '';
        event.logs = data.event.logs || '';
      }
      event._detailLoaded = true;
      return event;
    });
}

function openWhoisModal(eventIndex) {
  if (!latestBanEvents || !latestBanEvents[eventIndex]) {
    showToast(t('modal.toast.event_not_found', 'Event not found'), 'error');
    return;
  }
  var event = latestBanEvents[eventIndex];
  document.getElementById('whoisModalIP').textContent = event.ip || t('common.not_available', 'N/A');
  var contentEl = document.getElementById('whoisModalContent');
  contentEl.textContent = t('loading', 'Loading…');
  openModal('whoisModal');
  ensureBanEventDetail(event)
    .then(function() {
      if (!event.whois || !event.whois.trim()) {
        closeModal('whoisModal');
        showToast(t('modal.toast.no_whois', 'No Whois data available for this event'), 'info');
        return;
      }
      contentEl.textContent = event.whois;
    })
    .catch(function(err) {
      closeModal('whoisModal');
      showToast(t('modal.toast.whois_error', 'Error loading Whois data') + ': ' + err.message, 'error');
    });
}

function renderLogsModalContent(event) {
  var logs = event.logs;
  var ip = event.ip || '';
  var contentEl = document.getElementById('logsModalContent');
  var result = buildHighlightedLogsHtml(logs, ip);
  if (result.highlighted) {
    contentEl.innerHTML = result.html;
  } else {
    contentEl.textContent = logs;
  }
}

function openLogsModal(eventIndex) {
  if (!latestBanEvents || !latestBanEvents[eventIndex]) {
    showToast(t('modal.toast.event_not_found', 'Event not found'), 'error');
    return;
  }
  var event = latestBanEvents[eventIndex];
  document.getElementById('logsModalIP').textContent = event.ip || t('common.not_available', 'N/A');
  document.getElementById('logsModalJail').textContent = event.jail || t('common.not_available', 'N/A');
  var contentEl = document.getElementById('logsModalContent');
  contentEl.textContent = t('loading', 'Loading…');
  openModal('logsModal');
  ensureBanEventDetail(event)
    .then(function() {
      if (!event.logs || !event.logs.trim()) {
        closeModal('logsModal');
        showToast(t('modal.toast.no_logs', 'No logs data available for this event'), 'info');
        return;
      }
      renderLogsModalContent(event);
    })
    .catch(function(err) {
      closeModal('logsModal');
      showToast(t('modal.toast.logs_error', 'Error loading logs data') + ': ' + err.message, 'error');
    });
}

// =========================================================================
//  Threat Intelligence Modal
// =========================================================================

var threatIntelRequestToken = 0;

function openThreatIntelModal(ip) {
  var normalizedIP = (ip || '').trim();
  if (!normalizedIP) {
    showToast(t('threat.modal.invalid_ip', 'Invalid IP address'), 'error');
    return;
  }

  var ipEl = document.getElementById('threatIntelModalIP');
  if (ipEl) {
    ipEl.textContent = normalizedIP;
  }
  openModal('threatIntelModal');
  setThreatIntelLoadingState();

  if (typeof fetchThreatIntelData !== 'function' || typeof renderThreatIntelData !== 'function') {
    setThreatIntelErrorState(t('threat.modal.error_generic', 'Unable to load threat intelligence data.'));
    return;
  }

  var token = ++threatIntelRequestToken;
  fetchThreatIntelData(normalizedIP)
    .then(function(data) {
      if (token !== threatIntelRequestToken) {
        return;
      }
      renderThreatIntelData(data || {}, normalizedIP);
    })
    .catch(function(err) {
      if (token !== threatIntelRequestToken) {
        return;
      }
      setThreatIntelErrorState((err && err.message) ? err.message : String(err));
    });
}

function setThreatIntelLoadingState() {
  var loading = document.getElementById('threatIntelLoadingState');
  var error = document.getElementById('threatIntelErrorState');
  var content = document.getElementById('threatIntelContent');
  if (loading) loading.classList.remove('hidden');
  if (error) error.classList.add('hidden');
  if (content) content.innerHTML = '';
}

function setThreatIntelErrorState(message) {
  var loading = document.getElementById('threatIntelLoadingState');
  var error = document.getElementById('threatIntelErrorState');
  var content = document.getElementById('threatIntelContent');
  var text = document.getElementById('threatIntelErrorText');
  if (loading) loading.classList.add('hidden');
  if (error) error.classList.remove('hidden');
  if (content) content.innerHTML = '';
  if (text) text.textContent = message || t('threat.modal.error_generic', 'Unable to load threat intelligence data.');
}

function setThreatIntelContentState() {
  var loading = document.getElementById('threatIntelLoadingState');
  var error = document.getElementById('threatIntelErrorState');
  if (loading) loading.classList.add('hidden');
  if (error) error.classList.add('hidden');
}

// =========================================================================
//  Ban Insights Modal
// =========================================================================

function openBanInsightsModal() {
  var countriesContainer = document.getElementById('countryStatsContainer');
  var recurringContainer = document.getElementById('recurringIPsContainer');
  var summaryContainer = document.getElementById('insightsSummary');

  var totals = (latestBanInsights && latestBanInsights.totals) || { overall: 0, today: 0, week: 0 };
  if (summaryContainer) {
    var summaryCards = [
      {
        label: t('logs.overview.total_events', 'Total stored events'),
        value: formatNumber(totals.overall || 0),
        sub: t('logs.modal.total_overall_note', 'Lifetime bans recorded')
      },
      {
        label: t('logs.overview.total_today', 'Today'),
        value: formatNumber(totals.today || 0),
        sub: t('logs.modal.total_today_note', 'Last 24 hours')
      },
      {
        label: t('logs.overview.total_week', 'Last 7 days'),
        value: formatNumber(totals.week || 0),
        sub: t('logs.modal.total_week_note', 'Weekly activity')
      }
    ];
    summaryContainer.innerHTML = summaryCards.map(renderStatCard).join('');
  }
  var countries = (latestBanInsights && latestBanInsights.countries) || [];
  if (!countries.length) {
    countriesContainer.innerHTML = '<p class="text-sm text-gray-500" data-i18n="logs.modal.insights_countries_empty">No bans recorded for this period.</p>';
  } else {
    var totalCountries = countries.reduce(function(sum, stat) {
      return sum + (stat.count || 0);
    }, 0) || 1;
    var countryHTML = countries.map(function(stat) {
      var label = countryLabel(stat.country);
      var percent = Math.round(((stat.count || 0) / totalCountries) * 100);
      percent = Math.min(Math.max(percent, 3), 100);
      return ''
        + '<div class="space-y-2">'
        + '  <div class="flex items-center justify-between text-sm font-medium text-gray-800">'
        + '    <span>' + escapeHtml(label) + '</span>'
        + '    <span>' + formatNumber(stat.count || 0) + '</span>'
        + '  </div>'
        + '  <div class="w-full bg-gray-200 rounded-full h-2">'
        + '    <div class="h-2 rounded-full bg-gradient-to-r from-blue-500 to-indigo-600" style="width:' + percent + '%;"></div>'
        + '  </div>'
        + '</div>';
    }).join('');
    countriesContainer.innerHTML = countryHTML;
  }
  var recurring = (latestBanInsights && latestBanInsights.recurring) || [];
  if (!recurring.length) {
    recurringContainer.innerHTML = '<p class="text-sm text-gray-500" data-i18n="logs.modal.insights_recurring_empty">No recurring IPs detected.</p>';
  } else {
    var recurringHTML = recurring.map(function(stat) {
      var statCountry = countryLabel(stat.country);
      var lastSeenLabel = stat.lastSeen ? formatDateTime(stat.lastSeen) : ' - ';
      return ''
        + '<div class="rounded-lg bg-white border border-gray-200 shadow-sm p-4">'
        + '  <div class="flex items-center justify-between">'
        + '    <div>'
        + '      <p class="font-mono text-base text-gray-900">' + escapeHtml(stat.ip || ' - ') + '</p>'
        + '      <p class="text-xs text-gray-500 mt-1">' + escapeHtml(statCountry) + '</p>'
        + '    </div>'
        + '    ' + renderEventStateLabel('recurring', formatNumber(stat.count || 0) + '×')
        + '  </div>'
        + '  <div class="mt-3 flex justify-between text-xs text-gray-500">'
        + '    <span>' + t('logs.overview.last_seen', 'Last seen') + '</span>'
        + '    <span>' + escapeHtml(lastSeenLabel) + '</span>'
        + '  </div>'
        + '</div>';
    }).join('');
    recurringContainer.innerHTML = recurringHTML;
  }
  updateTranslations();
  openModal('banInsightsModal');
  var modal = document.getElementById('banInsightsModal');
  var loadErrorShown = false;
  var showLoadError = function(err) {
    console.error('Error loading chart libraries:', err);
    if (loadErrorShown) return;
    loadErrorShown = true;
    showToast(t('logs.modal.charts_load_error', 'Could not load the charts. Check the connection and open Ban insights again.'), 'error');
  };
  // The chart libraries are ~3 MB, so they load only when insights are opened.
  // The timeline and the globe start separately: a browser without WebGL still gets the timeline.
  loadScriptOnce(assetUrl('/static/vendor/echarts/echarts.min.js'))
    .then(function() {
      if (!modal.classList.contains('hidden')) initInsightsTimeline();
    })
    .catch(showLoadError);
  loadScriptOnce(assetUrl('/static/vendor/globe/globe.gl.min.js'))
    .then(function() {
      if (!modal.classList.contains('hidden')) renderInsightsGlobe();
    })
    .catch(showLoadError);
}

// =========================================================================
//  Server Manager Modal
// =========================================================================

function openServerManager() {
  showLoading(true);
  loadServers()
    .then(function() {
      showServerManagerInfoView();
      renderServerManagerList();
      openModal('serverManagerModal');
    })
    .finally(function() {
      showLoading(false);
    });
}

// =========================================================================
//  Manage Jails Modal
// =========================================================================

var manageJailsRequest = null;
var manageJailsRequestServer = null;

function openManageJailsModal(options) {
  options = options || {};
  var actions = document.getElementById('manageJailsActions');
  if (actions) actions.classList.toggle('hidden', !currentServerId);
  if (!currentServerId) {
    document.getElementById('jailsList').innerHTML = '<div class="p-3">'
      + renderNoServerState('Jails belong to a server. Enable a server or add a new one first.', 'modal.jails_no_server', 'closeModal(\'manageJailsModal\'); openServerManager()')
      + '</div>';
    updateTranslations();
    if (!options.silent) openModal('manageJailsModal');
    return;
  }
  var requestedServerId = currentServerId;
  if (manageJailsRequest && manageJailsRequestServer === requestedServerId) return manageJailsRequest;
  manageJailsRequestServer = requestedServerId;
  if (!options.silent) showLoading(true);
  var request = fetch(withServerParam('/api/jails/manage'), {
    headers: serverHeaders()
  })
    .then(readJsonResponse)
    .then(data => {
      if (currentServerId !== requestedServerId) return;
      if (!data || data.error || (data.jails !== null && !Array.isArray(data.jails))) {
        throw new Error((data && data.error) || t('common.invalid_response', 'Unexpected response from the server'));
      }
      const jails = data.jails || [];
      const html = jails.map(jail => {
        const isEnabled = jail.enabled ? 'checked' : '';
        const escapedJailName = escapeHtml(jail.jailName);
        const jsEscapedJailName = escapeJs(jail.jailName);
        return ''
          + '<div class="flex items-center justify-between gap-3 p-3 bg-gray-50">'
          + '  <div class="flex-1"><span class="text-sm font-medium text-gray-900">' + escapedJailName + '</span>'
          + '  <p id="jail-state-' + jail.jailName.replace(/[^a-zA-Z0-9]/g, '_') + '" class="hidden text-xs text-gray-500 mt-1"></p></div>'
          + '  <div class="flex items-center gap-3">'
          + '    <button'
          + '      type="button"'
          + '      onclick="openJailConfigModal(\'' + jsEscapedJailName + '\')"'
          + '      class="text-xs px-3 py-1.5 bg-blue-500 text-white rounded hover:bg-blue-600 transition-colors whitespace-nowrap"'
          + '      data-i18n="modal.filter_config_edit"'
          + '      title="' + escapeHtml(t('modal.filter_config_edit', 'Edit filter / jail')) + '"'
          + '    >'
          + escapeHtml(t('modal.filter_config_edit', 'Edit filter / jail'))
          + '    </button>'
          + '    <button'
          + '      type="button"'
          + '      onclick="deleteJail(\'' + jsEscapedJailName + '\')"'
          + '      class="inline-flex text-xs px-3 py-1.5 bg-red-500 text-white rounded hover:bg-red-600 transition-colors whitespace-nowrap"'
          + '      title="' + escapeHtml(t('modal.delete_jail', 'Delete jail')) + '"'
          + '      aria-label="' + escapeHtml(t('modal.delete_jail', 'Delete jail')) + '"'
          + '    >'
          + '      ' + renderIcon('trash')
          + '    </button>'
          + '    <input'
          + '      type="checkbox"'
          + '      data-jail-name="' + escapedJailName + '" data-confirmed-enabled="' + String(!!jail.enabled) + '"'
          + '      id="toggle-' + jail.jailName.replace(/[^a-zA-Z0-9]/g, '_') + '"'
          + '      class="settings-switch" aria-label="' + escapedJailName + '"'
          + isEnabled
          + '    />'
          + '  </div>'
          + '</div>';
      }).join('');

      var emptyState;
      if (data.available === false) {
        emptyState = data.staleReason === 'refresh_failed' || data.refreshError
          ? renderEmptyState({
            title: 'Server not reachable', titleKey: 'dashboard.status.unavailable_title',
            body: 'Unable to load jails. Check the server connection.', bodyKey: 'modal.jails_unavailable'
          })
          : renderLoadingState(t('modal.loading_jails', 'Loading jails…'));
      } else if (!html) {
        emptyState = renderEmptyState({
          title: 'No jails on this server', titleKey: 'modal.no_jails_title',
          body: 'Create a jail to protect a service on this server.', bodyKey: 'modal.no_jails_body'
        });
      }
      document.getElementById('jailsList').innerHTML = emptyState ? '<div class="p-3">' + emptyState + '</div>' : html;

      document.querySelectorAll('#jailsList input[type="checkbox"]').forEach(function(checkbox) {
        checkbox.addEventListener('change', function() {
          saveManageJailsSingle(checkbox);
        });
      });

      if (typeof updateJailChangeProgress === 'function') updateJailChangeProgress();

      if (!options.silent) openModal('manageJailsModal');
    })
    .catch(err => showToast(t('modal.toast.fetch_jails_error', 'Error fetching jails') + ': ' + err.message, 'error'))
    .finally(function() {
      if (manageJailsRequest === request) manageJailsRequest = null;
      if (!options.silent) showLoading(false);
    });
  manageJailsRequest = request;
  return request;
}

// =========================================================================
//  Create Jail Modal
// =========================================================================

function openCreateJailModal() {
  document.getElementById('newJailName').value = '';
  document.getElementById('newJailContent').value = '';
  const filterSelect = document.getElementById('newJailFilter');
  if (filterSelect) {
    filterSelect.value = '';
  }
  showLoading(true);
  fetch(withServerParam('/api/filters'), {
    headers: serverHeaders()
  })
    .then(readJsonResponse)
    .then(data => {
      if (filterSelect) {
        filterSelect.innerHTML = '<option value="" data-i18n="modal.jail_filter_placeholder">' + escapeHtml(t('modal.jail_filter_placeholder', '-- Select a filter --')) + '</option>';
        if (data && data.filters && data.filters.length > 0) {
          data.filters.forEach(filter => {
            const opt = document.createElement('option');
            opt.value = filter;
            opt.textContent = filter;
            filterSelect.appendChild(opt);
          });
        }
      }
      openModal('createJailModal');
    })
    .catch(err => {
      console.error('Error loading filters:', err);
      openModal('createJailModal');
    })
    .finally(() => showLoading(false));
}

// =========================================================================
//  Create Filter Modal
// =========================================================================

function openCreateFilterModal() {
  document.getElementById('newFilterName').value = '';
  document.getElementById('newFilterContent').value = '';
  openModal('createFilterModal');
}

// =========================================================================
//  Jail / Filter Config Editor Modal
// =========================================================================

function openJailConfigModal(jailName) {
  currentJailForConfig = jailName;
  var filterTextArea = document.getElementById('filterConfigTextarea');
  var jailTextArea = document.getElementById('jailConfigTextarea');
  filterTextArea.value = '';
  jailTextArea.value = '';

  // Prevent browser extensions from interfering
  preventExtensionInterference(filterTextArea);
  preventExtensionInterference(jailTextArea);

  document.getElementById('modalJailName').textContent = jailName;
  document.getElementById('testLogpathSection').classList.add('hidden');
  document.getElementById('logpathResults').classList.add('hidden');

  showLoading(true);
  var url = '/api/jails/' + encodeURIComponent(jailName) + '/config';
  fetch(withServerParam(url), {
    headers: serverHeaders()
  })
    .then(readJsonResponse)
    .then(function(data) {
      data = data || {};
      filterTextArea.value = data.filter || '';
      jailTextArea.value = data.jailConfig || '';

      var filterFilePathEl = document.getElementById('filterFilePath');
      var jailFilePathEl = document.getElementById('jailFilePath');
      if (filterFilePathEl && data.filterFilePath) {
        filterFilePathEl.textContent = data.filterFilePath;
        filterFilePathEl.style.display = 'block';
      } else if (filterFilePathEl) {
        filterFilePathEl.style.display = 'none';
      }
      if (jailFilePathEl && data.jailFilePath) {
        jailFilePathEl.textContent = data.jailFilePath;
        jailFilePathEl.style.display = 'block';
      } else if (jailFilePathEl) {
        jailFilePathEl.style.display = 'none';
      }

      // Update logpath button visibility
      updateLogpathButtonVisibility();
      
      // Show hint for local servers
      var localServerHint = document.getElementById('localServerLogpathHint');
      if (localServerHint && currentServer && currentServer.type === 'local') {
        localServerHint.classList.remove('hidden');
      } else if (localServerHint) {
        localServerHint.classList.add('hidden');
      }

      jailTextArea.removeEventListener('input', updateLogpathButtonVisibility);
      jailTextArea.addEventListener('input', updateLogpathButtonVisibility);

      preventExtensionInterference(filterTextArea);
      preventExtensionInterference(jailTextArea);
      openModal('jailConfigModal');

      setTimeout(function() {
        preventExtensionInterference(filterTextArea);
        preventExtensionInterference(jailTextArea);
      }, 200);
    })
    .catch(function(err) {
      showToast(t('modal.toast.load_config_error', 'Error loading config') + ': ' + err.message, 'error');
    })
    .finally(function() {
      showLoading(false);
    });
}
