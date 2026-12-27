// Modal management for Fail2ban UI
"use strict";

// =========================================================================
//  Modal Lifecycle
// =========================================================================

// Open dialogs from bottom to top, each with the element that had the focus before.
var openModals = [];

function updateBodyScrollLock() {
  document.body.classList.toggle('modal-open', openModals.length > 0);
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
  var entry = openModals.find(function(item) { return item.id === modalId; });
  openModals = openModals.filter(function(item) { return item !== entry; });
  updateBodyScrollLock();
  var opener = entry && entry.opener;
  if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
}

function openModal(modalId) {
  var modal = document.getElementById(modalId);
  if (!modal || !modal.classList.contains('hidden')) {
    updateBodyScrollLock();
    return;
  }
  openModals.push({ id: modalId, opener: document.activeElement, changed: false });
  modal.classList.remove('hidden');
  updateBodyScrollLock();
  var content = modal.querySelector('.modal-content');
  if (content) {
    content.setAttribute('tabindex', '-1');
    content.focus();
  }
}

// After saving, closing the dialog loses nothing any more.
function markModalSaved(modalId) {
  var entry = openModals.find(function(item) { return item.id === modalId; });
  if (entry) entry.changed = false;
}

// Escape and a click beside the dialog. Typed text is not thrown away without asking.
function dismissTopModal() {
  var top = openModals[openModals.length - 1];
  if (!top) return;
  if (top.id === 'confirmActionModal') {
    if (confirmDialogPending) confirmDialogPending.finish(false);
    return;
  }
  if (!top.changed) {
    closeModal(top.id);
    return;
  }
  confirmDiscard(top.id).then(function(confirmed) { if (confirmed) closeModal(top.id); });
}

// Resolves true when nothing typed gets lost, or when the user agrees to lose it.
function confirmDiscard(modalId) {
  var entry = openModals.find(function(item) { return item.id === modalId; });
  if (!entry || !entry.changed) return Promise.resolve(true);
  return confirmAction({
    title: t('modal.discard_title', 'Discard your changes?'),
    message: t('modal.discard_message', 'What you typed in this window is not saved.'),
    confirmLabel: t('modal.discard', 'Discard'),
    danger: true
  });
}

// Index of the element that receives focus on Tab, so focus never leaves the dialog.
function modalFocusIndex(count, current, backwards) {
  if (count < 1) return -1;
  if (current < 0) return backwards ? count - 1 : 0;
  return (current + (backwards ? count - 1 : 1)) % count;
}

function onModalKeydown(event) {
  var top = openModals[openModals.length - 1];
  if (!top) return;
  if (event.key === 'Escape') {
    event.preventDefault();
    dismissTopModal();
  } else if (event.key === 'Tab') {
    var modal = document.getElementById(top.id);
    var items = Array.from(modal.querySelectorAll('a[href], button, input, select, textarea, summary, [tabindex="0"]'))
      .filter(function(element) { return !element.disabled && element.getClientRects().length > 0; });
    var current = items.indexOf(document.activeElement);
    var next = modalFocusIndex(items.length, current, event.shiftKey);
    // Between the first and the last element the browser moves the focus itself.
    if (current >= 0 && next === current + (event.shiftKey ? -1 : 1)) return;
    event.preventDefault();
    if (next >= 0) items[next].focus();
  }
}

function initModals() {
  document.addEventListener('keydown', onModalKeydown);
  document.querySelectorAll('.modal').forEach(function(modal) {
    modal.addEventListener('mousedown', function(event) {
      if (event.target === modal || event.target.classList.contains('modal-backdrop')) dismissTopModal();
    });
    modal.addEventListener('input', function(event) {
      var entry = openModals.find(function(item) { return item.id === modal.id; });
      if (entry && event.target.closest('[data-draft]')) entry.changed = true;
    });
  });
}

// =========================================================================
//  Confirmation Dialog
// =========================================================================

var confirmDialogPending = null;

function confirmButtonClass(danger) {
  return 'btn ' + (danger ? 'btn-danger' : 'btn-primary');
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
    function onConfirm() { finish(true); }
    function onCancel() { finish(false); }
    function finish(confirmed) {
      if (confirmDialogPending !== pending) return;
      confirmDialogPending = null;
      confirmButton.removeEventListener('click', onConfirm);
      cancelButton.removeEventListener('click', onCancel);
      closeModal('confirmActionModal');
      resolve(confirmed);
    }
    var pending = { finish: finish };
    confirmDialogPending = pending;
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

// One line per entry: name, share as a bar, number.
function renderInsightsBars(rows) {
  var max = rows.reduce(function(top, row) { return Math.max(top, row.count); }, 0) || 1;
  return rows.map(function(row) {
    return '<div class="insights-bar"><span class="insights-bar-name">' + escapeHtml(row.label) + '</span>'
      + '<span class="insights-bar-track"><span style="width:' + Math.max(1, Math.round(row.count / max * 100)) + '%"></span></span>'
      + '<span class="insights-bar-count">' + formatNumber(row.count) + '</span></div>';
  }).join('');
}

function renderInsightsLists(insights, serverCounts) {
  var empty = '<p class="text-sm text-gray-500" data-i18n="logs.modal.insights_countries_empty">No bans recorded for this period.</p>';
  var countries = ((insights && insights.countries) || []).map(function(stat) { return { label: countryLabel(stat.country), count: stat.count || 0 }; });
  document.getElementById('countryStatsContainer').innerHTML = renderInsightsBars(countries) || empty;
  var servers = Object.keys(serverCounts || {}).map(function(id) { return { label: serverDisplayName(id, serversCache), count: serverCounts[id] || 0 }; })
    .sort(function(a, b) { return b.count - a.count; });
  document.getElementById('serverStatsContainer').innerHTML = renderInsightsBars(servers) || empty;
  var recurring = (insights && insights.recurring) || [];
  var recurringTotal = (insights && insights.recurringTotal) || 0;
  document.getElementById('recurringIPsCount').textContent = recurringTotal > recurring.length
    ? t('logs.modal.insights_recurring_shown', '{shown} of {total}').replace('{shown}', formatNumber(recurring.length)).replace('{total}', formatNumber(recurringTotal))
    : (recurringTotal ? formatNumber(recurringTotal) : '');
  document.getElementById('recurringIPsContainer').innerHTML = recurring.length ? recurring.map(function(stat) {
    return '<div class="insights-recurring"><span class="insights-bar-name">' + escapeHtml(stat.ip || '') + '</span>'
      + '<span class="text-gray-500">' + escapeHtml(countryLabel(stat.country)) + '</span>'
      + '<span class="insights-bar-count">' + formatNumber(stat.count || 0) + '×</span>'
      + '<span class="insights-recurring-seen">' + escapeHtml(t('logs.modal.last_ban', 'Last ban')) + ' ' + escapeHtml(stat.lastSeen ? formatDateTimeShort(stat.lastSeen) : '') + '</span></div>';
  }).join('') : '<p class="text-sm text-gray-500" data-i18n="logs.modal.insights_recurring_empty">No recurring IPs detected.</p>';
}

function openBanInsightsModal() {
  ['countryStatsContainer', 'serverStatsContainer', 'recurringIPsContainer'].forEach(function(id) { document.getElementById(id).innerHTML = renderLoadingState(); });
  document.getElementById('recurringIPsCount').textContent = '';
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
      selectedServerId = '';
      showServerList();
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
  var jailsTitle = document.getElementById('manageJailsModalTitle');
  if (currentServer) {
    jailsTitle.removeAttribute('data-i18n');
    jailsTitle.textContent = t('modal.jails_on_server', 'Jails on {server}').replace('{server}', currentServer.name || currentServer.id);
  } else {
    setI18nText(jailsTitle, 'modal.manage_jails_title', 'Manage jails');
  }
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
          + '<div class="row-list-item jail-item">'
          + '  <div class="min-w-0 flex-1"><span class="text-sm font-medium text-gray-900 break-words">' + escapedJailName + '</span>'
          + '  <p id="jail-state-' + jail.jailName.replace(/[^a-zA-Z0-9]/g, '_') + '" class="hidden text-xs text-gray-500 mt-1"></p></div>'
          + '  <div class="row-actions">'
          + '    <button type="button" class="btn btn-sm btn-primary" onclick="openJailConfigModal(\'' + jsEscapedJailName + '\')" data-i18n="modal.edit">' + escapeHtml(t('modal.edit', 'Edit')) + '</button>'
          + '    <button type="button" class="btn btn-sm btn-danger" onclick="deleteJail(\'' + jsEscapedJailName + '\')" data-i18n="modal.delete">' + escapeHtml(t('modal.delete', 'Delete')) + '</button>'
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
      const list = document.getElementById('jailsList');
      const focusState = captureFocusState(list);
      list.innerHTML = emptyState ? '<div class="p-3">' + emptyState + '</div>' : html;

      document.querySelectorAll('#jailsList input[type="checkbox"]').forEach(function(checkbox) {
        checkbox.addEventListener('change', function() {
          saveManageJailsSingle(checkbox);
        });
      });

      if (typeof updateJailChangeProgress === 'function') updateJailChangeProgress();
      restoreFocusState(focusState);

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
