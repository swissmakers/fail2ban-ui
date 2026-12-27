// Filter debug functions for Fail2ban UI
"use strict";

// =========================================================================
//  Filter creation
// =========================================================================

function createFilter() {
  var actionServerId = currentServerId;
  const filterName = document.getElementById('newFilterName').value.trim();
  const content = document.getElementById('newFilterContent').value.trim();

  if (!filterName) {
    showToast(t('filters.toast.name_required', 'Filter name is required'), 'error');
    return;
  }

  fetch(withServerParam('/api/filters'), {
    method: 'POST',
    headers: serverHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      filterName: filterName,
      content: content
    })
  })
    .then(function(res) {
      if (res.status === 202 && currentServerId === actionServerId) closeModal('createFilterModal');
      return readJsonResponse(res);
    })
    .then(function(data) {
      if (!data.operationId) showToast(apiMessage(data, 'filters.toast.create_success', 'Filter created successfully'), 'success');
      if (currentServerId === actionServerId) loadFilters();
    })
    .catch(function(err) {
      console.error('Error creating filter:', err);
      if (!err.operation) showToast(t('filters.toast.create_error', 'Error creating filter') + ': ' + err.message, 'error');
    });
}

// =========================================================================
//  Filter Loading
// =========================================================================

function loadFilters() {
  showLoading(true);
  fetch(withServerParam('/api/filters'), {
    headers: serverHeaders()
  })
    .then(readJsonResponse)
    .then(data => {
      data = data || {};
      const select = document.getElementById('filterSelect');
      const notice = document.getElementById('filterNotice');
      if (notice) {
        if (data.messageKey) {
          notice.classList.remove('hidden');
          notice.textContent = t(data.messageKey, data.message || '');
        } else {
          notice.classList.add('hidden');
          notice.textContent = '';
        }
      }
      select.innerHTML = '';
      const deleteBtn = document.getElementById('deleteFilterBtn');
      if (!data.filters || data.filters.length === 0) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = t('filter_debug.no_filters', 'No filters found');
        select.appendChild(opt);
        if (deleteBtn) deleteBtn.disabled = true;
      } else {
        data.filters.forEach(f => {
          const opt = document.createElement('option');
          opt.value = f;
          opt.textContent = f;
          select.appendChild(opt);
        });
        if (deleteBtn) deleteBtn.disabled = !select.value;
        if (select.value) {
          loadFilterContent(select.value);
        }
      }
    })
    .catch(err => {
      showToast(t('filters.toast.load_error', 'Error loading filters') + ': ' + err.message, 'error');
    })
    .finally(() => showLoading(false));
}

function loadFilterContent(filterName) {
  const filterContentTextarea = document.getElementById('filterContentTextarea');
  const editBtn = document.getElementById('editFilterContentBtn');
  if (!filterContentTextarea) return;

  showLoading(true);
  fetch(withServerParam('/api/filters/' + encodeURIComponent(filterName) + '/content'), {
    headers: serverHeaders()
  })
    .then(readJsonResponse)
    .then(data => {
      filterContentTextarea.value = (data && data.content) || '';
      setFilterEditMode(false);
      if (editBtn) editBtn.classList.remove('hidden');
    })
    .catch(err => {
      showToast(t('filters.toast.load_content_error', 'Error loading filter content') + ': ' + err.message, 'error');
      resetFilterContentView();
    })
    .finally(() => showLoading(false));
}

// Empty, read-only filter editor without the edit button.
function resetFilterContentView() {
  const filterContentTextarea = document.getElementById('filterContentTextarea');
  const editBtn = document.getElementById('editFilterContentBtn');
  if (filterContentTextarea) {
    filterContentTextarea.value = '';
  }
  setFilterEditMode(false);
  if (editBtn) editBtn.classList.add('hidden');
}

// =========================================================================
//  Filter Editing (on the filter section)
// =========================================================================

// Edits in the filter section are only used for the test run, never saved.
function setFilterEditMode(editable) {
  const filterContentTextarea = document.getElementById('filterContentTextarea');
  const editBtn = document.getElementById('editFilterContentBtn');
  if (filterContentTextarea) {
    filterContentTextarea.readOnly = !editable;
    filterContentTextarea.classList.toggle('bg-gray-50', !editable);
    filterContentTextarea.classList.toggle('bg-white', editable);
  }
  if (editBtn) {
    if (editable) {
      setI18nText(editBtn, 'filter_debug.cancel_edit', 'Cancel');
    } else {
      setI18nText(editBtn, 'filter_debug.edit_filter', 'Edit');
    }
  }
}

function toggleFilterContentEdit() {
  const filterContentTextarea = document.getElementById('filterContentTextarea');
  if (filterContentTextarea) {
    setFilterEditMode(filterContentTextarea.readOnly);
  }
}

// =========================================================================
//  Filter deletion
// =========================================================================

function deleteFilter() {
  var actionServerId = currentServerId;
  const filterName = document.getElementById('filterSelect').value;
  if (!filterName) {
    showToast(t('filters.toast.select_delete', 'Please select a filter to delete'), 'info');
    return;
  }

  return confirmAction({
    title: t('filters.confirm.delete_title', 'Delete filter'),
    message: t('filters.confirm.delete', 'Are you sure you want to delete the filter "{name}"? This action cannot be undone.').replace('{name}', filterName),
    confirmLabel: t('filters.confirm.delete_title', 'Delete filter'),
    danger: true
  }).then(function(confirmed) {
    if (!confirmed) return;
    return fetch(withServerParam('/api/filters/' + encodeURIComponent(filterName)), {
      method: 'DELETE',
      headers: serverHeaders()
    })
      .then(readJsonResponse)
      .then(function(data) {
        if (!data.operationId) showToast(apiMessage(data, 'filters.toast.delete_success', 'Filter deleted successfully'), 'success');
        if (currentServerId !== actionServerId) return;
        loadFilters();
        document.getElementById('testResults').innerHTML = '';
        document.getElementById('testResults').classList.add('hidden');
        document.getElementById('logLinesTextarea').value = '';
        resetFilterContentView();
      })
      .catch(function(err) {
        console.error('Error deleting filter:', err);
        if (!err.operation) showToast(t('filters.toast.delete_error', 'Error deleting filter') + ': ' + err.message, 'error');
      });
  });
}

// =========================================================================
//  Filter Testing
// =========================================================================

function testSelectedFilter() {
  const filterName = document.getElementById('filterSelect').value;
  const lines = document.getElementById('logLinesTextarea').value.split('\n').filter(line => line.trim() !== '');
  const filterContentTextarea = document.getElementById('filterContentTextarea');
  
  if (!filterName) {
    showToast(t('filters.toast.select_filter', 'Please select a filter.'), 'info');
    return;
  }
  if (lines.length === 0) {
    showToast(t('filters.toast.enter_log_lines', 'Please enter at least one log line to test.'), 'info');
    return;
  }
  const testResultsEl = document.getElementById('testResults');
  testResultsEl.classList.add('hidden');
  testResultsEl.innerHTML = '';
  showLoading(true);
  const showMatches = document.getElementById('filterShowMatches').checked;
  const requestBody = {
    filterName: filterName,
    logLines: lines,
    verbose: showMatches
  };
  if (filterContentTextarea && !filterContentTextarea.readOnly) {
    const filterContent = filterContentTextarea.value.trim();
    if (filterContent) {
      requestBody.filterContent = filterContent;
    }
  }
  fetch(withServerParam('/api/filters/test'), {
    method: 'POST',
    headers: serverHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(requestBody)
  })
    .then(readJsonResponse)
    .then(data => {
      data = data || {};
      renderTestResults(data.output || '', data.filterPath || '', { verbose: !!data.verbose, agentTooOld: showMatches && !data.verbose });
    })
    .catch(err => {
      showToast(t('filters.toast.test_error', 'Error testing filter') + ': ' + err.message, 'error');
    })
    .finally(() => showLoading(false));
}

// The detailed output lists every pattern of the filter, for example "|  12) [0] ^User ..." when nothing matched it.
// Everything after the "Lines:" summary is copied from the log and stays as it is.
function hideUnmatchedPatterns(output) {
  const lines = output.split('\n');
  const summary = lines.findIndex(line => /^Lines: \d+ lines/.test(line));
  const shown = lines.filter((line, index) => (summary >= 0 && index > summary) || !/^\|\s+(?:\d+\) )?\[0\] /.test(line));
  return { text: shown.join('\n'), hidden: lines.length - shown.length };
}

const MATCHED_IPS_SHOWN = 10;

// Finds the lines like "|      192.0.2.1  Sun Dec 27 08:14:02 2026", by line number.
// Patterns that start with F-NOFAIL or F-MLFGAINED (a login, a closed connection) never count as a failure and are left out.
function findMatchedIps(output) {
  const found = new Map();
  let inFailregex = false, pattern = 0, counts = false;
  output.split('\n').forEach((line, index) => {
    if (/^Failregex: /.test(line)) inFailregex = true;
    else if (line.startsWith('`-')) inFailregex = false;
    if (!inFailregex) return;
    const regex = line.match(/^\|\s+(\d+)\) \[\d+\] (.*)$/);
    if (regex) {
      pattern = Number(regex[1]);
      counts = !/^\^?(?:<F-[A-Z_]+>)*<F-(?:NOFAIL|MLFGAINED)>/.test(regex[2]);
      return;
    }
    const match = line.match(/^\|\s{6}(.+?)  \w{3} \w{3} \d\d \d\d:\d\d:\d\d \d{4}( \(multiple regex matched\))?$/);
    if (match && counts) found.set(index, { ip: match[1], text: line.slice(7), pattern: pattern, repeated: !!match[2] });
  });
  return found;
}

function highlightMatchedIps(output) {
  const found = findMatchedIps(output);
  return output.split('\n').map((line, index) => {
    const match = found.get(index);
    if (!match) return escapeHtml(line);
    return escapeHtml(line.slice(0, 7)) + '<span class="font-semibold text-yellow-300">' + escapeHtml(match.text) + '</span>';
  }).join('\n');
}

// A log line that several patterns match is printed once per pattern, but counts only once.
function countMatchedIps(output) {
  const counts = new Map(), firstPattern = new Map();
  findMatchedIps(output).forEach(match => {
    if (match.repeated) {
      if (!firstPattern.has(match.text)) firstPattern.set(match.text, match.pattern);
      if (firstPattern.get(match.text) !== match.pattern) return;
    }
    counts.set(match.ip, (counts.get(match.ip) || 0) + 1);
  });
  return [...counts].sort((a, b) => b[1] - a[1]);
}

function renderMatchedIps(output) {
  const ips = countMatchedIps(output);
  if (!ips.length) return '';
  const more = ips.length - MATCHED_IPS_SHOWN;
  return '<div class="mb-3 p-2 bg-gray-800 rounded text-sm break-words">'
    + '<span class="text-gray-400">' + escapeHtml(t('filter_debug.matched_ips', 'Matched IPs:')) + '</span> '
    + ips.slice(0, MATCHED_IPS_SHOWN).map(([ip, count]) => '<span class="text-yellow-300">' + escapeHtml(ip) + '</span>&nbsp;(' + formatNumber(count) + ')').join(', ')
    + (more > 0 ? ' <span class="text-gray-400">' + escapeHtml(t('filter_debug.matched_ips_more', 'and {count} more').replace('{count}', formatNumber(more))) + '</span>' : '')
    + '</div>';
}

function renderTestResults(output, filterPath, options) {
  options = options || {};
  const result = options.verbose ? hideUnmatchedPatterns(output) : { text: output, hidden: 0 };
  const testResultsEl = document.getElementById('testResults');
  let html = '<h5 class="text-lg font-medium text-white mb-4" data-i18n="filter_debug.test_results_title">Test Results</h5>';

  if (filterPath) {
    html += '<div class="mb-3 p-2 bg-gray-800 rounded text-sm">';
    html += '<span class="text-gray-400">' + escapeHtml(t('filter_debug.used_filter', 'Used filter:')) + '</span> ';
    html += '<span class="text-yellow-300 font-mono">' + escapeHtml(filterPath) + '</span>';
    html += '</div>';
  }
  if (!output || output.trim() === '') {
    html += '<p class="text-gray-400" data-i18n="filter_debug.no_matches">No output received.</p>';
  } else {
    if (options.agentTooOld) {
      html += '<p class="mb-3 text-yellow-300">' + escapeHtml(t('filter_debug.agent_too_old', 'The agent on this server does not support this yet. Update the agent to see IP and time of every match.')) + '</p>';
    }
    html += renderMatchedIps(output);
    if (result.hidden) {
      html += '<p id="hiddenPatternsNote" class="mb-3 text-gray-400">' + escapeHtml(t('filter_debug.patterns_hidden', '{count} patterns without a hit are hidden.').replace('{count}', result.hidden))
        + ' <button type="button" id="showAllPatternsBtn" class="btn-link" data-i18n="filter_debug.show_all_patterns">Show all</button></p>';
    }
    html += '<pre id="testResultsOutput" class="text-white whitespace-pre-wrap overflow-x-auto">' + highlightMatchedIps(result.text) + '</pre>';
  }
  testResultsEl.innerHTML = html;
  if (result.hidden) {
    document.getElementById('showAllPatternsBtn').addEventListener('click', function() {
      document.getElementById('testResultsOutput').innerHTML = highlightMatchedIps(output);
      document.getElementById('hiddenPatternsNote').remove();
    });
  }
  testResultsEl.classList.remove('hidden');
  updateTranslations();
  testResultsEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// =========================================================================
//  Filter Section Init
// =========================================================================

function showFilterSection() {
  const testResultsEl = document.getElementById('testResults');
  testResultsEl.innerHTML = '';
  testResultsEl.classList.add('hidden');
  document.getElementById('logLinesTextarea').value = '';
  resetFilterContentView();
  var noServer = document.getElementById('filterNoServer');
  document.getElementById('filterDebugCard').classList.toggle('hidden', !currentServerId);
  noServer.classList.toggle('hidden', !!currentServerId);
  if (!currentServerId) {
    document.getElementById('filterNotice').classList.add('hidden');
    noServer.innerHTML = renderNoServerState('Filter Debug tests filters on a server. Enable a server or add a new one first.', 'filter_debug.not_available');
    updateTranslations();
    document.getElementById('filterSelect').innerHTML = '';
    document.getElementById('deleteFilterBtn').disabled = true;
    return;
  }
  noServer.innerHTML = '';
  loadFilters();
}

// Reopens the visible page when a server gets enabled or the last one disabled.
function syncFilterSectionServer() {
  var section = document.getElementById('filterSection');
  var noServer = document.getElementById('filterNoServer');
  if (!section || !noServer || section.classList.contains('hidden')) return;
  if (noServer.classList.contains('hidden') === !!currentServerId) return;
  showFilterSection();
}

const filterSelectElement = document.getElementById('filterSelect');
if (filterSelectElement) {
  filterSelectElement.addEventListener('change', function() {
    document.getElementById('deleteFilterBtn').disabled = !filterSelectElement.value;
    if (filterSelectElement.value) {
      loadFilterContent(filterSelectElement.value);
    } else {
      resetFilterContentView();
    }
  });
}
