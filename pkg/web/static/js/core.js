// Core UI utilities: loading overlay, toasts, formatting, search, and navigation.
"use strict";

// =========================================================================
//  Loading Overlay
// =========================================================================

function showLoading(show) {
  var overlay = document.getElementById('loading-overlay');
  if (overlay) {
    if (show) {
      overlay.style.setProperty('display', 'flex', 'important');
      setTimeout(() => overlay.classList.add('show'), 10);
    } else {
      overlay.classList.remove('show');
      setTimeout(() => overlay.style.setProperty('display', 'none', 'important'), 400);
    }
  }
}

// =========================================================================
//  Toast Notifications
// =========================================================================

function showToast(message, type, duration) {
  var container = document.getElementById('toast-container');
  if (!container || !message) return;
  
  // Show ban/unban events as their own styled toast
  if (typeof message === 'object' && message.type === 'ban_event') {
    showBanEventToast(message.data || message);
    return;
  }
  
  var toast = document.createElement('div');
  var variant = type || 'info';
  toast.className = 'toast toast-' + variant;

  var wrapper = document.createElement('div');
  wrapper.className = 'flex items-start';

  var textSpan = document.createElement('span');
  textSpan.className = 'flex-1';
  textSpan.textContent = message;

  var closeBtn = document.createElement('button');
  closeBtn.className = 'flex-shrink-0 ml-2 mt-0.5 opacity-60 hover:opacity-100 focus:outline-none';
  closeBtn.setAttribute('aria-label', t('modal.close', 'Close'));
  closeBtn.innerHTML = renderIcon('x');

  wrapper.appendChild(textSpan);
  wrapper.appendChild(closeBtn);
  toast.appendChild(wrapper);

  closeBtn.addEventListener('click', function(e) {
    e.stopPropagation();
    clearTimeout(autoRemoveTimer);
    toast.classList.remove('show');
    setTimeout(function() { toast.remove(); }, 300);
  });

  container.appendChild(toast);
  requestAnimationFrame(function() {
    toast.classList.add('show');
  });
  var autoRemoveTimer = setTimeout(function() {
    toast.classList.remove('show');
    setTimeout(function() {
      toast.remove();
    }, 300);
  }, duration || 5000);
}

// Shared by live events and completed background ban/unban actions.
function banEventToastHTML(event, operationId) {
  var isUnban = event.eventType === 'unban';
  var unknown = t('common.unknown', 'Unknown');
  var ip = event.ip || unknown;
  var jail = event.jail || unknown;
  var server = event.serverName || event.serverId || unknown;
  var country = event.country || '';

  var title = isUnban ? t('toast.unban.title', 'IP unblocked') : t('toast.ban.title', 'New block occurred');
  var action = isUnban ? t('toast.unban.action', 'unblocked from') : t('toast.ban.action', 'banned in');
  var icon = isUnban ? renderIcon('check-circle', 'text-green-400') : renderIcon('shield-check', 'text-red-500');

  return ''
    + '<div class="flex items-start gap-3">'
    + '  <div class="flex-shrink-0 mt-1">'
    + '    ' + icon
    + '  </div>'
    + '  <div class="flex-1 min-w-0">'
    + '    <div class="font-semibold text-sm">' + escapeHtml(title) + '</div>'
    + '    <div class="text-sm mt-1">'
    + '      <span class="font-mono font-semibold">' + escapeHtml(ip) + '</span>'
    + '      <span> ' + escapeHtml(action) + ' </span>'
    + '      <span class="font-semibold">' + escapeHtml(jail) + '</span>'
    + '    </div>'
    + '    <div class="text-xs text-gray-400 mt-1">'
    + '      ' + escapeHtml(server) + (country ? ' - ' + escapeHtml(country) : '')
    + '    </div>'
    + '  </div>'
    + '  <button type="button"' + (operationId ? ' data-dismiss-operation="' + escapeHtml(operationId) + '"' : '') + ' class="flex-shrink-0 ml-2 mt-0.5 text-gray-400 hover:text-white focus:outline-none" aria-label="' + escapeHtml(t('modal.close', 'Close')) + '">'
    + '    ' + renderIcon('x')
    + '  </button>'
    + '</div>';
}

var BAN_TOAST_BURST_WINDOW_MS = 10000;
var BAN_TOAST_BURST_THRESHOLD = 3;
var banToastBursts = Object.create(null);

function banToastBurst(state, event, now) {
  var key = JSON.stringify([event.serverId || '', event.eventType === 'unban' ? 'unban' : 'ban']);
  var burst = state[key] || (state[key] = { times: [], count: 0, jails: [], summary: false, dismissed: false });
  burst.times = burst.times.filter(function(time) { return now - time < BAN_TOAST_BURST_WINDOW_MS; });
  if (!burst.times.length) {
    burst.count = 0;
    burst.jails = [];
    burst.summary = false;
    burst.dismissed = false;
  }
  burst.times.push(now);
  burst.count++;
  if (event.jail && burst.jails.indexOf(event.jail) === -1) burst.jails.push(event.jail);
  if (burst.times.length > BAN_TOAST_BURST_THRESHOLD) burst.summary = true;
  return burst;
}

function banEventBurstToastHTML(burst, event) {
  var isUnban = event.eventType === 'unban';
  var title = (isUnban ? t('toast.unban.burst_title', '{count} IPs unblocked') : t('toast.ban.burst_title', '{count} new blocks'))
    .replace('{count}', burst.count);
  var jails = burst.jails.slice(0, 3).join(', ') + (burst.jails.length > 3 ? ', …' : '');
  var server = event.serverName || event.serverId || t('common.unknown', 'Unknown');
  var icon = isUnban ? renderIcon('check-circle', 'text-green-400') : renderIcon('shield-check', 'text-red-500');
  return ''
    + '<div class="flex items-start gap-3">'
    + '  <div class="flex-shrink-0 mt-1">'
    + '    ' + icon
    + '  </div>'
    + '  <div class="flex-1 min-w-0">'
    + '    <div class="font-semibold text-sm">' + escapeHtml(title) + '</div>'
    + '    <div class="text-sm mt-1 font-semibold break-words">' + escapeHtml(jails) + '</div>'
    + '    <div class="text-xs text-gray-400 mt-1">' + escapeHtml(server) + '</div>'
    + '  </div>'
    + '  <button type="button" class="flex-shrink-0 ml-2 mt-0.5 text-gray-400 hover:text-white focus:outline-none" aria-label="' + escapeHtml(t('modal.close', 'Close')) + '">'
    + '    ' + renderIcon('x')
    + '  </button>'
    + '</div>';
}

function showBanEventBurstToast(container, burst, event) {
  if (burst.dismissed) return;
  var hide = function() {
    clearTimeout(burst.timer);
    var toast = burst.toast;
    burst.toast = null;
    if (!toast) return;
    toast.classList.remove('show');
    setTimeout(function() { toast.remove(); }, 300);
  };
  if (!burst.toast || !burst.toast.isConnected) {
    var toast = document.createElement('div');
    toast.className = event.eventType === 'unban' ? 'toast toast-unban-event' : 'toast toast-ban-event';
    toast.style.cursor = 'pointer';
    toast.addEventListener('click', function(e) {
      if (e.target.closest('button')) {
        e.stopPropagation();
        burst.dismissed = true;
        hide();
        return;
      }
      var logSection = document.getElementById('logOverview');
      if (logSection) logSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    container.appendChild(toast);
    requestAnimationFrame(function() { toast.classList.add('show'); });
    burst.toast = toast;
  }
  burst.toast.innerHTML = banEventBurstToastHTML(burst, event);
  clearTimeout(burst.timer);
  burst.timer = setTimeout(hide, 5000);
}

// One function for both ban and unban events
function showBanEventToast(event) {
  var container = document.getElementById('toast-container');
  if (!container || !event) return;
  if (typeof handleOperationBanEventToast === 'function' && handleOperationBanEventToast(event)) return;
  var burst = banToastBurst(banToastBursts, event, Date.now());
  if (burst.summary) {
    showBanEventBurstToast(container, burst, event);
    return;
  }

  var isUnban = event.eventType === 'unban';
  var toast = document.createElement('div');
  var visible = true;
  toast.className = isUnban ? 'toast toast-unban-event' : 'toast toast-ban-event';

  toast.innerHTML = banEventToastHTML(event);

  var closeBtn = toast.querySelector('button');
  closeBtn.addEventListener('click', function(e) {
    e.stopPropagation();
    visible = false;
    clearTimeout(autoRemoveTimer);
    toast.classList.remove('show');
    setTimeout(function() { toast.remove(); }, 300);
  });

  // Click on toast body scrolls to ban events table
  toast.addEventListener('click', function() {
    var logSection = document.getElementById('logOverview');
    if (logSection) {
      logSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  });

  toast.style.cursor = 'pointer';
  container.appendChild(toast);

  requestAnimationFrame(function() {
    toast.classList.add('show');
  });

  var autoRemoveTimer = setTimeout(function() {
    visible = false;
    toast.classList.remove('show');
    setTimeout(function() {
      toast.remove();
    }, 300);
  }, 5000);
  if (typeof rememberBanEventToast === 'function') {
    rememberBanEventToast(event, function() {
      clearTimeout(autoRemoveTimer);
      visible = false;
      toast.remove();
    }, function() { return visible; });
  }
}

// =========================================================================
//  Formatting Helpers
// =========================================================================

// Escape HTML special characters to prevent XSS
function escapeHtml(value) {
  if (value === undefined || value === null) return '';
  return String(value).replace(/[&<>"']/g, function(match) {
    switch (match) {
      case '&': return '&amp;';
      case '<': return '&lt;';
      case '>': return '&gt;';
      case '"': return '&quot;';
      default: return '&#39;';
    }
  });
}

// Escape values for safe embedding inside JavaScript string literals and HTML attributes
function escapeJs(value) {
  if (value === undefined || value === null) return '';
  return String(value).replace(/[\\'"<>&\r\n\u2028\u2029]/g, function(match) {
    switch (match) {
      case '\\': return '\\\\';
      case "'": return "\\'";
      case '"': return '\\x22';
      case '<': return '\\x3C';
      case '>': return '\\x3E';
      case '&': return '\\x26';
      case '\r': return '\\r';
      case '\n': return '\\n';
      case '\u2028': return '\\u2028';
      case '\u2029': return '\\u2029';
      default: return match;
    }
  });
}

function formatNumber(value) {
  var num = Number(value);
  if (!isFinite(num)) {
    return '0';
  }
  try {
    return num.toLocaleString();
  } catch (e) {
    return String(num);
  }
}

function formatDateTime(value) {
  if (!value) return '';
  var date = new Date(value);
  if (isNaN(date.getTime())) {
    return value;
  }
  // Go zero time (0001-01-01T00:00:00Z) means "never".
  if (date.getUTCFullYear() <= 1) {
    return '';
  }
  var year = date.getFullYear();
  var month = String(date.getMonth() + 1).padStart(2, '0');
  var day = String(date.getDate()).padStart(2, '0');
  var hours = String(date.getHours()).padStart(2, '0');
  var minutes = String(date.getMinutes()).padStart(2, '0');
  var seconds = String(date.getSeconds()).padStart(2, '0');
  return year + '.' + month + '.' + day + ', ' + hours + ':' + minutes + ':' + seconds;
}

// Without the seconds, and without the date when the time is from today.
function formatDateTimeShort(value, now) {
  var full = formatDateTime(value);
  if (!full || full === value) return full;
  var minutes = full.slice(0, -3);
  var today = formatDateTime(now || new Date()).slice(0, 10);
  return minutes.slice(0, 10) === today ? minutes.slice(12) : minutes;
}

function renderStatCard(card) {
  var isCard = card.variant === 'card';
  var wrapperClass = isCard ? 'bg-white rounded-lg shadow p-4' : 'border border-gray-200 rounded-lg p-4 bg-gray-50';
  var labelClass = isCard ? 'text-sm text-gray-500' : 'text-xs uppercase tracking-wide text-gray-500';
  var valueClass = isCard ? 'text-2xl font-semibold text-gray-800' : 'text-3xl font-semibold text-gray-900 mt-1';
  var html = '<div class="' + wrapperClass + '">'
    + '<p class="' + labelClass + '"' + (card.labelKey ? ' data-i18n="' + card.labelKey + '"' : '') + '>' + escapeHtml(card.label || '') + '</p>'
    + '<p' + (card.id ? ' id="' + card.id + '"' : '') + ' class="' + valueClass + '">' + escapeHtml(card.value) + '</p>';
  if (card.sub || card.subKey) {
    html += '<p class="text-xs text-gray-500 mt-1"' + (card.subKey ? ' data-i18n="' + card.subKey + '"' : '') + '>' + escapeHtml(card.sub || '') + '</p>';
  }
  html += '</div>';
  return html;
}

// =========================================================================
//  External IP
// =========================================================================

// Try multiple providers until one returns a valid IP
function displayExternalIP() {
  const target = document.getElementById('external-ip');
  if (!target) return;

  const providers = [
    { url: 'https://ip.swissmakers.ch/ip', extract: data => data.ip },
    { url: 'https://api.ipify.org?format=json', extract: data => data.ip },
    { url: 'https://ipapi.co/json/', extract: data => data && (data.ip || data.ip_address) },
    { url: 'https://ipv4.jsonip.com/', extract: data => data.ip }
  ];

  const tryProvider = (index) => {
    if (index >= providers.length) {
      target.setAttribute('data-i18n', 'dashboard.external_ip_unavailable');
      target.textContent = t('dashboard.external_ip_unavailable', 'Unavailable');
      return;
    }
    const provider = providers[index];
    fetch(provider.url, { headers: { 'Accept': 'application/json' } })
      .then(res => {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(data => {
        const ip = provider.extract(data);
        if (!ip) throw new Error('Missing IP');
        target.removeAttribute('data-i18n');
        target.textContent = ip;
      })
      .catch(() => {
        tryProvider(index + 1);
      });
  };

  tryProvider(0);
}

// Clicking the external IP searches the banned lists for it.
function bindExternalIPSearch() {
  const target = document.getElementById('external-ip');
  if (!target) return;
  target.addEventListener('click', function() {
    const searchInput = document.getElementById('ipSearch');
    if (!searchInput || target.hasAttribute('data-i18n')) return;
    searchInput.value = target.textContent.trim();
    filterIPs();
    searchInput.focus();
    searchInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
  });
}

// =========================================================================
//  UI Initialization
// =========================================================================

// Restrict the IP search input to common IP search characters.
function initializeSearch() {
  const ipSearch = document.getElementById("ipSearch");
  if (ipSearch) {
    ipSearch.addEventListener("keypress", function(event) {
      const char = String.fromCharCode(event.which);
      if (!/[0-9a-fA-F:.]/.test(char)) {
        event.preventDefault();
      }
    });
  }
}

// =========================================================================
//  Navigation
// =========================================================================

function showSection(sectionId) {
  if ((sectionId === 'filterSection' || sectionId === 'settingsSection') && typeof hasAccess === 'function' && !hasAccess('admin')) {
    sectionId = 'dashboardSection';
  }
  document.getElementById('dashboardSection').classList.add('hidden');
  document.getElementById('filterSection').classList.add('hidden');
  document.getElementById('settingsSection').classList.add('hidden');

  document.getElementById(sectionId).classList.remove('hidden');

  if (sectionId === 'filterSection') {
    if (typeof showFilterSection === 'function') {
      showFilterSection();
    }
  }
  if (sectionId === 'settingsSection') {
    if (typeof loadSettings === 'function') {
      loadSettings();
    }
  }
  document.getElementById('mobileMenu').classList.add('hidden');
}

function toggleMobileMenu() {
  const menu = document.getElementById('mobileMenu');
  menu.classList.toggle('hidden');
}
