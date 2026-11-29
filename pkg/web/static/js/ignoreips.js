// "Ignore IPs" tag management for Fail2ban UI
"use strict";

// =========================================================================
//  Tag Rendering, Adding and Removing Functions
// =========================================================================

function renderIgnoreIPsTags(ips) {
  const container = document.getElementById('ignoreIPsTags');
  if (!container) return;
  container.innerHTML = '';
  if (ips && ips.length > 0) {
    ips.forEach(function(ip) {
      if (ip && ip.trim()) {
        addIgnoreIPTag(ip.trim());
      }
    });
  }
}

function addIgnoreIPTag(ip) {
  if (!ip || !ip.trim()) return;
  const trimmedIP = ip.trim();
  if (!isValidIgnoreEntry(trimmedIP)) {
    showToast(t('settings.toast.invalid_ignore_ip', 'Invalid IP address, CIDR, or hostname') + ': ' + trimmedIP, 'error');
    return;
  }
  const container = document.getElementById('ignoreIPsTags');
  if (!container) return;
  const existingTags = Array.from(container.querySelectorAll('.ignore-ip-tag')).map(tag => tag.dataset.ip);
  if (existingTags.includes(trimmedIP)) {
    return;
  }
  const tag = document.createElement('span');
  tag.className = 'ignore-ip-tag inline-flex items-center px-2 py-1 rounded-full text-xs font-medium bg-blue-100 text-blue-800';
  tag.dataset.ip = trimmedIP;
  const escapedIP = escapeHtml(trimmedIP);
  const jsEscapedIP = escapeJs(trimmedIP);
  const removeLabel = escapeHtml(t('settings.ignore_ips.remove', 'Remove {ip}').replace('{ip}', trimmedIP));
  tag.innerHTML = escapedIP + ' <button type="button" class="ml-1 inline-flex text-blue-600 hover:text-blue-800 focus:outline-none" onclick="removeIgnoreIPTag(\'' + jsEscapedIP + '\')" aria-label="' + removeLabel + '">' + renderIcon('x') + '</button>';
  container.appendChild(tag);
  const input = document.getElementById('ignoreIPInput');
  if (input) input.value = '';
}

function removeIgnoreIPTag(ip) {
  const container = document.getElementById('ignoreIPsTags');
  if (!container) return;
  const escapedIP = escapeHtml(ip);
  const tag = container.querySelector('.ignore-ip-tag[data-ip="' + escapedIP.replace(/"/g, '&quot;') + '"]');
  if (tag) {
    tag.remove();
  }
}

// =========================================================================
//  Input Handling
// =========================================================================

function setupIgnoreIPsInput() {
  const input = document.getElementById('ignoreIPInput');
  if (!input) return;
  input.addEventListener('input', function() {
    const filtered = this.value.replace(/[^0-9a-zA-Z:.\/\-\_\s]/g, '');
    if (this.value !== filtered) {
      this.value = filtered;
    }
  });
  input.addEventListener('keydown', function(e) {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      const value = input.value.trim();
      if (value) {
        const ips = value.split(/[,\s]+/).filter(ip => ip.trim());
        ips.forEach(ip => addIgnoreIPTag(ip.trim()));
      }
    }
  });
  input.addEventListener('blur', function(e) {
    const value = input.value.trim();
    if (value) {
      const ips = value.split(/[,\s]+/).filter(ip => ip.trim());
      ips.forEach(ip => addIgnoreIPTag(ip.trim()));
    }
  });
  input.addEventListener('paste', function(e) {
    setTimeout(() => {
      const value = input.value.trim();
      if (value) {
        if (value.includes(' ') || value.includes(',')) {
          const ips = value.split(/[,\s]+/).filter(ip => ip.trim());
          ips.forEach(ip => addIgnoreIPTag(ip.trim()));
          input.value = '';
        }
      }
    }, 0);
  });
}

// =========================================================================
//  Data Access
// =========================================================================

function getIgnoreIPsArray() {
  const container = document.getElementById('ignoreIPsTags');
  if (!container) return [];
  const tags = container.querySelectorAll('.ignore-ip-tag');
  return Array.from(tags).map(tag => tag.dataset.ip).filter(ip => ip && ip.trim());
}
