// Settings page javascript logics for Fail2ban UI.
"use strict";

let callbackUrlSyncHandler = null;
const SMTP_REQUIRED_FIELDS = ['smtpHost', 'smtpPort', 'smtpUsername', 'smtpPassword', 'smtpFrom'];
// Ban action fields as last loaded or saved; null until the settings were loaded.
let loadedJailActionSettings = null;
// "Enable Jails by Default" as last loaded or saved.
let loadedDefaultJailEnable = null;

// =========================================================================
//  Load Settings
// =========================================================================

function loadSettings() {
  showLoading(true);
  getSettings()
    .then(data => {
      document.getElementById('languageSelect').value = data.language || 'en';
      
      const uiPortInput = document.getElementById('uiPort');
      const portEnvHint = document.getElementById('portEnvHint');
      const portRestartHint = document.getElementById('portRestartHint');
      
      if (data.portEnvSet) {
        uiPortInput.value = data.port || data.portFromEnv || 8080;
        uiPortInput.readOnly = true;
        uiPortInput.classList.add('bg-gray-100', 'cursor-not-allowed');
        portEnvHint.style.display = 'block';
        portRestartHint.style.display = 'none';
      } else {
        uiPortInput.value = data.port || 8080;
        uiPortInput.readOnly = false;
        uiPortInput.classList.remove('bg-gray-100', 'cursor-not-allowed');
        portEnvHint.style.display = 'none';
        portRestartHint.style.display = 'block';
      }
      
      document.getElementById('debugMode').checked = data.debug || false;
      const consoleOutputEl = document.getElementById('consoleOutput');
      if (consoleOutputEl) {
        consoleOutputEl.checked = data.consoleOutput || false;
        wasConsoleEnabledOnLoad = consoleOutputEl.checked;
        toggleConsoleOutput(false);
      }
      
      const callbackURLInput = document.getElementById('callbackURL');
      callbackURLInput.value = data.callbackUrl || '';
      const callbackUrlEnvHint = document.getElementById('callbackUrlEnvHint');
      const callbackUrlDefaultHint = document.getElementById('callbackUrlDefaultHint');

      if (data.callbackUrlEnvSet) {
        callbackURLInput.value = data.callbackUrlFromEnv || data.callbackUrl || '';
        callbackURLInput.readOnly = true;
        callbackURLInput.classList.add('bg-gray-100', 'cursor-not-allowed');
        callbackUrlEnvHint.style.display = 'block';
        callbackUrlDefaultHint.style.display = 'none';
      } else {
        callbackURLInput.readOnly = false;
        callbackURLInput.classList.remove('bg-gray-100', 'cursor-not-allowed');
        callbackUrlEnvHint.style.display = 'none';
        callbackUrlDefaultHint.style.display = 'block';
      }

      const callbackSecretInput = document.getElementById('callbackSecret');
      if (callbackSecretInput) {
        callbackSecretInput.value = data.callbackSecret || '';
      }
      
      // Syncs callback URL when port changes (only when using localhost)
      function updateCallbackURLIfDefault() {
        if (data.callbackUrlEnvSet) return;
        const currentPort = parseInt(uiPortInput.value, 10) || 8080;
        const currentCallbackURL = callbackURLInput.value.trim();
        const defaultPattern = /^http:\/\/127\.0\.0\.1:\d+$/;
        if (currentCallbackURL === '' || defaultPattern.test(currentCallbackURL)) {
          callbackURLInput.value = 'http://127.0.0.1:' + currentPort;
        }
      }

      if (callbackUrlSyncHandler) {
        uiPortInput.removeEventListener('input', callbackUrlSyncHandler);
      }
      callbackUrlSyncHandler = updateCallbackURLIfDefault;
      uiPortInput.addEventListener('input', callbackUrlSyncHandler);
      document.getElementById('destEmail').value = data.destemail || '';
      document.getElementById('emailAlertsForBans').checked = data.emailAlertsForBans !== undefined ? data.emailAlertsForBans : true;
      document.getElementById('emailAlertsForUnbans').checked = data.emailAlertsForUnbans !== undefined ? data.emailAlertsForUnbans : false;
      document.getElementById('alertProvider').value = data.alertProvider || 'email';
      applyWebhookSettings(data.webhook || {});
      applyElasticsearchSettings(data.elasticsearch || {});
      applyThreatIntelSettings(data.threatIntel || {});

      const select = document.getElementById('alertCountries');
      for (let i = 0; i < select.options.length; i++) {
        select.options[i].selected = false;
      }
      if (!data.alertCountries || data.alertCountries.length === 0) {
        select.options[0].selected = true;
      } else {
        for (let i = 0; i < select.options.length; i++) {
          let val = select.options[i].value;
          if (data.alertCountries.includes(val)) {
            select.options[i].selected = true;
          }
        }
      }
      $('#alertCountries').trigger('change');
      checkAndApplyLOTRTheme(data.alertCountries || []);
      if (data.smtp) {
        document.getElementById('smtpHost').value = data.smtp.host || '';
        document.getElementById('smtpPort').value = data.smtp.port || 587;
        document.getElementById('smtpUsername').value = data.smtp.username || '';
        document.getElementById('smtpPassword').value = data.smtp.password || '';
        document.getElementById('smtpFrom').value = data.smtp.from || '';
        document.getElementById('smtpUseTLS').checked = data.smtp.useTLS !== undefined ? data.smtp.useTLS : true;
        document.getElementById('smtpInsecureSkipVerify').checked = data.smtp.insecureSkipVerify || false;
        document.getElementById('smtpAuthMethod').value = data.smtp.authMethod || 'auto';
      }

      document.getElementById('bantimeIncrement').checked = data.bantimeIncrement || false;
      document.getElementById('defaultJailEnable').checked = data.defaultJailEnable || false;
      loadedDefaultJailEnable = !!data.defaultJailEnable;
      
      document.getElementById('geoipProvider').value = data.geoipProvider || 'builtin';
      document.getElementById('geoipDatabasePath').value = data.geoipDatabasePath || '/usr/share/GeoIP/GeoLite2-Country.mmdb';
      document.getElementById('maxLogLines').value = data.maxLogLines || 50;
      document.getElementById('eventRetentionDays').value = (typeof data.eventRetentionDays === 'number') ? data.eventRetentionDays : 180;
      document.getElementById('banTime').value = data.bantime || '';
      document.getElementById('bantimeRndtime').value = data.bantimeRndtime || '';
      document.getElementById('bantimeMaxtime').value = data.bantimeMaxtime || '';
      document.getElementById('bantimeFactor').value = data.bantimeFactor || '';
      document.getElementById('bantimeOveralljails').checked = data.bantimeOveralljails || false;
      document.getElementById('findTime').value = data.findtime || '';
      document.getElementById('maxRetry').value = data.maxretry || '';
      setSelectValue('defaultChain', data.chain || 'INPUT');
      const ignoreIPs = data.ignoreips || [];
      renderIgnoreIPsTags(ignoreIPs);
      
      setSelectValue('banaction', data.banaction || 'nftables-multiport');
      setSelectValue('banactionAllports', data.banactionAllports || 'nftables-allports');
      loadedJailActionSettings = jailActionSettings(data);

      applyAdvancedActionsSettings(data.advancedActions || {});
      updateSettingsVisibility();
      loadPermanentBlockLog();
      setSettingsDirty(false);
      updateSettingsNav();
    })
    .catch(err => {
      showToast(t('settings.toast.load_error', 'Error loading settings') + ': ' + err.message, 'error');
    })
    .finally(() => showLoading(false));
}

// =========================================================================
//  Save Settings
// =========================================================================

// Keeps a stored value selectable that the list does not offer, so saving another setting does not reset it.
function setSelectValue(id, value) {
  const select = document.getElementById(id);
  if (select.options && !Array.from(select.options).some(option => option.value === value)) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value;
    select.appendChild(option);
  }
  select.value = value;
}

// An empty value means the default, as on the server.
function jailActionSettings(source) {
  return {
    banaction: source.banaction || 'nftables-multiport',
    banactionAllports: source.banactionAllports || 'nftables-allports',
    chain: source.chain || 'INPUT'
  };
}

function readJailActionSettings() {
  return jailActionSettings({
    banaction: document.getElementById('banaction').value,
    banactionAllports: document.getElementById('banactionAllports').value,
    chain: document.getElementById('defaultChain').value
  });
}

// changed ban action or chain makes the next sync restart every jail.
function jailActionSettingsChanged(loaded, current) {
  if (!loaded) return false;
  return loaded.banaction !== current.banaction ||
    loaded.banactionAllports !== current.banactionAllports ||
    loaded.chain !== current.chain;
}

// Switching the default on starts every jail that is not disabled explicitly.
function defaultJailEnableTurnedOn(loaded, current) {
  return current === true && loaded !== true;
}

function saveSettings(event) {
  event.preventDefault();
  
  if (!validateAllSettings()) {
    const invalidField = document.querySelector('#settingsForm .border-red-500');
    if (invalidField) invalidField.focus();
    showToast(t('settings.toast.fix_validation', 'Please fix validation errors before saving'), 'error');
    return;
  }

  const defaultJailEnable = document.getElementById('defaultJailEnable').checked;
  const jailActions = readJailActionSettings();
  const askDefaultJailEnable = defaultJailEnableTurnedOn(loadedDefaultJailEnable, defaultJailEnable);
  const askBanActionChange = jailActionSettingsChanged(loadedJailActionSettings, jailActions);
  return (askDefaultJailEnable ? confirmAction({
    title: t('settings.confirm.default_jail_enable_title', 'Enable jails by default'),
    message: t('settings.confirm.default_jail_enable', 'Enable jails by default starts every jail that is not explicitly disabled, on all servers. This includes all jails that Fail2ban ships in jail.conf, also for services that are not installed. Fail2ban can fail to start when their log files are missing, and many jails can overload small hosts. Continue?'),
    confirmLabel: t('settings.confirm.default_jail_enable_title', 'Enable jails by default')
  }) : Promise.resolve(true))
    .then(confirmed => confirmed && (!askBanActionChange || confirmAction({
      title: t('settings.confirm.ban_action_change_title', 'Change ban action'),
      message: t('settings.confirm.ban_action_change', 'Changing the ban action or chain restarts every jail on all servers. Fail2ban removes each active ban with the old action and adds it again with the new one. With many active bans this can take minutes or hours (firewallcmd-rich-rules is slow), and Fail2ban does not respond to the UI until it finishes. Continue?'),
      confirmLabel: t('settings.confirm.ban_action_change_title', 'Change ban action')
    })))
    .then(confirmed => confirmed ? postSettings(defaultJailEnable, jailActions) : undefined);
}

function postSettings(defaultJailEnable, jailActions) {
  showLoading(true);
  
  const smtpPortField = document.getElementById('smtpPort');
  let smtpPort = parseInt(smtpPortField.value, 10);
  if (isNaN(smtpPort) || smtpPort < 1 || smtpPort > 65535) {
    if (!smtpPortField.matches(':disabled')) {
      showToast(t('settings.toast.smtp_port_invalid', 'SMTP port must be between 1 and 65535'), 'error');
      showLoading(false);
      return;
    }
    smtpPort = 587;
  }

  const authMethod = document.getElementById('smtpAuthMethod').value || 'auto';
  const isNone = authMethod === 'none';
  const smtpSettings = {
    host: document.getElementById('smtpHost').value.trim(),
    port: smtpPort,
    username: isNone ? '' : document.getElementById('smtpUsername').value.trim(),
    password: isNone ? '' : document.getElementById('smtpPassword').value.trim(),
    from: document.getElementById('smtpFrom').value.trim(),
    useTLS: document.getElementById('smtpUseTLS').checked,
    insecureSkipVerify: document.getElementById('smtpInsecureSkipVerify').checked,
    authMethod: authMethod,
  };

  const eventRetentionRaw = parseInt(document.getElementById('eventRetentionDays').value, 10);
  const eventRetentionDays = isNaN(eventRetentionRaw) ? 180 : Math.max(eventRetentionRaw, 0);
  const selectedCountries = Array.from(document.getElementById('alertCountries').selectedOptions).map(opt => opt.value);
  const callbackURLInput = document.getElementById('callbackURL');
  let callbackUrl = callbackURLInput.value.trim();
  const currentPort = parseInt(document.getElementById('uiPort').value, 10) || 8080;
  const defaultPattern = /^http:\/\/127\.0\.0\.1:\d+$/;
  if (callbackUrl === '' || defaultPattern.test(callbackUrl)) {
    callbackUrl = 'http://127.0.0.1:' + currentPort;
  }
  
  const settingsData = {
    language: document.getElementById('languageSelect').value,
    port: currentPort,
    debug: document.getElementById('debugMode').checked,
    consoleOutput: document.getElementById('consoleOutput') ? document.getElementById('consoleOutput').checked : false,
    destemail: document.getElementById('destEmail').value.trim(),
    callbackUrl: callbackUrl,
    callbackSecret: document.getElementById('callbackSecret').value.trim(),
    alertCountries: selectedCountries.length > 0 ? selectedCountries : ["ALL"],
    emailAlertsForBans: document.getElementById('emailAlertsForBans').checked,
    emailAlertsForUnbans: document.getElementById('emailAlertsForUnbans').checked,
    bantimeIncrement: document.getElementById('bantimeIncrement').checked,
    defaultJailEnable: defaultJailEnable,
    bantime: document.getElementById('banTime').value.trim(),
    bantimeRndtime: document.getElementById('bantimeRndtime').value.trim(),
    bantimeMaxtime: document.getElementById('bantimeMaxtime').value.trim(),
    bantimeFactor: document.getElementById('bantimeFactor').value.trim(),
    bantimeOveralljails: document.getElementById('bantimeOveralljails').checked,
    findtime: document.getElementById('findTime').value.trim(),
    maxretry: parseInt(document.getElementById('maxRetry').value, 10) || 3,
    ignoreips: getIgnoreIPsArray(),
    banaction: jailActions.banaction,
    banactionAllports: jailActions.banactionAllports,
    chain: jailActions.chain,
    geoipProvider: document.getElementById('geoipProvider').value || 'builtin',
    geoipDatabasePath: document.getElementById('geoipDatabasePath').value || '/usr/share/GeoIP/GeoLite2-Country.mmdb',
    maxLogLines: parseInt(document.getElementById('maxLogLines').value, 10) || 50,
    eventRetentionDays: eventRetentionDays,
    alertProvider: document.getElementById('alertProvider').value || 'email',
    smtp: smtpSettings,
    webhook: collectWebhookSettings(),
    elasticsearch: collectElasticsearchSettings(),
    threatIntel: collectThreatIntelSettings(),
    advancedActions: collectAdvancedActionsSettings()
  };

  return fetch(appPath('/api/settings'), {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(settingsData),
  })
    .then(readJsonResponse)
    .then(data => {
      data = data || {};
      loadTranslations($('#languageSelect').val());
      checkAndApplyLOTRTheme(settingsData.alertCountries);
      loadedJailActionSettings = jailActions;
      loadedDefaultJailEnable = defaultJailEnable;
      setSettingsDirty(false);
      if (Array.isArray(data.warnings) && data.warnings.length > 0) {
        const warningPreview = data.warnings.slice(0, 2).join(' | ');
        showToast(t('settings.toast.saved_warnings', 'Settings saved with warnings') + ': ' + warningPreview, 'warning');
        console.warn('Settings warnings:', data.warnings);
      } else {
        showToast(t('settings.save_success', 'Settings saved'), 'success', 3000);
      }
      return loadServers();
    })
    .catch(err => showToast(t('settings.toast.save_error', 'Error saving settings') + ': ' + err.message, 'error'))
    .finally(() => showLoading(false));
}

// =========================================================================
//  Settings Navigation
// =========================================================================

function setSettingsDirty(dirty) {
  const hint = document.getElementById('settingsUnsavedHint');
  if (hint && hint.classList) hint.classList.toggle('hidden', !dirty);
}

function settingsNavTarget(link) {
  return document.getElementById(link.getAttribute('href').slice(1));
}

// The active section is the last one whose top edge has passed the sticky bar.
// At the end of the page the last sections cannot get there: the one that was clicked counts, otherwise the last one.
function activeSettingsSection(sections, offset, atEnd, clickedId) {
  let active = sections.length ? sections[0].id : '';
  sections.forEach(function(section) {
    if (section.top <= offset) active = section.id;
  });
  if (!atEnd || !sections.length) return active;
  const clicked = sections.some(function(section) { return section.id === clickedId && section.top > offset; });
  return clicked ? clickedId : sections[sections.length - 1].id;
}

let clickedSettingsSection = '';

function updateSettingsNav() {
  const nav = document.getElementById('settingsNav');
  if (!nav || !nav.offsetParent) return;
  const bar = nav.querySelector('.settings-nav-links');
  const links = Array.from(nav.querySelectorAll('.settings-nav-link'));
  const sections = links.map(settingsNavTarget).filter(Boolean).map(function(el) {
    return { id: el.id, top: el.getBoundingClientRect().top };
  });
  const page = document.documentElement;
  const atEnd = window.scrollY > 0 && window.innerHeight + window.scrollY >= page.scrollHeight - 2;
  const active = activeSettingsSection(sections, nav.getBoundingClientRect().bottom + 24, atEnd, clickedSettingsSection);
  links.forEach(function(link) {
    if (link.getAttribute('href') !== '#' + active) {
      link.removeAttribute('aria-current');
    } else if (!link.hasAttribute('aria-current')) {
      link.setAttribute('aria-current', 'true');
      bar.scrollLeft = link.offsetLeft - bar.offsetLeft - (bar.clientWidth - link.offsetWidth) / 2;
    }
  });
}

function initSettingsNav() {
  const nav = document.getElementById('settingsNav');
  const form = document.getElementById('settingsForm');
  if (!nav || !form) return;
  nav.addEventListener('click', function(event) {
    const link = event.target.closest('.settings-nav-link');
    if (!link) return;
    event.preventDefault();
    const target = settingsNavTarget(link);
    if (!target) return;
    clickedSettingsSection = target.id;
    target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  window.addEventListener('scroll', updateSettingsNav, { passive: true });
  form.addEventListener('input', function() { setSettingsDirty(true); });
  form.addEventListener('change', function() { setSettingsDirty(true); });
  form.addEventListener('click', function(event) {
    if (event.target.closest('#ignoreIPsTags button')) setSettingsDirty(true);
  });
  // Select2 reports its changes through jQuery only.
  $('#alertCountries').on('change', function() { setSettingsDirty(true); });
  updateSettingsNav();
}

// =========================================================================
//  Dependent Settings
// =========================================================================

// Maps each dependent settings block to whether it applies to the current values.
function settingsBlockVisibility(values) {
  return {
    bantimeIncrementOptions: values.bantimeIncrement,
    alertDeliveryFields: values.alertsForBans || values.alertsForUnbans,
    alertEmailFields: values.alertProvider === 'email',
    alertWebhookFields: values.alertProvider === 'webhook',
    alertElasticsearchFields: values.alertProvider === 'elasticsearch',
    smtpCredentialFields: values.smtpAuthMethod !== 'none',
    // An API key replaces username and password on the server.
    elasticsearchCredentialFields: values.elasticsearchApiKey.trim() === '',
    geoipDatabasePathContainer: values.geoipProvider === 'maxmind',
    threatIntelAlienVaultFields: values.threatIntelProvider === 'alienvault',
    threatIntelAbuseIPDBFields: values.threatIntelProvider === 'abuseipdb',
    // The threshold only counts while automatic blocking is on. The integration stays editable,
    // because manual blocks use it too.
    advancedActionsOptions: values.advancedActionsEnabled,
    advancedMikrotikFields: values.advancedIntegration === 'mikrotik',
    advancedOpenWrtFields: values.advancedIntegration === 'openwrt',
    advancedPfSenseFields: values.advancedIntegration === 'pfsense',
    advancedOPNsenseFields: values.advancedIntegration === 'opnsense',
    advancedUniFiFields: values.advancedIntegration === 'unifi'
  };
}

function readSettingsVisibilityValues() {
  const value = id => document.getElementById(id).value;
  const checked = id => document.getElementById(id).checked;
  return {
    bantimeIncrement: checked('bantimeIncrement'),
    alertsForBans: checked('emailAlertsForBans'),
    alertsForUnbans: checked('emailAlertsForUnbans'),
    alertProvider: value('alertProvider'),
    smtpAuthMethod: value('smtpAuthMethod'),
    elasticsearchApiKey: value('elasticsearchApiKey'),
    geoipProvider: value('geoipProvider'),
    threatIntelProvider: value('threatIntelProvider'),
    advancedActionsEnabled: checked('advancedActionsEnabled'),
    advancedIntegration: value('advancedIntegrationSelect')
  };
}

// A hidden block is also disabled, so its required or invalid fields do not block the submit.
// saveSettings reads the fields directly and still saves their values.
function updateSettingsVisibility() {
  const visible = settingsBlockVisibility(readSettingsVisibilityValues());
  Object.keys(visible).forEach(function(id) {
    const block = document.getElementById(id);
    if (!block) return;
    block.classList.toggle('hidden', !visible[id]);
    block.disabled = !visible[id];
  });
  SMTP_REQUIRED_FIELDS.forEach(function(id) {
    const field = document.getElementById(id);
    if (field) field.required = visible.alertEmailFields;
  });
}

// =========================================================================
//  Email Alert
// =========================================================================

function sendTestEmail() {
  showLoading(true);
  fetch(appPath('/api/settings/test-email'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  })
    .then(readJsonResponse)
    .then(data => {
      showToast(t('settings.toast.test_email_success', 'Test email sent successfully!'), 'success');
      if (data && (data.warningKey || data.warning)) {
        showToast(t(data.warningKey, data.warning), 'warning', 12000);
      }
    })
    .catch(err => showToast(t('settings.toast.test_email_error', 'Error sending test email') + ': ' + err.message, 'error'))
    .finally(() => showLoading(false));
}

// =========================================================================
//  Webhook Alert
// =========================================================================

function applyWebhookSettings(cfg) {
  cfg = cfg || {};
  document.getElementById('webhookUrl').value = cfg.url || '';
  document.getElementById('webhookMethod').value = cfg.method || 'POST';
  document.getElementById('webhookFormat').value = cfg.format || 'json';
  document.getElementById('webhookSkipTLS').checked = cfg.skipTLSVerify || false;
  const headersEl = document.getElementById('webhookHeaders');
  if (headersEl && cfg.headers && typeof cfg.headers === 'object') {
    headersEl.value = Object.entries(cfg.headers).map(([k, v]) => k + ': ' + v).join('\n');
  } else if (headersEl) {
    headersEl.value = '';
  }
}

function collectWebhookSettings() {
  const headersText = (document.getElementById('webhookHeaders').value || '').trim();
  const headers = {};
  if (headersText) {
    headersText.split('\n').forEach(line => {
      const idx = line.indexOf(':');
      if (idx > 0) {
        headers[line.substring(0, idx).trim()] = line.substring(idx + 1).trim();
      }
    });
  }
  return {
    url: document.getElementById('webhookUrl').value.trim(),
    method: document.getElementById('webhookMethod').value || 'POST',
    format: document.getElementById('webhookFormat').value || 'json',
    headers: headers,
    skipTLSVerify: document.getElementById('webhookSkipTLS').checked
  };
}

function sendTestWebhook() {
  showLoading(true);
  fetch(appPath('/api/settings/test-webhook'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  })
    .then(readJsonResponse)
    .then(() => showToast(t('settings.toast.webhook_test_success', 'Test webhook sent successfully!'), 'success'))
    .catch(err => showToast(t('settings.toast.webhook_test_failed', 'Webhook test failed') + ': ' + err.message, 'error'))
    .finally(() => showLoading(false));
}

// =========================================================================
//  Elasticsearch Alert
// =========================================================================

function applyElasticsearchSettings(cfg) {
  cfg = cfg || {};
  document.getElementById('elasticsearchUrl').value = cfg.url || '';
  document.getElementById('elasticsearchIndex').value = cfg.index || 'logs-fail2ban_ui.events-default';
  document.getElementById('elasticsearchApiKey').value = cfg.apiKey || '';
  document.getElementById('elasticsearchUsername').value = cfg.username || '';
  document.getElementById('elasticsearchPassword').value = cfg.password || '';
  document.getElementById('elasticsearchSkipTLS').checked = cfg.skipTLSVerify || false;
}

function collectElasticsearchSettings() {
  return {
    url: document.getElementById('elasticsearchUrl').value.trim(),
    index: document.getElementById('elasticsearchIndex').value.trim() || 'logs-fail2ban_ui.events-default',
    apiKey: document.getElementById('elasticsearchApiKey').value.trim(),
    username: document.getElementById('elasticsearchUsername').value.trim(),
    password: document.getElementById('elasticsearchPassword').value.trim(),
    skipTLSVerify: document.getElementById('elasticsearchSkipTLS').checked
  };
}

function sendTestElasticsearch() {
  showLoading(true);
  fetch(appPath('/api/settings/test-elasticsearch'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' }
  })
    .then(readJsonResponse)
    .then(() => showToast(t('settings.toast.es_test_success', 'Test document indexed successfully!'), 'success'))
    .catch(err => showToast(t('settings.toast.es_test_failed', 'Elasticsearch test failed') + ': ' + err.message, 'error'))
    .finally(() => showLoading(false));
}

// =========================================================================
//  Threat Intelligence Settings
// =========================================================================

function applyThreatIntelSettings(cfg) {
  cfg = cfg || {};
  var providerEl = document.getElementById('threatIntelProvider');
  if (providerEl) {
    providerEl.value = cfg.provider || 'none';
  }
  var alienKeyEl = document.getElementById('threatIntelAlienVaultApiKey');
  if (alienKeyEl) {
    alienKeyEl.value = cfg.alienVaultApiKey || '';
  }
  var abuseKeyEl = document.getElementById('threatIntelAbuseIpDbApiKey');
  if (abuseKeyEl) {
    abuseKeyEl.value = cfg.abuseIpDbApiKey || '';
  }
}

function collectThreatIntelSettings() {
  return {
    provider: document.getElementById('threatIntelProvider').value || 'none',
    alienVaultApiKey: document.getElementById('threatIntelAlienVaultApiKey').value.trim(),
    abuseIpDbApiKey: document.getElementById('threatIntelAbuseIpDbApiKey').value.trim()
  };
}

function copyElasticsearchTemplate(btn) {
  const pre = document.getElementById('esIndexTemplate');
  if (!pre) return;
  navigator.clipboard.writeText(pre.textContent).then(() => {
    const label = btn.querySelector('span');
    if (label) {
      setI18nText(label, 'common.copied', 'Copied!');
      setTimeout(() => setI18nText(label, 'common.copy', 'Copy'), 2000);
    }
  }).catch(() => {
    showToast(t('settings.toast.copy_failed', 'Failed to copy to clipboard'), 'error');
  });
}

// =========================================================================
//  Advanced Actions
// =========================================================================

function applyAdvancedActionsSettings(cfg) {
  cfg = cfg || {};
  const enabledEl = document.getElementById('advancedActionsEnabled');
  if (enabledEl) enabledEl.checked = !!cfg.enabled;
  const thresholdEl = document.getElementById('advancedThreshold');
  if (thresholdEl) thresholdEl.value = cfg.threshold || 5;
  const integrationSelect = document.getElementById('advancedIntegrationSelect');
  if (integrationSelect) integrationSelect.value = cfg.integration || '';

  const mk = cfg.mikrotik || {};
  const mkHost = document.getElementById('mikrotikHost');
  if (mkHost) mkHost.value = mk.host || '';
  const mkPort = document.getElementById('mikrotikPort');
  if (mkPort) mkPort.value = mk.port || 22;
  const mkUser = document.getElementById('mikrotikUsername');
  if (mkUser) mkUser.value = mk.username || '';
  const mkPass = document.getElementById('mikrotikPassword');
  if (mkPass) mkPass.value = mk.password || '';
  const mkKey = document.getElementById('mikrotikSSHKey');
  if (mkKey) mkKey.value = mk.sshKeyPath || '';
  const mkList = document.getElementById('mikrotikList');
  if (mkList) mkList.value = mk.addressList || 'fail2ban-permanent';
  const mkHostKey = document.getElementById('mikrotikHostKey');
  if (mkHostKey) mkHostKey.value = mk.hostKeyFingerprint || '';
  const bi = cfg.openwrt || {};
  const biHost = document.getElementById('openwrtHost'); if (biHost) biHost.value = bi.host || '';
  const biPort = document.getElementById('openwrtPort'); if (biPort) biPort.value = bi.port || 22;
  const biUser = document.getElementById('openwrtUsername'); if (biUser) biUser.value = bi.username || '';
  const biPass = document.getElementById('openwrtPassword'); if (biPass) biPass.value = bi.password || '';
  const biKey = document.getElementById('openwrtSSHKey'); if (biKey) biKey.value = bi.sshKeyPath || '';
  const biSetV4 = document.getElementById('openwrtNFTSetV4'); if (biSetV4) biSetV4.value = bi.nftSetV4 || 'blocklist.v4';
  const biSetV6 = document.getElementById('openwrtNFTSetV6'); if (biSetV6) biSetV6.value = bi.nftSetV6 || 'blocklist.v6';
  const biHostKey = document.getElementById('openwrtHostKey'); if (biHostKey) biHostKey.value = bi.hostKeyFingerprint || '';

  const pf = cfg.pfSense || {};
  const pfURL = document.getElementById('pfSenseBaseURL');
  if (pfURL) pfURL.value = pf.baseUrl || '';
  const pfToken = document.getElementById('pfSenseToken');
  if (pfToken) pfToken.value = pf.apiToken || '';
  const pfAlias = document.getElementById('pfSenseAlias');
  if (pfAlias) pfAlias.value = pf.alias || '';
  const pfTLS = document.getElementById('pfSenseSkipTLS');
  if (pfTLS) pfTLS.checked = !!pf.skipTLSVerify;

  const opn = cfg.opnsense || {};
  const opnURL = document.getElementById('opnsenseBaseURL');
  if (opnURL) opnURL.value = opn.baseUrl || '';
  const opnKey = document.getElementById('opnsenseKey');
  if (opnKey) opnKey.value = opn.apiKey || '';
  const opnSecret = document.getElementById('opnsenseSecret');
  if (opnSecret) opnSecret.value = opn.apiSecret || '';
  const opnAlias = document.getElementById('opnsenseAlias');
  if (opnAlias) opnAlias.value = opn.alias || '';
  const opnTLS = document.getElementById('opnsenseSkipTLS');
  if (opnTLS) opnTLS.checked = !!opn.skipTLSVerify;

  const unifi = cfg.unifi || {};
  const unifiURL = document.getElementById('unifiBaseURL');
  if (unifiURL) unifiURL.value = unifi.baseUrl || '';
  const unifiKey = document.getElementById('unifiAPIKey');
  if (unifiKey) unifiKey.value = unifi.apiKey || '';
  const unifiSite = document.getElementById('unifiSiteName');
  if (unifiSite) unifiSite.value = unifi.siteName || 'Default';
  const unifiList = document.getElementById('unifiListName');
  if (unifiList) unifiList.value = unifi.trafficListName || 'Fail2Ban-Permanent-Block';
  const unifiTLS = document.getElementById('unifiSkipTLS');
  if (unifiTLS) unifiTLS.checked = !!unifi.skipTLSVerify;
}

function collectAdvancedActionsSettings() {
  return {
    enabled: document.getElementById('advancedActionsEnabled').checked,
    threshold: parseInt(document.getElementById('advancedThreshold').value, 10) || 5,
    integration: document.getElementById('advancedIntegrationSelect').value,
    mikrotik: {
      host: document.getElementById('mikrotikHost').value.trim(),
      port: parseInt(document.getElementById('mikrotikPort').value, 10) || 22,
      username: document.getElementById('mikrotikUsername').value.trim(),
      password: document.getElementById('mikrotikPassword').value,
      sshKeyPath: document.getElementById('mikrotikSSHKey').value.trim(),
      addressList: document.getElementById('mikrotikList').value.trim() || 'fail2ban-permanent',
      hostKeyFingerprint: (document.getElementById('mikrotikHostKey') ? document.getElementById('mikrotikHostKey').value.trim() : ''),
    },
    openwrt: {
      host: document.getElementById('openwrtHost') ? document.getElementById('openwrtHost').value.trim() : '',
      port: document.getElementById('openwrtPort') ? (parseInt(document.getElementById('openwrtPort').value, 10) || 22) : 22,
      username: document.getElementById('openwrtUsername') ? document.getElementById('openwrtUsername').value.trim() : '',
      password: document.getElementById('openwrtPassword') ? document.getElementById('openwrtPassword').value : '',
      sshKeyPath: document.getElementById('openwrtSSHKey') ? document.getElementById('openwrtSSHKey').value.trim() : '',
      nftSetV4: document.getElementById('openwrtNFTSetV4') ? (document.getElementById('openwrtNFTSetV4').value.trim() || 'blocklist.v4') : 'blocklist.v4',
      nftSetV6: document.getElementById('openwrtNFTSetV6') ? (document.getElementById('openwrtNFTSetV6').value.trim() || 'blocklist.v6') : 'blocklist.v6',
      hostKeyFingerprint: document.getElementById('openwrtHostKey') ? document.getElementById('openwrtHostKey').value.trim() : '',
    },
    pfSense: {
      baseUrl: document.getElementById('pfSenseBaseURL').value.trim(),
      apiToken: document.getElementById('pfSenseToken').value.trim(),
      alias: document.getElementById('pfSenseAlias').value.trim(),
      skipTLSVerify: document.getElementById('pfSenseSkipTLS').checked,
    },
    opnsense: {
      baseUrl: document.getElementById('opnsenseBaseURL').value.trim(),
      apiKey: document.getElementById('opnsenseKey').value.trim(),
      apiSecret: document.getElementById('opnsenseSecret').value.trim(),
      alias: document.getElementById('opnsenseAlias').value.trim(),
      skipTLSVerify: document.getElementById('opnsenseSkipTLS').checked,
    },
    unifi: {
      baseUrl: document.getElementById('unifiBaseURL').value.trim(),
      apiKey: document.getElementById('unifiAPIKey').value,
      siteName: document.getElementById('unifiSiteName').value.trim(),
      trafficListName:
        document.getElementById('unifiListName').value.trim()
        || 'Fail2Ban-Permanent-Block',
      skipTLSVerify: document.getElementById('unifiSkipTLS').checked,
    }
  };
}

// =========================================================================
//  Permanent Block Log
// =========================================================================

function loadPermanentBlockLog() {
  fetch(appPath('/api/advanced-actions/blocks'))
    .then(readJsonResponse)
    .then(data => renderPermanentBlockLog((data && data.blocks) || []))
    .catch(err => {
      showToast(t('settings.toast.block_log_error', 'Error loading permanent block log') + ': ' + err.message, 'error');
    });
}

var INTEGRATION_NAMES = { mikrotik: 'MikroTik', pfsense: 'pfSense', opnsense: 'OPNsense', unifi: 'UniFi Network' };

function renderPermanentBlockLogRow(block) {
  const failed = block.status !== 'blocked' && block.status !== 'unblocked';
  const label = failed
    ? '<span class="event-state-label bg-yellow-100 text-yellow-800">' + escapeHtml(t('settings.blocking.failed', 'Failed')) + '</span>'
    : (block.status === 'blocked'
      ? '<span class="event-state-label bg-red-100 text-red-800">' + escapeHtml(t('settings.blocking.blocked', 'Blocked')) + '</span>'
      : '<span class="event-state-label bg-green-100 text-green-800">' + escapeHtml(t('settings.blocking.removed', 'Removed')) + '</span>');
  return ''
    + '<tr>'
    + '  <td class="block-state">' + label + '</td>'
    + '  <td class="block-ip">' + escapeHtml(block.ip) + (failed && block.message ? '<p class="text-xs text-gray-500 mt-1">' + escapeHtml(block.message) + '</p>' : '') + '</td>'
    + '  <td class="block-firewall">' + escapeHtml(INTEGRATION_NAMES[block.integration] || block.integration) + '</td>'
    + '  <td class="block-server">' + escapeHtml(serverDisplayName(block.serverId, serversCache)) + '</td>'
    + '  <td class="block-time">' + escapeHtml(formatDateTime(block.updatedAt)) + '</td>'
    + '  <td class="block-actions">' + (block.status === 'unblocked' ? '' : '<button type="button" class="btn btn-sm btn-unban" onclick="advancedUnblockIP(\'' + escapeHtml(block.ip) + '\', event)" data-i18n="settings.blocking.unblock">Unblock</button>') + '</td>'
    + '</tr>';
}

function renderPermanentBlockLog(blocks) {
  const container = document.getElementById('permanentBlockLog');
  if (!container) return;
  if (!blocks.length) {
    container.innerHTML = '<div class="py-3">' + renderEmptyState({ compact: true, title: 'No permanent blocks yet', titleKey: 'settings.advanced.log_empty', body: 'IP addresses that Fail2ban-UI blocks on the firewall integration are listed here.', bodyKey: 'settings.advanced.log_empty_body' }) + '</div>';
    updateTranslations();
    return;
  }
  const maxVisible = 10;
  const visible = blocks.slice(0, maxVisible);
  const hidden = blocks.slice(maxVisible);

  let visibleRows = visible.map(renderPermanentBlockLogRow).join('');
  let hiddenRows = hidden.map(renderPermanentBlockLogRow).join('');

  let html = ''
    + '<table class="data-table blocks-table">'
    + '  <thead>'
    + '    <tr>'
    + '      <th data-i18n="settings.advanced.log_status">Status</th>'
    + '      <th data-i18n="settings.advanced.log_ip">IP</th>'
    + '      <th data-i18n="settings.blocking.firewall">Firewall</th>'
    + '      <th data-i18n="settings.advanced.log_server">Server</th>'
    + '      <th data-i18n="logs.table.time">Time</th>'
    + '      <th><span class="sr-only" data-i18n="settings.advanced.log_actions">Actions</span></th>'
    + '    </tr>'
    + '  </thead>'
    + '  <tbody>' + visibleRows + '</tbody>';

  if (hidden.length > 0) {
    const hiddenId = 'permanentBlockLog-hidden';
    const toggleId = 'permanentBlockLog-toggle';
    const moreLabel = t('dashboard.banned.show_more', 'Show more') + ' +' + hidden.length;
    const lessLabel = t('dashboard.banned.show_less', 'Hide extra');
    html += ''
      + '  <tbody id="' + hiddenId + '" class="hidden" data-initially-hidden="true">' + hiddenRows + '</tbody>'
      + '</table>'
      + '<button type="button" class="btn-link mt-3 permanent-block-log-toggle"'
      + ' id="' + toggleId + '"'
      + ' data-target="' + hiddenId + '"'
      + ' data-more-label="' + escapeHtml(moreLabel) + '"'
      + ' data-less-label="' + escapeHtml(lessLabel) + '"'
      + ' data-expanded="false"'
      + ' onclick="toggleHiddenList(\'' + hiddenId + '\', \'' + toggleId + '\')">'
      + escapeHtml(moreLabel)
      + '</button>';
  } else {
    html += '</table>';
  }

  html += '<div class="mt-3 text-right"><button type="button" class="btn-link btn-link-danger" onclick="clearPermanentBlockLog()" data-i18n="settings.blocking.delete_list">Delete this list</button></div>';
  container.innerHTML = html;
  updateTranslations();
}

function clearPermanentBlockLog() {
  var msg = t('settings.advanced.clear_log_confirm',
    'The IPs stay blocked on your firewall, but Fail2ban-UI no longer knows them and cannot unblock them from this list.\n\nYou cannot undo this.');
  return confirmAction({
    title: t('settings.advanced.clear_log_title', 'Delete this list?'),
    message: msg,
    confirmLabel: t('settings.blocking.delete_list', 'Delete this list'),
    danger: true
  }).then(function(confirmed) {
    if (!confirmed) return;
    return fetch(appPath('/api/advanced-actions/blocks'), { method: 'DELETE' })
      .then(readJsonResponse)
      .then(function() {
        showToast(t('settings.advanced.clear_log_success', 'List deleted.'), 'success');
        loadPermanentBlockLog();
      })
      .catch(function(err) { showToast(err.message, 'error'); });
  });
}

// =========================================================================
//  Advanced Test
// =========================================================================

function openAdvancedTestModal() {
  document.getElementById('advancedTestIP').value = '';
  openModal('advancedTestModal');
}

// Runs a block or unblock on the configured integration and refreshes the block log.
function postAdvancedAction(action, ip) {
  return fetch(appPath('/api/advanced-actions/manual'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: action, ip: ip })
  })
    .then(readJsonResponse)
    .then(function(data) {
      loadPermanentBlockLog();
      return data || {};
    });
}

function submitAdvancedTest() {
  const ipValue = document.getElementById('advancedTestIP').value.trim();
  if (!ipValue) {
    showToast(t('settings.toast.enter_ip', 'Please enter an IP address.'), 'info');
    return;
  }
  showLoading(true);
  postAdvancedAction('block', ipValue)
    .then(data => showToast(apiMessage(data, 'settings.toast.action_completed', 'Action completed'), data.info ? 'info' : 'success'))
    .catch(err => showToast(t('settings.toast.advanced_action_failed', 'Advanced action failed') + ': ' + err.message, 'error'))
    .finally(() => {
      showLoading(false);
      closeModal('advancedTestModal');
    });
}

function advancedUnblockIP(ip, event) {
  if (event) {
    event.preventDefault();
    event.stopPropagation();
  }
  if (!ip) return;
  postAdvancedAction('unblock', ip)
    .then(data => showToast(apiMessage(data, 'settings.toast.ip_removed', 'IP removed'), 'success'))
    .catch(err => showToast(t('settings.toast.remove_ip_failed', 'Failed to remove IP') + ': ' + err.message, 'error'));
}

// =========================================================================
//  Misc
// =========================================================================

const settingsFormElement = document.getElementById('settingsForm');
if (settingsFormElement) {
  settingsFormElement.addEventListener('change', updateSettingsVisibility);
  settingsFormElement.addEventListener('input', updateSettingsVisibility);
}
