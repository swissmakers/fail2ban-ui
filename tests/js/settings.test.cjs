'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

function harness(body, status = 200, confirmAnswer = true) {
  const toasts = [], loading = [], requests = [], confirms = [];
  let serverRefreshes = 0;
  const fields = {};
  const context = vm.createContext({
    console: { warn() {} }, translations: {},
    document: { getElementById(id) {
      return fields[id] || (fields[id] = {
        value: id === 'smtpPort' ? '25' : '', checked: false, selectedOptions: [], addEventListener() {}
      });
    } },
    $: () => ({ val: () => 'en' }),
    validateAllSettings: () => true,
    confirmAction: options => { confirms.push(options); return Promise.resolve(confirmAnswer); },
    getIgnoreIPsArray: () => [],
    loadTranslations() {}, checkAndApplyLOTRTheme() {},
    showLoading: value => loading.push(value),
    showToast: (message, type, duration) => toasts.push({ message, type, duration }),
    appPath: value => value,
    fetch: async (url, options) => {
      requests.push({ url, options });
      return { ok: status < 400, status, json: async () => body };
    },
    loadServers: async () => { serverRefreshes++; }
  });
  for (const file of ['utils.js', 'settings.js']) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../../pkg/web/static/js', file), 'utf8'), context);
  }
  return { context, toasts, loading, requests, confirms, serverRefreshes: () => serverRefreshes };
}

const loadedActions = { banaction: 'nftables-multiport', banactionAllports: 'nftables-allports', chain: 'INPUT' };

function withLoadedActions(h, current) {
  vm.runInContext('loadedJailActionSettings = ' + JSON.stringify(loadedActions), h.context);
  h.context.document.getElementById('banaction').value = current.banaction;
  h.context.document.getElementById('banactionAllports').value = current.banactionAllports;
  h.context.document.getElementById('defaultChain').value = current.chain;
  return h;
}

test('saving settings confirms persistence without claiming a sync outcome', async () => {
  const h = harness({ message: 'Settings updated' });
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.requests[0].url, '/api/settings');
  assert.equal(h.requests[0].options.method, 'POST');
  assert.deepEqual(h.toasts, [{ message: 'Settings saved', type: 'success', duration: 3000 }]);
  assert.equal(h.serverRefreshes(), 1);
  assert.deepEqual(h.loading, [true, false]);
});

for (const [name, current, changed] of [
  ['unchanged', loadedActions, false],
  ['banaction', { ...loadedActions, banaction: 'firewallcmd-rich-rules' }, true],
  ['allports', { ...loadedActions, banactionAllports: 'iptables-allports' }, true],
  ['chain', { ...loadedActions, chain: 'FORWARD' }, true]
]) {
  test('jailActionSettingsChanged detects a ' + name + ' change', () => {
    const { context } = harness({});
    assert.equal(context.jailActionSettingsChanged(loadedActions, current), changed);
  });
}

test('jailActionSettingsChanged stays quiet before settings were loaded', () => {
  const { context } = harness({});
  assert.equal(context.jailActionSettingsChanged(null, { ...loadedActions, banaction: 'x' }), false);
});

test('an unchanged ban action saves without asking', async () => {
  const h = withLoadedActions(harness({}), loadedActions);
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 0);
  assert.equal(h.requests.length, 1);
});

test('a changed ban action asks first and saves when confirmed', async () => {
  const h = withLoadedActions(harness({}), { ...loadedActions, banaction: 'nftables-allports' });
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 1);
  assert.equal(h.confirms[0].title, 'Change ban action');
  assert.equal(h.confirms[0].confirmLabel, 'Change ban action');
  assert.match(h.confirms[0].message, /restarts every jail on all servers/);
  assert.equal(JSON.parse(h.requests[0].options.body).banaction, 'nftables-allports');
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 1, 'a saved change must not ask again');
});

test('a cancelled ban action change sends nothing', async () => {
  const h = withLoadedActions(harness({}, 200, false), { ...loadedActions, chain: 'FORWARD' });
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 1);
  assert.equal(h.requests.length, 0);
  assert.deepEqual(h.loading, []);
});

test('actual settings warnings stay visible without an additional success toast', async () => {
  const h = harness({ warnings: ['Unable to queue sync for server A'] });
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.toasts.length, 1);
  assert.equal(h.toasts[0].type, 'warning');
  assert.match(h.toasts[0].message, /Unable to queue sync for server A/);
  assert.equal(h.serverRefreshes(), 1);
});

test('a rejected settings update shows its error and does not report success', async () => {
  const h = harness({ error: 'Could not save settings' }, 500);
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.toasts.length, 1);
  assert.equal(h.toasts[0].type, 'error');
  assert.match(h.toasts[0].message, /Could not save settings/);
  assert.equal(h.serverRefreshes(), 0);
  assert.deepEqual(h.loading, [true, false]);
});

test('a stored ban action the list does not offer asks before it is replaced', async () => {
  const h = harness({});
  const stored = { banaction: 'nftables-multiport[blocktype=drop]', banactionAllports: '', chain: 'f2b-chain' };
  vm.runInContext('loadedJailActionSettings = jailActionSettings(' + JSON.stringify(stored) + ')', h.context);
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 1, 'blank dropdowns would replace the stored action and chain');
});

test('blank ban action fields equal the loaded defaults and do not ask', async () => {
  const h = withLoadedActions(harness({}), { banaction: '', banactionAllports: '', chain: '' });
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 0);
  assert.equal(h.requests.length, 1);
});

test('empty ban action settings mean the defaults', () => {
  const h = harness({});
  const defaults = h.context.jailActionSettings({});
  assert.deepEqual({ ...defaults }, loadedActions);
  assert.equal(h.context.jailActionSettingsChanged(defaults, h.context.jailActionSettings({ banaction: '', chain: 'INPUT' })), false);
});

test('a stored value missing from a dropdown stays selectable', () => {
  const h = harness({});
  const select = h.context.document.getElementById('banaction');
  select.options = [{ value: 'nftables-multiport' }];
  select.appendChild = option => select.options.push(option);
  h.context.document.createElement = () => ({});
  h.context.setSelectValue('banaction', 'nftables-multiport[blocktype=drop]');
  assert.deepEqual(select.options.map(o => o.value), ['nftables-multiport', 'nftables-multiport[blocktype=drop]']);
  assert.equal(select.value, 'nftables-multiport[blocktype=drop]');
  h.context.setSelectValue('banaction', 'nftables-multiport');
  assert.equal(select.options.length, 2, 'a listed value must not be added again');
});

test('the active settings section follows the sticky bar', () => {
  const h = harness({});
  const sections = tops => ['general', 'alerts', 'data', 'blocks'].map((id, i) => ({ id, top: tops[i] }));
  const active = h.context.activeSettingsSection;
  assert.equal(active(sections([200, 900, 1600, 2300]), 80, false, ''), 'general', 'the first section is active at the top');
  assert.equal(active(sections([-600, 80, 800, 1500]), 80, false, ''), 'alerts');
  assert.equal(active(sections([-900, -400, 200, 500]), 80, true, ''), 'blocks', 'the last section is active at the end of the page');
  assert.equal(active(sections([-900, -400, 200, 500]), 80, true, 'data'), 'data', 'a clicked section that cannot reach the bar counts');
  assert.equal(active(sections([-900, -400, 200, 500]), 80, true, 'general'), 'blocks');
  assert.equal(active([], 80, true, ''), '');
});

test('the settings are one page with the sections and Save in the bar on top', () => {
  const template = fs.readFileSync(path.join(__dirname, '../../pkg/web/templates/index.html'), 'utf8');
  const bar = template.slice(template.indexOf('id="settingsNav"'), template.indexOf('<form id="settingsForm"'));
  const targets = [...bar.matchAll(/href="#(\w+)" class="settings-nav-link"/g)].map(match => match[1]);
  const cards = [...template.matchAll(/id="(\w+)" class="settings-card /g)].map(match => match[1]);
  assert.equal(targets.length, 5);
  assert.deepEqual(targets, cards);
  assert.match(bar, /type="submit" form="settingsForm"/);
});

test('the unsaved hint shows after a change and hides after a successful save', async () => {
  const h = harness({});
  const classes = new Set(['hidden']);
  h.context.document.getElementById('settingsUnsavedHint').classList = {
    toggle: (name, on) => { if (on) classes.add(name); else classes.delete(name); }
  };
  h.context.setSettingsDirty(true);
  assert.equal(classes.has('hidden'), false);
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(classes.has('hidden'), true);
});

test('a failed save keeps the unsaved hint', async () => {
  const h = harness({ error: 'Could not save settings' }, 500);
  const classes = new Set();
  h.context.document.getElementById('settingsUnsavedHint').classList = {
    toggle: (name, on) => { if (on) classes.add(name); else classes.delete(name); }
  };
  h.context.setSettingsDirty(true);
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(classes.has('hidden'), false);
});

const visibilityDefaults = {
  bantimeIncrement: false, alertsForBans: true, alertsForUnbans: false, alertProvider: 'email',
  smtpAuthMethod: 'auto', elasticsearchApiKey: '', geoipProvider: 'builtin', threatIntelProvider: 'none',
  advancedActionsEnabled: false, advancedIntegration: ''
};

function visibility(overrides) {
  const { context } = harness({});
  return { ...context.settingsBlockVisibility({ ...visibilityDefaults, ...overrides }) };
}

test('bantime increment options show only while bantime increment is on', () => {
  assert.equal(visibility({}).bantimeIncrementOptions, false);
  assert.equal(visibility({ bantimeIncrement: true }).bantimeIncrementOptions, true);
});

test('alert delivery shows while alerts for bans or unbans are on', () => {
  assert.equal(visibility({ alertsForBans: false, alertsForUnbans: false }).alertDeliveryFields, false);
  assert.equal(visibility({ alertsForBans: true, alertsForUnbans: false }).alertDeliveryFields, true);
  assert.equal(visibility({ alertsForBans: false, alertsForUnbans: true }).alertDeliveryFields, true);
});

test('only the selected alert provider block shows', () => {
  for (const provider of ['email', 'webhook', 'elasticsearch']) {
    const v = visibility({ alertProvider: provider });
    assert.deepEqual([v.alertEmailFields, v.alertWebhookFields, v.alertElasticsearchFields],
      ['email', 'webhook', 'elasticsearch'].map(p => p === provider), provider);
  }
});

test('SMTP credentials hide when the authentication method is none', () => {
  for (const method of ['auto', 'login', 'plain', 'cram-md5']) {
    assert.equal(visibility({ smtpAuthMethod: method }).smtpCredentialFields, true, method);
  }
  assert.equal(visibility({ smtpAuthMethod: 'none' }).smtpCredentialFields, false);
});

test('Elasticsearch username and password hide while an API key is entered', () => {
  assert.equal(visibility({ elasticsearchApiKey: '' }).elasticsearchCredentialFields, true);
  assert.equal(visibility({ elasticsearchApiKey: '   ' }).elasticsearchCredentialFields, true);
  assert.equal(visibility({ elasticsearchApiKey: 'abc' }).elasticsearchCredentialFields, false);
  assert.equal(visibility({ elasticsearchApiKey: '__f2bui_secret_unchanged__' }).elasticsearchCredentialFields, false, 'a stored key arrives masked, not empty');
});

test('provider specific enrichment fields follow their provider', () => {
  assert.equal(visibility({}).geoipDatabasePathContainer, false);
  assert.equal(visibility({ geoipProvider: 'maxmind' }).geoipDatabasePathContainer, true);
  const none = visibility({});
  assert.deepEqual([none.threatIntelAlienVaultFields, none.threatIntelAbuseIPDBFields], [false, false]);
  const alien = visibility({ threatIntelProvider: 'alienvault' });
  assert.deepEqual([alien.threatIntelAlienVaultFields, alien.threatIntelAbuseIPDBFields], [true, false]);
  const abuse = visibility({ threatIntelProvider: 'abuseipdb' });
  assert.deepEqual([abuse.threatIntelAlienVaultFields, abuse.threatIntelAbuseIPDBFields], [false, true]);
});

test('advanced action options show only while automatic blocking is on', () => {
  assert.equal(visibility({}).advancedActionsOptions, false);
  assert.equal(visibility({ advancedActionsEnabled: true }).advancedActionsOptions, true);
  const ids = { mikrotik: 'advancedMikrotikFields', pfsense: 'advancedPfSenseFields', opnsense: 'advancedOPNsenseFields', unifi: 'advancedUniFiFields' };
  for (const [integration, id] of Object.entries(ids)) {
    const v = visibility({ advancedActionsEnabled: true, advancedIntegration: integration });
    for (const other of Object.values(ids)) assert.equal(v[other], other === id, integration + ' ' + other);
  }
});

function withBlocks(h) {
  const hidden = {};
  for (const id of Object.keys(visibility({}))) {
    hidden[id] = new Set();
    h.context.document.getElementById(id).classList = {
      toggle: (name, on) => { if (on) hidden[id].add(name); else hidden[id].delete(name); }
    };
  }
  return hidden;
}

test('hidden blocks are also disabled so their fields do not block the submit', () => {
  const h = harness({});
  const doc = h.context.document;
  const classes = withBlocks(h);
  doc.getElementById('alertProvider').value = 'email';
  h.context.updateSettingsVisibility();
  assert.equal(classes.bantimeIncrementOptions.has('hidden'), true);
  assert.equal(doc.getElementById('bantimeIncrementOptions').disabled, true);
  assert.equal(doc.getElementById('alertDeliveryFields').disabled, true);
  doc.getElementById('bantimeIncrement').checked = true;
  doc.getElementById('emailAlertsForUnbans').checked = true;
  h.context.updateSettingsVisibility();
  assert.equal(classes.bantimeIncrementOptions.has('hidden'), false);
  assert.equal(doc.getElementById('bantimeIncrementOptions').disabled, false);
  assert.equal(classes.alertDeliveryFields.has('hidden'), false);
  assert.equal(doc.getElementById('smtpHost').required, true);
  doc.getElementById('alertProvider').value = 'webhook';
  h.context.updateSettingsVisibility();
  assert.equal(doc.getElementById('smtpHost').required, false);
});

test('the webhook payload format is loaded and saved, and settings without one mean generic JSON', () => {
  const h = harness({});
  const doc = h.context.document;
  h.context.applyWebhookSettings({ url: 'https://chat.example.com/hooks/abc', method: 'POST', format: 'text' });
  assert.equal(doc.getElementById('webhookFormat').value, 'text');
  assert.equal(h.context.collectWebhookSettings().format, 'text');
  h.context.applyWebhookSettings({ url: 'https://ntfy.example.com/topic', method: 'POST' });
  assert.equal(doc.getElementById('webhookFormat').value, 'json');
  assert.equal(h.context.collectWebhookSettings().format, 'json');
});

test('values of hidden fields are still saved', async () => {
  const h = harness({});
  const doc = h.context.document;
  doc.getElementById('bantimeIncrement').checked = false;
  doc.getElementById('bantimeMaxtime').value = '5w';
  doc.getElementById('elasticsearchApiKey').value = 'key';
  doc.getElementById('elasticsearchUsername').value = 'elastic';
  doc.getElementById('advancedActionsEnabled').checked = false;
  doc.getElementById('advancedThreshold').value = '7';
  await h.context.saveSettings({ preventDefault() {} });
  const body = JSON.parse(h.requests[0].options.body);
  assert.equal(body.bantimeMaxtime, '5w');
  assert.equal(body.elasticsearch.username, 'elastic');
  assert.equal(body.advancedActions.threshold, 7);
});

const template = fs.readFileSync(path.join(__dirname, '../../pkg/web/templates/index.html'), 'utf8');
const settingsSection = template.slice(template.indexOf('<div id="settingsSection"'), template.indexOf('Settings Page END'));

test('every settings link opens a card headed with the same text', () => {
  const links = [...settingsSection.matchAll(/<a href="#(\w+)" class="settings-nav-link[^"]*"[^>]*data-i18n="([\w.]+)"/g)];
  assert.deepEqual(links.map(m => m[1]), ['settingsGeneral', 'settingsFail2ban', 'settingsAlerts', 'settingsData', 'settingsAdvanced']);
  for (const [, id, key] of links) {
    const card = settingsSection.slice(settingsSection.indexOf('<div id="' + id + '"'));
    assert.equal(card.match(/<h3 [^>]*data-i18n="([\w.]+)"/)[1], key, id);
  }
});

test('every dependent block exists in the template as a fieldset', () => {
  for (const id of Object.keys(visibility({}))) {
    assert.match(settingsSection, new RegExp('<fieldset id="' + id + '"'), id);
  }
});

test('on/off settings are labelled switches and other checkboxes keep the standard size', () => {
  const inSettings = settingsSection.match(/<input type="checkbox"[^>]*>/g);
  assert.ok(inSettings.length >= 15);
  for (const box of inSettings) assert.match(box, /class="settings-switch"/, box);
  for (const box of template.match(/<input type="checkbox"[^>]*>/g)) {
    if (/class="settings-switch"/.test(box)) assert.ok(template.includes('<label for="' + box.match(/id="(\w+)"/)[1] + '"'), box);
    else assert.match(box, /class="h-4 w-4 shrink-0 rounded border-gray-300 text-blue-600 accent-blue-600[ "]/, box);
  }
});

function withDefaultJailEnable(h, loaded, checked) {
  vm.runInContext('loadedDefaultJailEnable = ' + JSON.stringify(loaded), h.context);
  h.context.document.getElementById('defaultJailEnable').checked = checked;
  return h;
}

test('switching Enable Jails by Default on asks first and saves when confirmed', async () => {
  const h = withDefaultJailEnable(harness({}), false, true);
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 1);
  assert.equal(JSON.parse(h.requests[0].options.body).defaultJailEnable, true);
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 1, 'a saved choice must not ask again');
});

test('a cancelled Enable Jails by Default sends nothing', async () => {
  const h = withDefaultJailEnable(harness({}, 200, false), false, true);
  await h.context.saveSettings({ preventDefault() {} });
  assert.equal(h.confirms.length, 1);
  assert.equal(h.requests.length, 0);
  assert.deepEqual(h.loading, []);
});

test('both changes ask in turn, and cancelling the second still sends nothing', async () => {
  const h = withDefaultJailEnable(withLoadedActions(harness({}), { ...loadedActions, chain: 'FORWARD' }), false, true);
  const answers = [true, false];
  h.context.confirmAction = options => { h.confirms.push(options); return Promise.resolve(answers.shift()); };
  await h.context.saveSettings({ preventDefault() {} });
  assert.deepEqual(h.confirms.map(c => c.title), ['Enable jails by default', 'Change ban action']);
  assert.equal(h.requests.length, 0);
  assert.deepEqual(h.loading, []);
});

test('Enable Jails by Default asks only when it is switched on', () => {
  const h = harness({});
  const cases = [
    [false, true, true],
    [null, true, true],
    [true, true, false],
    [true, false, false],
    [false, false, false]
  ];
  for (const [loaded, current, want] of cases) {
    assert.equal(h.context.defaultJailEnableTurnedOn(loaded, current), want, loaded + '/' + current);
  }
});
