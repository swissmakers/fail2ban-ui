'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const jsDir = path.join(__dirname, '../../pkg/web/static/js');

function load(context, files) {
  for (const name of files) {
    const filename = path.join(jsDir, name);
    vm.runInContext(fs.readFileSync(filename, 'utf8'), context, { filename });
  }
  return context;
}

// Minimal DOM for the confirmation dialog: elements with classes, listeners and focus.
function dialogHarness() {
  const document = { activeElement: null, listeners: [] };
  class Element {
    constructor(id) {
      this.id = id;
      this.textContent = '';
      this.className = '';
      this.attributes = {};
      this.isConnected = true;
      this.handlers = {};
      const classes = new Set(id === 'confirmActionModal' ? ['hidden'] : []);
      this.classList = {
        add: name => classes.add(name),
        remove: name => classes.delete(name),
        contains: name => classes.has(name)
      };
    }
    addEventListener(type, handler) { (this.handlers[type] = this.handlers[type] || []).push(handler); }
    removeEventListener(type, handler) { this.handlers[type] = (this.handlers[type] || []).filter(h => h !== handler); }
    click() { (this.handlers.click || []).slice().forEach(handler => handler({})); }
    focus() { document.activeElement = this; }
    setAttribute(name, value) { this.attributes[name] = value; }
    removeAttribute(name) { delete this.attributes[name]; }
  }
  const elements = {};
  for (const id of ['confirmActionModal', 'confirmActionTitle', 'confirmActionMessage', 'confirmActionConfirm', 'confirmActionCancel', 'opener']) {
    elements[id] = new Element(id);
  }
  document.body = new Element('body');
  document.getElementById = id => elements[id] || null;
  document.addEventListener = (type, handler, capture) => document.listeners.push({ type, handler, capture });
  document.removeEventListener = (type, handler) => { document.listeners = document.listeners.filter(l => l.handler !== handler); };
  document.key = (key, shiftKey) => {
    const event = { key, shiftKey: !!shiftKey, prevented: false, preventDefault() { this.prevented = true; }, stopPropagation() {} };
    document.listeners.filter(l => l.type === 'keydown').forEach(l => l.handler(event));
    return event;
  };
  const context = load(vm.createContext({ document, translations: {}, openModalCount: 0 }), ['utils.js', 'modals.js']);
  elements.opener.focus();
  return { context, document, elements };
}

test('the confirm button is red for a destructive action and blue otherwise', () => {
  const { context } = dialogHarness();
  const danger = context.confirmButtonClass(true);
  const normal = context.confirmButtonClass(false);
  assert.match(danger, /\bbg-red-600\b.*\bhover:bg-red-700\b.*\bfocus:ring-red-500\b/);
  assert.doesNotMatch(danger, /blue/);
  assert.match(normal, /\bbg-blue-600\b.*\bhover:bg-blue-700\b.*\bfocus:ring-blue-500\b/);
  assert.doesNotMatch(normal, /red/);
});

test('Tab and Shift+Tab cycle through the dialog buttons only', () => {
  const { context } = dialogHarness();
  assert.equal(context.confirmFocusIndex(2, 0, false), 1);
  assert.equal(context.confirmFocusIndex(2, 1, false), 0);
  assert.equal(context.confirmFocusIndex(2, 0, true), 1);
  assert.equal(context.confirmFocusIndex(2, 1, true), 0);
  assert.equal(context.confirmFocusIndex(2, -1, false), 0, 'focus outside the dialog comes back to the first button');
  assert.equal(context.confirmFocusIndex(2, -1, true), 1);
  assert.equal(context.confirmFocusIndex(0, 0, false), -1);
});

test('the dialog shows the texts, focuses Cancel and resolves true on confirm', async () => {
  const { context, document, elements } = dialogHarness();
  const answer = context.confirmAction({ title: 'Delete jail', message: 'Delete "sshd"?', confirmLabel: 'Delete jail', danger: true });
  assert.equal(elements.confirmActionModal.classList.contains('hidden'), false);
  assert.equal(elements.confirmActionTitle.textContent, 'Delete jail');
  assert.equal(elements.confirmActionMessage.textContent, 'Delete "sshd"?');
  assert.equal(elements.confirmActionConfirm.textContent, 'Delete jail');
  assert.match(elements.confirmActionConfirm.className, /bg-red-600/);
  assert.equal(elements.confirmActionCancel.textContent, 'Cancel');
  assert.equal(document.activeElement, elements.confirmActionCancel, 'Enter must not confirm by accident');
  assert.equal(context.openModalCount, 1);
  elements.confirmActionConfirm.click();
  assert.equal(await answer, true);
  assert.equal(elements.confirmActionModal.classList.contains('hidden'), true);
  assert.equal(context.openModalCount, 0);
  assert.equal(document.activeElement, elements.opener, 'focus returns to the element that opened the dialog');
  assert.equal(document.listeners.length, 0);
});

test('Escape and Cancel resolve false; Tab stays inside the dialog', async () => {
  const { context, document, elements } = dialogHarness();
  const escaped = context.confirmAction({ title: 'Unban IP address', message: 'Unban?', confirmLabel: 'Unban' });
  assert.match(elements.confirmActionConfirm.className, /bg-blue-600/);
  assert.equal(document.key('Tab').prevented, true);
  assert.equal(document.activeElement, elements.confirmActionConfirm);
  document.key('Tab');
  assert.equal(document.activeElement, elements.confirmActionCancel);
  document.key('Tab', true);
  assert.equal(document.activeElement, elements.confirmActionConfirm);
  document.key('Escape');
  assert.equal(await escaped, false);
  assert.equal(document.activeElement, elements.opener);

  const cancelled = context.confirmAction({ title: 'Unban IP address', message: 'Unban?', confirmLabel: 'Unban' });
  elements.confirmActionCancel.click();
  assert.equal(await cancelled, false);
  assert.equal(context.openModalCount, 0);
});

test('a second request replaces an open dialog and cancels the first', async () => {
  const { context, elements } = dialogHarness();
  const first = context.confirmAction({ title: 'First', confirmLabel: 'One' });
  const second = context.confirmAction({ title: 'Second', confirmLabel: 'Two' });
  assert.equal(await first, false);
  assert.equal(elements.confirmActionTitle.textContent, 'Second');
  assert.equal(context.openModalCount, 1);
  elements.confirmActionConfirm.click();
  assert.equal(await second, true);
  assert.equal(context.openModalCount, 0);
});

function callSiteHarness(files, answer) {
  const dialogs = [], requests = [], toasts = [];
  const context = vm.createContext({
    console: { error() {} }, translations: {}, currentServerId: 'web01', document: { getElementById: () => null },
    confirmAction: options => { dialogs.push(options); return Promise.resolve(answer); },
    fetch: async (url, options) => { requests.push({ url, method: options && options.method }); return { ok: true, status: 200, json: async () => ({}) }; },
    withServerParam: url => url + '?serverId=web01', serverHeaders: () => ({}), appPath: url => url,
    showToast: (message, type) => toasts.push({ message, type }), escapeHtml: value => String(value),
    lotrI18nKey: key => key
  });
  load(context, files);
  return { context, dialogs, requests, toasts };
}

for (const answer of [false, true]) {
  test('unbanIP asks with the IP and jail and unbans only when confirmed (' + answer + ')', async () => {
    const h = callSiteHarness(['globals.js', 'utils.js', 'dashboard.js'], answer);
    h.context.currentServerId = 'web01';
    h.context.refreshAfterManualAction = () => {};
    await h.context.unbanIP('sshd', '192.0.2.10');
    assert.equal(h.dialogs.length, 1);
    assert.equal(h.dialogs[0].title, 'Unban IP address');
    assert.equal(h.dialogs[0].message, 'Unban IP 192.0.2.10 from jail sshd?');
    assert.equal(h.dialogs[0].confirmLabel, 'Unban');
    assert.ok(!h.dialogs[0].danger);
    assert.deepEqual(h.requests, answer ? [{ url: '/api/jails/sshd/unban/192.0.2.10?serverId=web01', method: 'POST' }] : []);
  });

  test('deleteJail asks with the jail name and deletes only when confirmed (' + answer + ')', async () => {
    const h = callSiteHarness(['utils.js', 'jails.js'], answer);
    h.context.openManageJailsModal = () => {};
    h.context.refreshData = () => {};
    await h.context.deleteJail('nginx-limit-req');
    assert.equal(h.dialogs.length, 1);
    assert.equal(h.dialogs[0].title, 'Delete jail');
    assert.match(h.dialogs[0].message, /"nginx-limit-req"/);
    assert.equal(h.dialogs[0].confirmLabel, 'Delete jail');
    assert.equal(h.dialogs[0].danger, true);
    assert.deepEqual(h.requests, answer ? [{ url: '/api/jails/nginx-limit-req?serverId=web01', method: 'DELETE' }] : []);
    assert.deepEqual(h.toasts, answer ? [{ message: 'Jail deleted successfully', type: 'success' }] : []);
  });
}
