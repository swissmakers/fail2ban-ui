'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const web = path.join(__dirname, '../../pkg/web');
const template = fs.readFileSync(path.join(web, 'templates/index.html'), 'utf8');
const css = fs.readFileSync(path.join(web, 'static/fail2ban-ui.css'), 'utf8');
const jsDir = path.join(web, 'static/js');
const sources = { 'index.html': template };
for (const name of fs.readdirSync(jsDir).filter(n => n.endsWith('.js'))) sources[name] = fs.readFileSync(path.join(jsDir, name), 'utf8');

test('a filled or framed button uses one of the shared button classes', () => {
  // Round help buttons, the time range buttons and the filter chip of the insights are no actions.
  const allowed = /\brounded-full\b|\btimeline-preset\b/;
  const wrong = [];
  for (const [name, source] of Object.entries(sources)) {
    for (const [tag, classes] of source.matchAll(/<button\b[^>]*?class="([^"]*)"/g)) {
      const filled = /(^|\s)(bg-[a-z]+-\d+|border)(\s|$)/.test(classes);
      if (filled && !/\bbtn\b/.test(classes) && !allowed.test(classes)) wrong.push(name + ': ' + tag.slice(0, 160));
    }
  }
  assert.deepEqual(wrong, []);
});

test('highlighted log text comes from the one shared helper', () => {
  const places = Object.entries(sources).flatMap(([name, source]) => [...source.matchAll(/font-semibold text-yellow-300|text-yellow-300 font-semibold/g)].map(() => name));
  assert.deepEqual(places, ['utils.js']);
});

test('every dialog uses the shared frame, with either a close button or Cancel', () => {
  const dialogs = template.split(/(?=<div id="\w+Modal" )/).slice(1);
  assert.equal(dialogs.length, 14);
  for (const dialog of dialogs) {
    const id = dialog.match(/id="(\w+)"/)[1];
    assert.match(dialog, /^<div id="\w+" class="hidden modal"/, id);
    assert.match(dialog, /class="modal-content modal-[sml]" role="(alert)?dialog" aria-modal="true"/, id);
    const label = dialog.match(/aria-labelledby="(\w+)"/)[1];
    assert.match(dialog, new RegExp('<h3 id="' + label + '" class="modal-title"'), id);
    assert.match(dialog, /class="modal-body/, id);
    const close = /class="modal-close"/.test(dialog);
    const cancel = /class="modal-foot"[\s\S]*data-i18n="modal\.cancel"/.test(dialog);
    assert.notEqual(close, cancel, id + ' needs exactly one way to close it');
  }
});

test('light colours and lines have a counterpart in the dark theme', () => {
  const used = new Set(Object.values(sources).join('\n').match(/\b(?:hover:)?(?:bg|border|divide)-(?:gray|blue|red|green|yellow|amber)-(?:50|100|200|300)\b/g));
  const missing = [...used].filter(name => !css.includes('data-theme="dark"] body .' + name.replace(':', '\\:'))).sort();
  assert.deepEqual(missing, []);
});

test('text sizes exist in Tailwind and lists have one table style', () => {
  for (const [name, source] of Object.entries(sources)) {
    assert.doesNotMatch(source, /\btext-md\b/, name);
    for (const [tag] of source.matchAll(/<table\b[^>]*>/g)) assert.match(tag, /class="data-table/, name + ': ' + tag);
  }
});

test('texts use a real ellipsis instead of two dots', () => {
  const dir = path.join(web, 'locales');
  for (const file of fs.readdirSync(dir)) {
    const bad = Object.entries(JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'))).filter(([, text]) => /[^.]\.\.(?!\.)/.test(text)).map(([key]) => key);
    assert.deepEqual(bad, [], file);
  }
});

test('the small buttons in a row carry the colour of their action', () => {
  const colours = {
    openWhoisModal: 'btn-primary', openLogsModal: 'btn-logs', unbanIP: 'btn-unban', advancedUnblockIP: 'btn-unban',
    openJailConfigModal: 'btn-primary', deleteJail: 'btn-danger'
  };
  const code = Object.values(sources).join('\n').replace(/'\s*\n\s*\+ '/g, '');
  for (const [action, colour] of Object.entries(colours)) {
    const buttons = [...code.matchAll(/<button\b[^>]*>/g)].map(match => match[0]).filter(tag => tag.includes('"' + action + '('));
    assert.ok(buttons.length, action);
    for (const tag of buttons) assert.match(tag, new RegExp('class="btn btn-sm ' + colour + '"'), action);
  }
});

test('the dark theme leaves the colours of a switch alone', () => {
  assert.doesNotMatch(css, /data-theme="dark"\] body input,/);
  assert.match(css, /data-theme="dark"\] body input:where\(:not\(\.settings-switch\)\)/);
});
