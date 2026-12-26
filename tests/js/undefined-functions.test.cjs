'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const web = path.join(__dirname, '../../pkg/web');
const template = fs.readFileSync(path.join(web, 'templates/index.html'), 'utf8');
const jsDir = path.join(web, 'static/js');
const files = fs.readdirSync(jsDir).filter(name => name.endsWith('.js'));
const sources = Object.fromEntries(files.map(name => [name, fs.readFileSync(path.join(jsDir, name), 'utf8')]));

// Blanks comments, strings and regular expressions, so that only code is left.
function codeOnly(source) {
  return source.replace(
    /\/\*[\s\S]*?\*\/|\/\/[^\n]*|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`|(?<=[=(,:;!&|?{}\n]\s*|return\s)\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\/[a-z]*/g,
    match => match[0] === '/' && (match[1] === '/' || match[1] === '*') ? ' ' : '""');
}

const all = Object.values(sources).map(codeOnly).join('\n');
const declared = new Set();
for (const [, name] of all.matchAll(/\bfunction\s+([\w$]+)/g)) declared.add(name);
for (const [, names] of all.matchAll(/\b(?:var|let|const)\s+([^;]+)/g)) for (const [, name] of names.matchAll(/(?:^|,)\s*([\w$]+)/g)) declared.add(name);
for (const [, names] of all.matchAll(/\bfunction\s*[\w$]*\s*\(([^)]*)\)/g)) for (const name of names.split(',')) declared.add(name.trim());
for (const [, names] of all.matchAll(/\(([\w$,\s]*)\)\s*=>/g)) for (const name of names.split(',')) declared.add(name.trim());
for (const [, name] of all.matchAll(/\bclass\s+([\w$]+)/g)) declared.add(name);
const words = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'typeof', 'await', 'else', 'in', 'of', 'new', 'delete', 'void', 'async', 'do', 'case', 'throw']);
const browser = new Set(['$', 'jQuery', 'Globe', 'echarts', 'getComputedStyle', 'matchMedia', 'requestAnimationFrame', 'cancelAnimationFrame', 'ResizeObserver']);
const known = name => declared.has(name) || words.has(name) || browser.has(name) || typeof globalThis[name] === 'function';

test('every function that is called exists', () => {
  const missing = [];
  for (const [file, source] of Object.entries(sources)) {
    const code = codeOnly(source).replace(/^\s+(?:async\s+)?[\w$]+\([^()]*\)\s*\{$/gm, match => /^\s+(?:if|for|while|switch|catch)\b/.test(match) ? match : '');
    for (const [, name] of code.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g)) if (!known(name)) missing.push(file + ': ' + name);
  }
  assert.deepEqual([...new Set(missing)], []);
});

test('every inline handler calls a function that exists', () => {
  const missing = [];
  for (const [file, source] of Object.entries({ 'index.html': template, ...sources })) {
    for (const [, handler] of source.matchAll(/\bon(?:click|change|input|submit|keydown|keyup|blur|focus)="([^"]*)"/g)) {
      for (const [, name] of handler.matchAll(/(?<![\w$.'])([A-Za-z_$][\w$]*)\s*\(/g)) if (!known(name)) missing.push(file + ': ' + name);
    }
  }
  assert.deepEqual([...new Set(missing)], []);
});
