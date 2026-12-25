import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const read = name => readFileSync(new URL(`../web/${name}`, import.meta.url), 'utf8');
const keys = ['index.html', 'api.html'].flatMap(name =>
  [...read(name).matchAll(/data-i18n="(\w+)"/g)].map(match => match[1])
);

function load(search, language) {
  const nodes = keys.map(key => ({ dataset: { i18n: key }, innerHTML: null }));
  const document = {
    documentElement: {},
    querySelectorAll: selector => (selector === '[data-i18n]' ? nodes : []),
  };
  const context = { URLSearchParams, location: { search }, navigator: { language }, document };
  const { locale } = vm.runInNewContext(`${read('i18n.js')}; i18n`, context);
  return { locale, lang: document.documentElement.lang, nodes };
}

test('?lang= wins, then the device language', () => {
  assert.equal(load('', 'zh-CN').lang, 'zh-Hant');
  assert.equal(load('', 'ja').lang, 'en');
  assert.equal(load('?lang=zh-Hant', 'en-US').locale, 'zh-TW');
  assert.equal(load('?lang=en', 'zh-TW').locale, 'en-US');
  assert.equal(load('?lang=xx', 'zh-TW').lang, 'zh-Hant');
  assert.equal(load('?lang=', 'en-US').lang, 'en');
});

test('every translatable element has English text', () => {
  assert.ok(keys.length > 0);
  for (const node of load('?lang=en', 'zh-TW').nodes) {
    assert.ok(node.innerHTML, `missing English text for ${node.dataset.i18n}`);
  }
});
