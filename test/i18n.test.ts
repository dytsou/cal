import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const keys = ['index.html', 'api.html'].flatMap(name => {
  const html = readFileSync(new URL(`../web/${name}`, import.meta.url), 'utf8');
  return [...html.matchAll(/data-i18n="(\w+)"/g)].map(match => match[1]);
});

let loads = 0;
async function load(search: string, language: string) {
  const nodes = keys.map(key => ({ dataset: { i18n: key }, innerHTML: '' }));
  const document = {
    documentElement: { lang: '' },
    querySelectorAll: (selector: string) => (selector === '[data-i18n]' ? nodes : []),
  };
  for (const [name, value] of Object.entries({
    location: { search },
    navigator: { language },
    document,
  })) {
    Object.defineProperty(globalThis, name, { value, configurable: true });
  }
  // The module reads the page when it loads, so each case needs a fresh copy.
  const { i18n } = await import(`../web/i18n.ts?load=${loads++}`);
  return { locale: i18n.locale, lang: document.documentElement.lang, nodes };
}

test('?lang= wins, then the device language', async () => {
  assert.equal((await load('', 'zh-CN')).lang, 'zh-Hant');
  assert.equal((await load('', 'ja')).lang, 'en');
  assert.equal((await load('?lang=zh-Hant', 'en-US')).locale, 'zh-TW');
  assert.equal((await load('?lang=en', 'zh-TW')).locale, 'en-US');
  assert.equal((await load('?lang=xx', 'zh-TW')).lang, 'zh-Hant');
  assert.equal((await load('?lang=', 'en-US')).lang, 'en');
});

test('every translatable element has English text', async () => {
  assert.ok(keys.length > 0);
  for (const node of (await load('?lang=en', 'zh-TW')).nodes) {
    assert.ok(node.innerHTML, `missing English text for ${node.dataset.i18n}`);
    assert.notEqual(node.innerHTML, 'undefined');
  }
});
