import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const approvedLinks = new Set([
  'mailto:d@delayer.org',
  'https://t.me/de1ayer',
  'https://github.com/de1ayer',
  'https://www.linkedin.com/in/de1ayer',
  'https://de1ayer.github.io/delayer.org/about/',
  'https://de1ayer.github.io/delayer.ru/about/',
  './styles.css',
  '../',
]);

const language = readFileSync(new URL('../index.html', import.meta.url), 'utf8').match(/<html lang="(ru|en)">/)[1];
test(`${language} contact page keeps approved copy, links, and project-site resources`, () => {
  const html = readFileSync(new URL('../about/index.html', import.meta.url), 'utf8');
  const script = readFileSync(new URL('../about/about.js', import.meta.url), 'utf8');
  const css = readFileSync(new URL('../about/styles.css', import.meta.url), 'utf8');
  const root = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.match(html, new RegExp(`<html lang="${language}">`));
  assert.equal((html.match(/Mikhail Krylatykh aka de1ayer/g) || []).length, 3);
  assert.doesNotMatch(html, /DELAYER(?:\.RU|\.ORG)?/);
  assert.match(html, /name="description"/);
  assert.match(html, /href="\.\/styles\.css"/);
  assert.match(html, /src="\.\/about\.js"/);
  const hrefs = [...html.matchAll(/href="([^"]+)"/g)].map((match) => match[1]);
  assert.equal(hrefs.length, 9);
  for (const href of hrefs) assert.ok(approvedLinks.has(href), `unexpected link: ${href}`);
  assert.match(html, /www\.linkedin\.com\/in\/de1ayer/);
  assert.match(script, /endsWith\('github\.io'\)/);
  assert.match(css, /:focus-visible/);
  assert.match(css, /@media\(max-width:520px\)/);
  assert.match(root, /href="about\/"/);
  assert.match(root, /Patchkite|CVE/);
  for (const [hostname, pathname, expectedBase] of [
    ['de1ayer.github.io', '/delayer.ru/about/', '/delayer.ru'],
    ['delayer.ru', '/about/', ''],
  ]) {
    const nodes = {'en-link': {}, 'ru-link': {}, 'game-link': {}};
    const document = {getElementById: (id) => nodes[id], querySelector: () => ({})};
    runInNewContext(script, {location: {hostname, pathname}, document});
    const pagesRoot = hostname.endsWith('github.io');
    assert.equal(nodes['en-link'].href, 'https://de1ayer.github.io/delayer.org/about/');
    assert.equal(nodes['ru-link'].href, 'https://de1ayer.github.io/delayer.ru/about/');
    assert.equal(nodes['game-link'].href, `${expectedBase}/` || '/');
  }
});
