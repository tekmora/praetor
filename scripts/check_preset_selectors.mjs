// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2
//
// Run in the folder of an installed Starlight preset: css-select has to match an element with the DOM helpers the lock
// installs beside it. An override can replace those helpers by a major version without the functions css-select calls.
// npm audit, npm ls and the site build all pass then, because the build never loads svgo, and the first adopter who uses
// css-select or cheerio gets a TypeError.
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const require = createRequire(join(process.cwd(), 'package.json'));
// element builds one node in the shape htmlparser2 emits, which is what css-select walks.
const element = (name, children = []) => {
  const node = { type: 'tag', name, attribs: { class: 'a' }, children, parent: null, prev: null, next: null };
  for (const child of children) child.parent = node;
  return node;
};
const leaf = element('p');
const root = element('div', [leaf]);

let failure = null; // what the last module threw, for the message about the installed one

// finds reports whether a css-select module finds the one element with its default adapter; a TypeError counts as no.
const finds = (select) => {
  try {
    const found = select.selectAll('div > p.a:first-child', [root]);
    return found.length === 1 && found[0] === leaf && select.selectOne('p', [root]) === leaf && select.is(leaf, 'p');
  } catch (error) {
    failure = error;
    return false;
  }
};

const select = require('css-select');
// Planted modules first: a check that takes one of these for sound says nothing about the installed one.
const planted = {
  'throws like css-select 6 on domutils 4': { ...select, selectAll: () => { throw new TypeError('planted: adapter.isTag is not a function'); } },
  'finds nothing': { ...select, selectAll: () => [] },
  'finds another element': { ...select, selectAll: () => [root] },
  'finds one too many': { ...select, selectAll: () => [leaf, root] },
  'finds another first element': { ...select, selectOne: () => root },
  'matches nothing': { ...select, is: () => false },
};
for (const [name, broken] of Object.entries(planted)) {
  if (finds(broken)) throw new Error(`this check accepts a css-select that ${name}`);
}
failure = null;
for (const [kind, installed] of [['import', await import(pathToFileURL(require.resolve('css-select')).href)], ['require', select]]) {
  if (!finds(installed)) {
    throw new Error(`css-select (${kind}) does not work with the domutils installed beside it: move the overrides in package.json together`,
      failure ? { cause: failure } : undefined);
  }
}
console.log('css-select: default adapter works, six planted faults refused');
