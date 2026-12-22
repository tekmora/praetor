// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2
//
// Run in the folder of an installed Starlight preset: css-select has to match an element with the DOM helpers the lock
// installs beside it. An override can replace those helpers by a major version without the functions css-select calls.
// npm audit, npm ls and the site build all pass then, because svgo brings an adapter of its own, and the first adopter who
// uses css-select or cheerio gets a TypeError.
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

for (const [kind, select] of [
  ['import', await import(pathToFileURL(require.resolve('css-select')).href)],
  ['require', require('css-select')],
]) {
  const found = select.selectAll('div > p.a:first-child', [root]);
  if (found.length !== 1 || found[0] !== leaf || select.selectOne('p', [root]) !== leaf || !select.is(leaf, 'p')) {
    throw new Error(`css-select (${kind}) does not find the element with its default adapter`);
  }
}
console.log('css-select: default adapter works');
