// Tests for the figure checks (checks.mjs) and their command line (`sources`, `site` and
// `portable` in build.mjs): the configuration reader, the exclude_docs matcher, the fence scanner
// (replaying fence-fixtures.json, which the MkDocs hook replays too), the built-page scanner, the
// site check, the source check and the portable renderer, with positive, negative and boundary
// cases. Every temporary tree is built with node:path, so the tests run on Linux, macOS and Windows.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, cpSync, mkdirSync, readFileSync, symlinkSync, unlinkSync } from 'node:fs';
import fsPromises from 'node:fs/promises';
import { Readable } from 'node:stream';
import { dirname, join, relative, sep } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import {
  CheckError, EXPECTED_FENCE, MAX_LINES, OUT_DIR, ROOT, STARLIGHT_SUFFIXES, astroKinds, checkSite, configError, declaredFences,
  declaredHooks, enabledKinds, engineHash, excludedPatterns, expand, fenceBlocks, fences, figureSlug, figureSlugs, filesDigest, fillSlots,
  frontmatterSlug, globRegExp, htmlErrors, isExcluded, kindErrors, markdownPages, pageOutput, patternMatches, portable, quoted,
  refreshMarkers, renderedDiagrams, scanPage, siteConfigs, siteFlavor, siteUrl, sizeErrors, sourceSites, sources, starlightOutput, starlightPages,
  readBoundedBytes, readBoundedBytesAsync, svgSpecError, withTimeout,
} from './checks.mjs';
import { ENGINE_FILES, markup, sha256 } from './core.mjs';
import { main } from './build.mjs';
import { capture, withTempDir, write } from './testkit.mjs';

const FIXTURE = (name) => JSON.parse(readFileSync(join(ROOT, 'tools/figures', name), 'utf8'));
/** The markup fixture: markup() in core.mjs renders its html, and each case records the filled block. */
const MARKUP = FIXTURE('markup-fixtures.json');
/** The fence fixture the MkDocs hook's Python scanner replays too. */
const FENCES = FIXTURE('fence-fixtures.json');
/** The exclude_docs matrix recorded from pathspec; test_mkdocs_hook.py replays it against pathspec itself. */
const EXCLUDE = FIXTURE('exclude-fixtures.json');
const META = { ...MARKUP.meta, html: MARKUP.html, evidence: ['src/app.go:Serve'] };
const FENCE_FORMAT = '!!python/name:pymdownx.superfences.fence_code_format';
const DECLARED = `markdown_extensions:
  - attr_list
  - pymdownx.superfences:
      custom_fences:
        - name: mermaid
          class: mermaid
          format: ${FENCE_FORMAT}
  - pymdownx.highlight:
      anchor_linenums: true
`;
const HOOKED = `${DECLARED}\nhooks:\n  - tools/figures/mkdocs_hook.py\n`;
/** The root site's shape: the figures hook, superfences without the mermaid fence. */
const FIGURES_ONLY = 'hooks:\n  - tools/figures/mkdocs_hook.py\nmarkdown_extensions:\n  - pymdownx.superfences\n';
const DIAGRAM = '```mermaid\nflowchart TD\n    A --> B\n```\n';
const FIGURE = '```figure\ndemo\n```\n';
const RENDERED = '<pre class="mermaid"><code>flowchart TD\n    A --&gt; B</code></pre>';
const LISTING = '<div class="highlight"><pre><span></span><code>flowchart TD</code></pre></div>';
const LOADER_TAG = '<script src="../assets/javascripts/figures/loader.js" type="module"></script>';
/** An SVG as core.mjs decorates one: the props the loader mounts, embedded in <metadata id="figure-spec">. */
const SPEC_SVG = '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10">\n' +
  '<metadata id="figure-spec"><![CDATA[{"props":{"layout":{"children":[]},"edges":[]}}]]></metadata>\n</svg>\n';
const mermaidCount = (text) => fences(text, 'mermaid').length;

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

test('the root site and the MkDocs preset enable figures only; neither declares the mermaid fence', () => {
  const site = readFileSync(join(ROOT, 'mkdocs.yml'), 'utf8');
  const preset = readFileSync(join(ROOT, 'docs/presets/mkdocs/mkdocs.yml'), 'utf8');
  assert.match(configError(site), /no custom fence/);
  assert.match(configError(preset), /no custom fence/);
  assert.deepEqual([...enabledKinds(site)], ['figure']);
  assert.deepEqual([...enabledKinds(preset)], ['figure']);
  assert.deepEqual([...enabledKinds(FIGURES_ONLY)], ['figure']);
});

test('a declared mermaid fence passes; a bare superfences entry or an empty file does not', () => {
  assert.equal(configError(DECLARED), null);
  assert.deepEqual(declaredFences(DECLARED), [{ ...EXPECTED_FENCE }]);
  const bare = 'markdown_extensions:\n  - md_in_html\n  - pymdownx.superfences\n  - pymdownx.highlight\n';
  assert.match(configError(bare), /no custom fence/);
  assert.match(configError(''), /no custom fence/);
});

test('a wrong format, class or name, or the keys under another extension, are rejected', () => {
  for (const [old, changed] of [[FENCE_FORMAT, FENCE_FORMAT.replace('code', 'div')], ['class: mermaid', 'class: diagram'], ['name: mermaid', 'name: flow']]) {
    assert.notEqual(configError(DECLARED.replace(old, changed)), null, changed);
  }
  const moved = DECLARED.replace('  - pymdownx.superfences:\n', '  - pymdownx.superfences\n  - pymdownx.tabbed:\n');
  assert.notEqual(configError(moved), null);
});

test('quoting, comments and key order are accepted, and a second fence is read separately', () => {
  const text = `markdown_extensions:\n  - pymdownx.superfences:  # diagrams\n      custom_fences:\n        # Material\n` +
    `        - class: 'mermaid'\n          name: "mermaid"\n          format: ${FENCE_FORMAT}\n`;
  assert.equal(configError(text), null);
  const extra = DECLARED.replace(`          format: ${FENCE_FORMAT}\n`, `          format: ${FENCE_FORMAT}\n        - name: math\n          class: arithmatex\n`);
  assert.equal(declaredFences(extra).length, 2);
  assert.equal(configError(extra), null);
});

test('the hook enables figures from any directory, and nothing else does', () => {
  assert.deepEqual([...enabledKinds(HOOKED)].sort(), ['figure', 'mermaid']);
  assert.deepEqual([...enabledKinds(DECLARED)], ['mermaid']);
  assert.deepEqual([...enabledKinds('hooks:\n  - ../../tools/figures/mkdocs_hook.py\n')], ['figure']);
  assert.deepEqual([...enabledKinds('hooks:\n  - figures/./mkdocs_hook.py\n')], ['figure']);
  assert.deepEqual([...enabledKinds('')], []);
  for (const other of ['mkdocs_hook.py', 'scripts/mkdocs_hook.py', 'scripts/mkdocs_figures_hook.py', 'tools/figures/mkdocs_hook.pyc', 'tools/figure/mkdocs_hook.py']) {
    assert.deepEqual([...enabledKinds(`hooks:\n  - ${other}\n`)], [], other);
  }
});

test('hooks are read in flow and block style', () => {
  assert.deepEqual(declaredHooks("hooks: [a.py, 'b.py']\n"), ['a.py', 'b.py']);
  assert.deepEqual(declaredHooks('hooks:\n  # note\n  - a.py\n  - "b.py"\nnav:\n  - x.md\n'), ['a.py', 'b.py']);
  assert.deepEqual(declaredHooks('nav:\n  - hooks.md\n'), []);
  assert.deepEqual(declaredHooks('hooks: []\n'), []);
});

test('site_url is read literally or from the environment variable an !ENV tag names', () => {
  assert.equal(siteUrl("site_name: x\nsite_url: 'https://example.org/p/'  # home\n"), 'https://example.org/p/');
  assert.throws(() => siteUrl('site_name: x\n'), /declares no site_url/);
  const name = 'PRAETOR_CHECKS_TEST_SITE_URL';
  delete process.env[name];
  assert.throws(() => siteUrl(`site_url: !ENV ${name}\n`), new RegExp(`${name}, which is not set`));
  assert.equal(siteUrl(`site_url: !ENV [${name}, 'https://fallback.example/']\n`), 'https://fallback.example/');
  process.env[name] = 'https://env.example/';
  try {
    assert.equal(siteUrl(`site_url: !ENV ${name}\n`), 'https://env.example/');
    assert.equal(siteUrl(`site_url: !ENV [${name}, 'https://fallback.example/']\n`), 'https://env.example/');
  } finally {
    delete process.env[name];
  }
});

// ---------------------------------------------------------------------------------------------
// exclude_docs
// ---------------------------------------------------------------------------------------------

const excluded = (path, ...patterns) => isExcluded(path.split('/'), patterns);

test('exclude_docs is read from a block scalar or one line', () => {
  assert.deepEqual(excludedPatterns('site_name: x\nexclude_docs: |\n  a/b/\n  # note\n\n  /c/\nnav:\n  - index.md\n'), ['a/b/', '/c/']);
  assert.deepEqual(excludedPatterns("exclude_docs: '/drafts/'  # wip\n"), ['/drafts/']);
  assert.deepEqual(excludedPatterns('exclude_docs: >-\n  one.md\n'), ['one.md']);
  assert.deepEqual(excludedPatterns('nav:\n  - exclude_docs.md\n'), []);
  assert.deepEqual(excludedPatterns('exclude_docs:\n'), []);
  assert.deepEqual(excludedPatterns(''), []);
});

test('anchored, unanchored and directory patterns', () => {
  assert.ok(excluded('presets/mkdocs/docs/index.md', '/presets/mkdocs/docs/'));
  assert.ok(excluded('presets/mkdocs/overrides/x.md', 'presets/mkdocs/overrides/'));
  assert.ok(excluded('a/drafts/x.md', 'drafts/'));
  assert.ok(excluded('guides/wip.md', 'wip.md'));
  assert.ok(excluded('guides/x.tmp.md', '*.tmp.md'));
  assert.ok(!excluded('other/presets/mkdocs/docs/index.md', '/presets/mkdocs/docs/'));
  assert.ok(!excluded('presets/mkdocs/README.md', '/presets/mkdocs/docs/'));
  // A directory pattern never matches a file of the same name.
  assert.ok(!excluded('drafts', 'drafts/'));
  assert.ok(!excluded('guides/figures.md', '/figures/'));
});

test('wildcards stay within one path component (BUG-1030)', () => {
  assert.ok(excluded('a/x.md', '/a/*.md'));
  assert.ok(excluded('a/b.md', '/a/?.md'));
  assert.ok(excluded('guides/x.md', '/*/x.md'));
  assert.ok(excluded('a/c/x.md', '/a/[bc]/'));
  assert.ok(!excluded('a/b/x.md', '/a/*.md'));
  assert.ok(!excluded('a/b.md', '/a?b.md'));
  assert.ok(!excluded('b/a/x.md', '*/x.md'));
  assert.ok(!excluded('a/b.md', 'a[/]b.md'));
  assert.ok(excluded('a/b/c/x.md', '/a/*'));
  assert.ok(excluded('a/b/c/x.md', '/a/*/'));
  assert.ok(excluded('b.md', '[^a].md'));
  assert.ok(!excluded('a.md', '[^a].md'));
  assert.ok(!excluded('a.md', '[!a].md'));
});

test('a leading or middle slash anchors; a bare or doubled slash names nothing', () => {
  assert.ok(excluded('x.md', '/x.md'));
  assert.ok(!excluded('sub/x.md', '/x.md'));
  assert.ok(excluded('sub/x.md', 'x.md'));
  assert.ok(excluded('a/b.md', 'a/b.md'));
  assert.ok(!excluded('x/a/b.md', 'a/b.md'));
  assert.ok(!excluded('x.md', '/'));
  assert.ok(!excluded('a/x.md', '//'));
  assert.ok(!excluded('a/b.md', 'a//b.md'));
});

test('the matcher agrees with the pathspec matrix MkDocs uses, in both directions', () => {
  // Every pattern matches some listed path and misses another, or matches none on purpose.
  assert.ok(EXCLUDE.patterns.length >= 15);
  assert.ok(EXCLUDE.patterns.some(({ matches }) => matches.length === 0));
  for (const { pattern, matches } of EXCLUDE.patterns) {
    for (const path of EXCLUDE.paths) assert.equal(patternMatches(path.split('/'), pattern), matches.includes(path), `${pattern} ${path}`);
  }
});

test('globs translate as fnmatch does: ranges, empty ranges, literal brackets', () => {
  assert.ok(globRegExp('[a-c]').test('b'));
  assert.ok(!globRegExp('[a-c]').test('d'));
  assert.ok(globRegExp('[]]').test(']'));
  assert.ok(globRegExp('[!]]').test('a'));
  assert.ok(!globRegExp('[!]]').test(']'));
  assert.ok(globRegExp('[a-]').test('-'));
  assert.ok(!globRegExp('[z-a]').test('m'), 'an empty range matches nothing');
  assert.ok(globRegExp('[!z-a]').test('m'), 'a negated empty range matches anything');
  assert.ok(globRegExp('a[').test('a['), 'an unclosed bracket is literal');
  assert.ok(globRegExp('*.md').test('.md'));
  assert.ok(!globRegExp('?.md').test('.md'));
});

test('MkDocs defaults always apply; unsupported gitignore syntax is refused', () => {
  assert.ok(excluded('.drafts/wip.md'));
  assert.ok(excluded('guides/.hidden.md'));
  assert.ok(excluded('templates/page.md'));
  assert.ok(!excluded('guides/templates/page.md'));
  assert.ok(!excluded('index.md'));
  for (const pattern of ['!keep.md', '**/x.md', 'a\\ b.md']) assert.throws(() => excluded('index.md', pattern), CheckError, pattern);
});

test('the root site excludes the preset docs but not its README', () => {
  const docs = join(ROOT, 'docs');
  const patterns = excludedPatterns(readFileSync(join(ROOT, 'mkdocs.yml'), 'utf8'));
  const pages = new Set(markdownPages(docs, patterns).map((page) => page.slice(docs.length + 1).split(sep).join('/')));
  assert.ok(!pages.has('presets/mkdocs/docs/index.md'));
  assert.ok(pages.has('presets/mkdocs/README.md'));
  assert.ok(pages.has('wiki/Home.md'));
});

// ---------------------------------------------------------------------------------------------
// Fences and built pages
// ---------------------------------------------------------------------------------------------

test('the fence fixtures replay: the same blocks as the MkDocs hook finds', () => {
  assert.ok(FENCES.cases.length >= 20);
  for (const { name, markdown, blocks } of FENCES.cases) {
    const found = fenceBlocks(markdown).map((b) => [b.start, b.end, b.indent, b.info, b.body, figureSlug(b.body)]);
    assert.deepEqual(found, blocks, name);
  }
});

test('mermaid fences are counted at the top level only', () => {
  assert.equal(mermaidCount(DIAGRAM), 1);
  assert.equal(mermaidCount(`${DIAGRAM}\ntext\n\n${DIAGRAM}`), 2);
  assert.equal(mermaidCount('```python\nprint("mermaid")\n```\n'), 0);
  assert.equal(mermaidCount('````markdown\n' + DIAGRAM + '````\n'), 0);
  assert.equal(mermaidCount('```mermaid\ngraph LR\n'), 1);
  assert.equal(mermaidCount(''), 0);
  assert.deepEqual(figureSlugs('```figure\n```\n'), ['']);
});

test('the site check on the real site is not vacuous: the HISS spec page names a figure', () => {
  const spec = readFileSync(join(ROOT, 'docs/standards/hiss-spec.md'), 'utf8');
  assert.ok(mermaidCount(spec) + figureSlugs(spec).length >= 1);
});

test('the line bound: exactly the bound passes, one more line fails', () => {
  assert.equal(fenceBlocks('\n'.repeat(MAX_LINES)).length, 0);
  assert.throws(() => mermaidCount('\n'.repeat(MAX_LINES + 1)), CheckError);
});

test('a drawn Mermaid block is a pre with the mermaid class, quoted, bare or among others', () => {
  assert.equal(renderedDiagrams(RENDERED), 1);
  assert.equal(renderedDiagrams('<pre class=mermaid><code>x</code></pre>'), 1);
  assert.equal(renderedDiagrams('<pre id="d" class="big mermaid">x</pre>'), 1);
  assert.equal(renderedDiagrams(RENDERED.repeat(3)), 3);
  assert.equal(renderedDiagrams(LISTING), 0);
  assert.equal(renderedDiagrams('<div class="mermaid">graph</div>'), 0);
  assert.equal(renderedDiagrams('<pre class="mermaid-src">graph</pre>'), 0);
  assert.equal(renderedDiagrams('<code class="language-mermaid">x</code>'), 0);
  assert.equal(renderedDiagrams(''), 0);
  assert.equal(renderedDiagrams('<pre class>x</pre><pre>y</pre>'), 0);
});

test('the page scanner reads tags as html.parser does: raw text, comments, references, unfinished tags', () => {
  const page = '<script>if (a < b) { x = "<pre class=mermaid>"; }</script><!-- <pre class="mermaid"> -->' +
    '<figure class="praetor-figure" data-figure="demo"><picture><source srcset="a&amp;b.svg"><img src=\'c.svg\' alt=x></picture>' +
    '<figure class="inner"><img src="d.svg"></figure></figure><img src="outside.svg"><script src="l.js" type="module"></script>' +
    '<PRE CLASS="Mermaid other mermaid">x</PRE><pre class="mermaid"';
  const scanned = scanPage(page);
  assert.equal(scanned.mermaid, 1);
  assert.deepEqual(scanned.figures, [{ slug: 'demo', urls: ['a&b.svg', 'c.svg', 'd.svg'] }]);
  assert.deepEqual(scanned.scripts, ['l.js']);
  // A figure without data-figure, or without the class, is not a figure; a self-closed one closes.
  assert.deepEqual(scanPage('<figure class="praetor-figure"><img src="x"></figure><figure data-figure="a"></figure>').figures, []);
  assert.deepEqual(scanPage('<figure class="praetor-figure" data-figure="a"/><img src="x">').figures, [{ slug: 'a', urls: [] }]);
  assert.deepEqual(scanPage('<textarea><figure class="praetor-figure" data-figure="a"></textarea>').figures, []);
});

test('directory URLs map each page to its index.html', () => {
  const [docs, site] = ['docs', 'site'];
  const cases = { 'index.md': 'site/index.html', 'adr/README.md': 'site/adr/index.html', 'standards/hiss-spec.md': 'site/standards/hiss-spec/index.html', 'wiki/Home.md': 'site/wiki/Home/index.html' };
  for (const [page, output] of Object.entries(cases)) assert.equal(pageOutput(docs, site, join(docs, page)), join(...output.split('/')));
});

test('a disabled kind is reported, naming the figure fence where figures are enabled', () => {
  assert.deepEqual(kindErrors('p.md', FIGURE + DIAGRAM, new Set(['mermaid', 'figure'])), []);
  const errors = kindErrors('p.md', FIGURE + DIAGRAM, new Set(['mermaid']));
  assert.equal(errors.length, 1);
  assert.match(errors[0], /does not enable figure diagrams/);
  assert.deepEqual(kindErrors('p.md', '````markdown\n' + FIGURE + '````\n', new Set()), []);
  const figuresOnly = kindErrors('p.md', DIAGRAM, enabledKinds(FIGURES_ONLY));
  assert.match(figuresOnly[0], /does not enable mermaid diagrams; draw it as a ```figure fence/);
  assert.match(figuresOnly[0], /docs\/guides\/figures\.md/);
  assert.deepEqual(kindErrors('p.md', DIAGRAM, new Set()), ['p.md: ```mermaid fence, but the configuration does not enable mermaid diagrams']);
  assert.doesNotMatch(kindErrors('p.md', FIGURE, new Set(['mermaid']))[0], /draw it as/);
});

// ---------------------------------------------------------------------------------------------
// The site check
// ---------------------------------------------------------------------------------------------

/** A built site with one Mermaid page (DECLARED) or one figure page (HOOKED). */
function siteFixture(dir, config) {
  const paths = { config: join(dir, 'mkdocs.yml'), docs: join(dir, 'docs'), site: join(dir, 'site') };
  write(paths.config, config);
  write(join(paths.docs, 'index.md'), '# Home\n');
  write(join(paths.site, 'index.html'), '<html></html>');
  return { ...paths, check: () => checkSite(paths.config, paths.docs, paths.site) };
}

function figureSite(dir, config = HOOKED) {
  const fixture = siteFixture(dir, config);
  write(join(fixture.docs, 'guide.md'), `# Guide\n\n${FIGURE}`);
  for (const name of ['assets/figures/demo.svg', 'assets/figures/demo.static.svg']) write(join(fixture.site, name), SPEC_SVG);
  for (const name of ['loader.js', 'player.js']) write(join(fixture.site, 'assets/javascripts/figures', name), 'export {};\n');
  fixture.page = join(fixture.site, 'guide', 'index.html');
  write(fixture.page, fillSlots(META, '../assets/figures') + LOADER_TAG);
  return fixture;
}

test('site: a drawn Mermaid page passes; a code listing or an unbuilt page fails', () => withTempDir((dir) => {
  const fixture = siteFixture(dir, DECLARED);
  write(join(fixture.docs, 'spec.md'), `# Spec\n\n${DIAGRAM}`);
  assert.match(fixture.check().errors.join('\n'), /1 diagram\(s\) but MkDocs wrote no/);
  write(join(fixture.site, 'spec', 'index.html'), RENDERED);
  assert.deepEqual(fixture.check(), { errors: [], diagrams: 1 });
  write(join(fixture.site, 'spec', 'index.html'), LISTING);
  assert.match(fixture.check().errors[0], /1 mermaid block\(s\), 0 rendered as diagrams/);
}));

test('site: a missing fence declaration fails even when the page draws', () => withTempDir((dir) => {
  const fixture = siteFixture(dir, 'markdown_extensions:\n  - pymdownx.superfences\n');
  write(join(fixture.docs, 'spec.md'), DIAGRAM);
  write(join(fixture.site, 'spec', 'index.html'), RENDERED);
  assert.match(fixture.check().errors[0], /does not enable mermaid diagrams/);
}));

test('site: pages MkDocs does not build are skipped, and the configuration can exclude more', () => withTempDir((dir) => {
  const fixture = figureSite(dir, FIGURES_ONLY + 'exclude_docs: |\n  /preset/docs/\n');
  write(join(fixture.docs, '.drafts', 'wip.md'), DIAGRAM);
  write(join(fixture.docs, 'templates', 'page.md'), DIAGRAM);
  write(join(fixture.docs, 'preset', 'docs', 'index.md'), DIAGRAM);
  write(join(fixture.docs, 'plain.md'), '# Plain\n');
  assert.deepEqual(fixture.check(), { errors: [], diagrams: 1 });
  write(fixture.config, FIGURES_ONLY);
  const { errors } = fixture.check();
  assert.equal(errors.length, 2, errors.join('\n'));
  assert.match(errors[0], /does not enable mermaid diagrams/);
  assert.match(errors[1], /MkDocs wrote no/);
}));

test('site: an unbuilt site, a missing docs_dir or an unreadable configuration is a usage failure', () => withTempDir((dir) => {
  const fixture = siteFixture(dir, DECLARED);
  assert.throws(() => checkSite(fixture.config, join(fixture.docs, 'absent'), fixture.site), /is not a directory/);
  assert.throws(() => checkSite(join(dir, 'missing.yml'), fixture.docs, fixture.site), /cannot read/);
  unlinkSync(join(fixture.site, 'index.html'));
  assert.throws(() => fixture.check(), /holds no built site/);
}));

test('site: a rendered figure passes; one rendered as code, without the hook or without its image fails', () => withTempDir((dir) => {
  const fixture = figureSite(dir);
  assert.deepEqual(fixture.check(), { errors: [], diagrams: 1 });
  write(fixture.page, '<pre><code class="language-figure">demo</code></pre>' + LOADER_TAG);
  assert.match(fixture.check().errors[0], /figure fence\(s\) \['demo'\], but .* holds figure\.praetor-figure \[\]/);
  write(fixture.page, fillSlots(META, '../assets/figures') + LOADER_TAG);
  write(fixture.config, DECLARED);
  assert.ok(fixture.check().errors.some((e) => e.includes('does not enable figure diagrams')));
  write(fixture.config, HOOKED);
  unlinkSync(join(fixture.site, 'assets/figures/demo.static.svg'));
  const { errors } = fixture.check();
  assert.equal(errors.length, 1);
  assert.match(errors[0], /demo\.static\.svg does not resolve/);
}));

test('site: absolute image URLs, a missing loader and a loader without its player fail', () => withTempDir((dir) => {
  const fixture = figureSite(dir);
  write(fixture.page, fillSlots(META, 'https://example.org') + LOADER_TAG);
  assert.equal(fixture.check().errors.length, 2);
  write(fixture.page, fillSlots(META, '../assets/figures'));
  assert.deepEqual(fixture.check().errors, [`${join(fixture.docs, 'guide.md')}: holds figures but loads no assets/javascripts/figures/loader.js ` +
    '(the figures hook publishes it from tools/figures/player/)']);
  write(fixture.page, fillSlots(META, '../assets/figures') + LOADER_TAG);
  unlinkSync(join(fixture.site, 'assets/javascripts/figures/player.js'));
  assert.deepEqual(fixture.check().errors, [`${join(fixture.docs, 'guide.md')}: loads ../assets/javascripts/figures/loader.js, ` +
    'but no player.js sits beside it for the loader to import']);
}));

test('site: an unreleased player lock needs no loader, a released one and a local player still do', () => withTempDir((dir) => {
  const fixture = figureSite(dir);
  write(fixture.page, fillSlots(META, '../assets/figures'));
  const lock = join(dir, 'tools/figures/player.lock.json');
  write(lock, JSON.stringify({ asset: 'figures-player.tar.gz', sha256: '0'.repeat(64), release: '' }));
  assert.deepEqual(fixture.check().errors, [], 'an unreleased pin renders SVG figures by design');
  write(lock, JSON.stringify({ asset: 'figures-player.tar.gz', sha256: '0'.repeat(64), release: 'v1.2.3' }));
  assert.equal(fixture.check().errors.length, 1, 'a released pin must publish the loader');
  write(lock, JSON.stringify({ asset: 'figures-player.tar.gz', sha256: '0'.repeat(64), release: '' }));
  write(join(dir, 'tools/figures/player/loader.js'), '');
  assert.equal(fixture.check().errors.length, 1, 'a repository with its own player must load it');
  const astroDir = join(dir, 'astro');
  const astro = starlightSite(astroDir);
  write(astro.page, fillSlots(META, '/docs/assets/figures'));
  const astroLock = join(astroDir, 'tools/figures/player.lock.json');
  write(astroLock, JSON.stringify({ asset: 'figures-player.tar.gz', sha256: '0'.repeat(64), release: '' }));
  assert.deepEqual(astro.check('/docs/').errors, [], 'Starlight with an unreleased lock needs no loader');
  write(astroLock, JSON.stringify({ asset: 'figures-player.tar.gz', sha256: '0'.repeat(64), release: 'v1.2.3' }));
  assert.equal(astro.check('/docs/').errors.length, 1, 'Starlight with a released lock must load the loader');
  write(astro.page, `<head>${inlineLoader('/docs/')}</head>${fillSlots(META, '/docs/assets/figures')}`);
  assert.deepEqual(astro.check('/docs/').errors, [], 'Starlight with a released lock passes once the loader is injected');
}));

test('site: a configuration below the root finds the player lock of its repository, and a loader that a page names must be there', () => withTempDir((dir) => {
  // Planted: docs/mkdocs.yml was searched for docs/tools/figures, so the same site failed there and passed at the root.
  const site = join(dir, 'nested', 'docs');
  const fixture = figureSite(site);
  write(fixture.page, fillSlots(META, '../assets/figures'));
  const unreleased = JSON.stringify({ asset: 'figures-player.tar.gz', sha256: '0'.repeat(64), release: '' });
  assert.equal(fixture.check().errors.length, 1, 'without a lock the site must load the loader');
  write(join(dir, 'tools/figures/player.lock.json'), unreleased);
  assert.deepEqual(fixture.check().errors, [], 'the lock two folders up counts');
  write(join(site, 'tools/figures/player.lock.json'), unreleased.replace('"release":""', '"release":"v1.2.3"'));
  assert.equal(fixture.check().errors.length, 1, 'the nearest lock decides');
  unlinkSync(join(site, 'tools/figures/player.lock.json'));
  write(join(dir, 'nested', '.git'), 'gitdir: elsewhere\n');
  assert.equal(fixture.check().errors.length, 1, 'a lock past the root of the repository is none of it');
  unlinkSync(join(dir, 'nested', '.git'));
  // Planted: a loader script that leads nowhere read like none at all.
  write(fixture.page, fillSlots(META, '../assets/figures') + LOADER_TAG.replace('../assets', '../missing/assets'));
  assert.match(fixture.check().errors.join('\n'), /names \S*loader\.js, which does not resolve/);
}));

test('site: every figure image must embed the props the player mounts, the static one included', () => withTempDir((dir) => {
  const fixture = figureSite(dir);
  // The registry the player once read is gone: nothing names a figure beside the loader.
  assert.deepEqual(fixture.check(), { errors: [], diagrams: 1 });
  write(join(fixture.site, 'assets/figures/demo.static.svg'), '<svg xmlns="http://www.w3.org/2000/svg"/>');
  const { errors } = fixture.check();
  assert.equal(errors.length, 1, errors.join('\n'));
  assert.match(errors[0], /figure demo: \.\.\/assets\/figures\/demo\.static\.svg carries no <metadata id="figure-spec">; rebuild with: node tools\/figures\/build\.mjs build$/);
  // An SVG shown on several pages is read once and reported on each.
  write(join(fixture.docs, 'again.md'), FIGURE);
  write(join(fixture.site, 'again', 'index.html'), fillSlots(META, '../assets/figures') + LOADER_TAG);
  assert.equal(fixture.check().errors.length, 2);
}));

test('the embedded spec: props with a layout and edges pass; a missing, unclosed, broken or empty spec fails', () => {
  assert.equal(svgSpecError(SPEC_SVG), null);
  assert.equal(svgSpecError(readFileSync(join(ROOT, OUT_DIR, 'gating-pipeline.svg'), 'utf8')), null);
  assert.equal(svgSpecError(readFileSync(join(ROOT, OUT_DIR, 'gating-pipeline.static.svg'), 'utf8')), null);
  assert.equal(svgSpecError('<svg/>'), 'carries no <metadata id="figure-spec">');
  assert.equal(svgSpecError(SPEC_SVG.replace(']]></metadata>', '')), 'does not close its <metadata id="figure-spec">');
  assert.match(svgSpecError(SPEC_SVG.replace('{"props"', '{props')), /^embeds a figure spec that is not JSON \(/);
  for (const spec of ['null', '[]', '{}', '{"props":[]}', '{"props":{"edges":[]}}', '{"props":{"layout":{},"edges":{}}}']) {
    const svg = `<svg><metadata id="figure-spec"><![CDATA[${spec}]]></metadata></svg>`;
    assert.equal(svgSpecError(svg), 'embeds a figure spec without props.layout and props.edges', spec);
  }
  // Boundary: the smallest spec the player accepts, an empty layout with no edges.
  assert.equal(svgSpecError('<metadata id="figure-spec"><![CDATA[{"props":{"layout":{},"edges":[]}}]]></metadata>'), null);
});

test('site: an image that leaves the site through a symbolic link does not resolve', (t) => withTempDir((dir) => {
  const fixture = figureSite(dir);
  write(join(dir, 'outside.svg'), '<svg/>');
  unlinkSync(join(fixture.site, 'assets/figures/demo.svg'));
  try {
    symlinkSync(join(dir, 'outside.svg'), join(fixture.site, 'assets/figures/demo.svg'));
  } catch (error) {
    t.skip(`symbolic links need privileges this platform does not grant: ${error.code}`);
    return;
  }
  assert.match(fixture.check().errors[0], /demo\.svg does not resolve to a file under/);
}));

test('site: a Mermaid page on the figures-only site fails with the figure fence named', () => withTempDir((dir) => {
  const fixture = figureSite(dir, FIGURES_ONLY);
  assert.deepEqual(fixture.check(), { errors: [], diagrams: 1 });
  write(join(fixture.docs, 'old.md'), DIAGRAM);
  write(join(fixture.site, 'old', 'index.html'), RENDERED);
  const { errors } = fixture.check();
  assert.equal(errors.length, 1, errors.join('\n'));
  assert.match(errors[0], /draw it as a ```figure fence/);
}));

test('site: a nested figure fence needs no render', () => withTempDir((dir) => {
  const fixture = figureSite(dir);
  write(join(fixture.docs, 'guide.md'), '# Guide\n\n````markdown\n' + FIGURE + '````\n');
  write(fixture.page, '<pre><code>```figure</code></pre>');
  assert.deepEqual(fixture.check(), { errors: [], diagrams: 0 });
}));

// ---------------------------------------------------------------------------------------------
// Astro Starlight: the generator, its pages and slugs, and the site check on its build
// ---------------------------------------------------------------------------------------------

/** An Astro configuration with the figures integration, as the Starlight preset writes one. */
const ASTRO_CONFIG = "import starlight from '@astrojs/starlight';\nimport figures from './tools/figures/astro.mjs';\n" +
  'export default { integrations: [starlight(), figures()] };\n';
/** The head script astro.mjs (`loaderScript`) writes for a site built for `base`. */
const inlineLoader = (base) => `<script>import("${base}assets/javascripts/figures/loader.js").catch(() => {});</script>`;

/** A Starlight site built for base '/docs/' with one figure page, guides/tour.mdx. */
function starlightSite(dir) {
  const paths = { config: join(dir, 'astro.config.mjs'), docs: join(dir, 'src', 'content', 'docs'), site: join(dir, 'dist') };
  write(paths.config, ASTRO_CONFIG);
  write(join(paths.docs, 'index.mdx'), '---\ntitle: Home\n---\n');
  write(join(paths.site, 'index.html'), '<html></html>');
  write(join(paths.docs, 'guides', 'tour.mdx'), `---\ntitle: Tour\n---\n\n${FIGURE}`);
  for (const name of ['assets/figures/demo.svg', 'assets/figures/demo.static.svg']) write(join(paths.site, name), SPEC_SVG);
  for (const name of ['loader.js', 'player.js']) write(join(paths.site, 'assets/javascripts/figures', name), 'export {};\n');
  const page = join(paths.site, 'guides', 'tour', 'index.html');
  write(page, `<head>${inlineLoader('/docs/')}</head>${fillSlots(META, '/docs/assets/figures')}`);
  return { ...paths, page, check: (base) => checkSite(paths.config, paths.docs, paths.site, base) };
}

test('the configuration name tells the generator: astro.config.* is Astro, any other file MkDocs', () => {
  for (const name of ['astro.config.mjs', 'astro.config.ts', 'astro.config.js', 'astro.config.cjs', 'astro.config.mts', join('site', 'astro.config.mjs')]) {
    assert.equal(siteFlavor(name).generator, 'Astro', name);
  }
  for (const name of ['mkdocs.yml', join('docs', 'mkdocs.yaml'), 'astro.config.json', 'my-astro.config.mjs', 'astro.mjs']) {
    assert.equal(siteFlavor(name).generator, 'MkDocs', name);
  }
});

test('an Astro configuration enables figures when a string names the integration, and never Mermaid', () => {
  assert.deepEqual([...astroKinds(ASTRO_CONFIG)], ['figure']);
  assert.deepEqual([...astroKinds('import figures from "../../tools/figures/astro.mjs";')], ['figure']);
  assert.deepEqual([...astroKinds('const { default: figures } = await import(`figures/astro.mjs`);')], ['figure']);
  assert.deepEqual([...astroKinds("import figures from '.\\\\tools\\\\figures\\\\astro.mjs';")], ['figure']);
  assert.deepEqual([...astroKinds("import figures from './tools/figures/astro.mjs.orig';")], []);
  assert.deepEqual([...astroKinds("import figures from './tools/myfigures/astro.mjs';")], []);
  assert.deepEqual([...astroKinds('// tools/figures/astro.mjs is not imported here\n')], []);
  assert.deepEqual([...astroKinds('')], []);
});

test('Starlight pages: every docs extension, but no underscore file and no dot-path', () => withTempDir((dir) => {
  assert.deepEqual([...STARLIGHT_SUFFIXES], ['.markdown', '.mdown', '.mkdn', '.mkd', '.mdwn', '.md', '.mdx']);
  for (const name of ['index.mdx', 'a.md', 'b.markdown', 'c.mdown', 'd.mkdn', 'e.mkd', 'f.mdwn', '_partial.mdx', '.hidden.md', '.drafts/x.md', '_dir/y.md', 'notes.txt']) {
    write(join(dir, ...name.split('/')), '# x\n');
  }
  const found = starlightPages(dir).map((page) => relative(dir, page).split(sep).join('/'));
  // The docs loader's glob skips an underscore file name, not an underscore directory.
  assert.deepEqual(found, ['_dir/y.md', 'a.md', 'b.markdown', 'c.mdown', 'd.mkdn', 'e.mkd', 'f.mdwn', 'index.mdx']);
}));

test('a Starlight page maps to the directory its slug names, the front matter\'s slug first', () => {
  const docs = join('repo', 'src', 'content', 'docs');
  const site = join('repo', 'dist');
  const out = (rel, text = '') => starlightOutput(docs, site, join(docs, ...rel.split('/')), text);
  assert.equal(out('index.mdx'), join(site, 'index.html'));
  assert.equal(out('guides/index.md'), join(site, 'guides', 'index.html'));
  assert.equal(out('guides/onboarding.mdx'), join(site, 'guides', 'onboarding', 'index.html'));
  // github-slugger's rules, as Astro applies them per segment: lowercase, punctuation dropped, spaces to hyphens.
  assert.equal(out('Guides/My Page (Draft)!.md'), join(site, 'guides', 'my-page-draft', 'index.html'));
  assert.equal(out('guides/über_ß.mdx'), join(site, 'guides', 'über_ß', 'index.html'));
  assert.equal(out('a.md', '---\ntitle: A\nslug: custom/path\n---\n'), join(site, 'custom', 'path', 'index.html'));
  assert.equal(out('a.md', "---\nslug: 'quoted' # a comment\n---\n"), join(site, 'quoted', 'index.html'));
  assert.equal(out('a.md', '---\nslug: index\n---\n'), join(site, 'index.html'));
  // A slug line outside the front matter is page text.
  assert.equal(out('b.md', '# B\nslug: nope\n'), join(site, 'b', 'index.html'));
  assert.equal(out('b.md', '---\ntitle: B\n---\nslug: nope\n'), join(site, 'b', 'index.html'));
  assert.equal(frontmatterSlug(''), null);
  assert.equal(frontmatterSlug('---\nslug: ""\n---\n'), '');
});

test('the page scanner reads the modules inline scripts import as scripts, and nothing else in them', () => {
  const html = '<script>import("/a/loader.js").catch(() => {}); import(\'./b.js\');</script>' +
    '<script type="application/ld+json">{"x": "import(\\"c.js\\")"}</script><script src="d.js"></script>' +
    '<script>const e = "import(e.js)";</script><script src="f.js"/><script>import("g.js")';
  assert.deepEqual(scanPage(html).scripts, ['/a/loader.js', './b.js', 'd.js', 'f.js', 'g.js']);
  // The import inside a figure caption is text, not a script.
  assert.deepEqual(scanPage('<p>import("/x/loader.js")</p>').scripts, []);
});

test('site: a Starlight build passes under the base path it was built for; the wrong one fails', () => withTempDir((dir) => {
  const fixture = starlightSite(dir);
  assert.deepEqual(fixture.check('/docs/'), { errors: [], diagrams: 1 });
  assert.deepEqual(fixture.check('docs'), { errors: [], diagrams: 1 });
  // Built for /docs/, checked for the root: neither image nor the loader resolves.
  const errors = fixture.check().errors;
  assert.equal(errors.length, 3, errors.join('\n'));
  assert.match(errors[0], /figure demo: \/docs\/assets\/figures\/demo\.static\.svg does not resolve to a file under/);
  assert.match(errors[1], /figure demo: \/docs\/assets\/figures\/demo\.svg does not resolve/);
  assert.match(errors[2], /loads no assets\/javascripts\/figures\/loader\.js \(tools\/figures\/astro\.mjs publishes it from tools\/figures\/player\/\)$/);
  // A root-absolute URL outside the base path never resolves, even to a file that exists.
  write(join(fixture.site, 'elsewhere', 'demo.svg'), SPEC_SVG);
  write(fixture.page, inlineLoader('/docs/') + fillSlots(META, '/elsewhere'));
  assert.equal(fixture.check('/docs/').errors.length, 2);
}));

test('site: a Starlight page loads the loader by a script source too; without the integration it is not enabled', () => withTempDir((dir) => {
  const fixture = starlightSite(dir);
  write(fixture.page, `<script type="module" src="/docs/assets/javascripts/figures/loader.js"></script>${fillSlots(META, '/docs/assets/figures')}`);
  assert.deepEqual(fixture.check('/docs/'), { errors: [], diagrams: 1 });
  // A page Astro did not write, found by its slug.
  write(join(fixture.docs, 'guides', 'Next Steps.md'), FIGURE);
  assert.match(fixture.check('/docs/').errors[0], /1 diagram\(s\) but Astro wrote no .*next-steps.index\.html$/);
  write(join(fixture.site, 'guides', 'next-steps', 'index.html'), inlineLoader('/docs/') + fillSlots(META, '/docs/assets/figures'));
  assert.deepEqual(fixture.check('/docs/'), { errors: [], diagrams: 2 });
  write(fixture.config, "import starlight from '@astrojs/starlight';\n");
  assert.ok(fixture.check('/docs/').errors.every((error) => error.includes('does not enable figure diagrams')));
}));

test('site: a Mermaid fence on a Starlight site is told to become a figure; an underscore page is skipped', () => withTempDir((dir) => {
  const fixture = starlightSite(dir);
  write(join(fixture.docs, '_draft.mdx'), DIAGRAM);
  assert.deepEqual(fixture.check('/docs/'), { errors: [], diagrams: 1 });
  write(join(fixture.docs, 'old.md'), DIAGRAM);
  write(join(fixture.site, 'old', 'index.html'), RENDERED);
  const { errors } = fixture.check('/docs/');
  assert.equal(errors.length, 1, errors.join('\n'));
  assert.match(errors[0], /does not enable mermaid diagrams; draw it as a ```figure fence/);
}));

test('site: an MkDocs configuration takes no base path; an unbuilt Astro site names astro build', () => withTempDir((dir) => {
  const fixture = figureSite(dir);
  assert.throws(() => checkSite(fixture.config, fixture.docs, fixture.site, '/'), /a base path applies to an Astro site; .* is an MkDocs configuration/);
  const astro = starlightSite(join(dir, 'astro'));
  unlinkSync(join(astro.site, 'index.html'));
  assert.throws(() => astro.check('/docs/'), /holds no built site \(no index\.html\); run astro build first/);
}));

test('the site command passes --base to an Astro check and refuses it for MkDocs', () => withTempDir(async (dir) => {
  const astro = starlightSite(join(dir, 'astro'));
  const mkdocs = figureSite(join(dir, 'mkdocs'));
  const run = (config, docs, site, ...rest) => capture(() => main(['site', '--config', config, '--docs', docs, '--site', site, ...rest]));
  const passed = await run(astro.config, astro.docs, astro.site, '--base', '/docs/');
  assert.equal(passed.result, 0, passed.output);
  assert.match(passed.output, /1 diagram\(s\) under .* render\./);
  assert.equal((await run(astro.config, astro.docs, astro.site)).result, 1);
  const refused = await run(mkdocs.config, mkdocs.docs, mkdocs.site, '--base', '/');
  assert.equal(refused.result, 2);
  assert.match(refused.output, /a base path applies to an Astro site/);
}));

test('sources: the pages of a Starlight docs collection, .mdx included, name only known figures', () => withTempDir((root) => {
  write(join(root, 'astro.config.mjs'), ASTRO_CONFIG);
  write(join(root, 'src', 'content', 'docs', 'guides', 'tour.mdx'), `---\ntitle: Tour\n---\n\n\`\`\`figure\nmissing\n\`\`\`\n`);
  write(join(root, 'src', 'content', 'docs', '_partial.mdx'), '```figure\nalso-missing\n```\n');
  write(join(root, 'src', 'content', 'docs', 'old.md'), DIAGRAM);
  const errors = sources(root, join('src', 'content', 'docs'), 'astro.config.mjs', 'README.md');
  assert.deepEqual(errors, [
    `${join('src', 'content', 'docs', 'guides', 'tour.mdx')}: \`\`\`figure fence names 'missing', which has no spec and JSON`,
    `${join('src', 'content', 'docs', 'old.md')}: \`\`\`mermaid fence, but the configuration does not enable mermaid diagrams; ` +
      'draw it as a ```figure fence naming a spec under docs/figures/ (docs/guides/figures.md)',
  ]);
}));

// Positive: each generator's configuration at the root is found under the names it loads, in its
// own order, and its site reads the generator's default pages directory; both are found together.
test('sourceSites: an mkdocs.yml reads docs/, an astro.config.* reads src/content/docs, both are read', () => withTempDir((root) => {
  write(join(root, 'mkdocs.yaml'), HOOKED);
  assert.deepEqual(sourceSites(root), [{ config: 'mkdocs.yaml', docs: 'docs' }]);
  write(join(root, 'mkdocs.yml'), HOOKED);
  write(join(root, 'astro.config.ts'), ASTRO_CONFIG);
  assert.deepEqual(siteConfigs(root), ['mkdocs.yml', 'astro.config.ts']);
  write(join(root, 'astro.config.mjs'), ASTRO_CONFIG);
  assert.deepEqual(sourceSites(root), [{ config: 'mkdocs.yml', docs: 'docs' }, { config: 'astro.config.mjs', docs: 'src/content/docs' }]);
  // A named configuration is the one site, with its generator's pages unless --docs names others.
  assert.deepEqual(sourceSites(root, undefined, 'astro.config.ts'), [{ config: 'astro.config.ts', docs: 'src/content/docs' }]);
  assert.deepEqual(sourceSites(root, 'pages', 'mkdocs.yml'), [{ config: 'mkdocs.yml', docs: 'pages' }]);
}));

// Negative: --docs without --config names one pages directory for two configurations, which is a
// usage failure; a directory named like a configuration is not one.
test('sourceSites: --docs alone is refused when the root holds two site configurations', () => withTempDir((root) => {
  mkdirSync(join(root, 'astro.config.mjs'));
  assert.deepEqual(siteConfigs(root), []);
  write(join(root, 'mkdocs.yml'), HOOKED);
  write(join(root, 'astro.config.js'), ASTRO_CONFIG);
  assert.throws(() => sourceSites(root, 'site-pages'), (error) => error instanceof CheckError &&
    /--docs site-pages names one pages directory, but the repository root holds mkdocs\.yml and astro\.config\.js; name the configuration/.test(error.message));
  assert.throws(() => sources(root, 'site-pages'), CheckError);
}));

// Boundary: a root without a configuration keeps MkDocs' defaults, and --docs alone applies to the
// one configuration found.
test('sourceSites: no configuration keeps the MkDocs defaults; --docs alone names the one site\'s pages', () => withTempDir((root) => {
  assert.deepEqual(sourceSites(root), [{ config: 'mkdocs.yml', docs: 'docs' }]);
  assert.deepEqual(sourceSites(root, 'pages'), [{ config: 'mkdocs.yml', docs: 'pages' }]);
  write(join(root, 'astro.config.cjs'), ASTRO_CONFIG);
  assert.deepEqual(sourceSites(root, 'pages'), [{ config: 'astro.config.cjs', docs: 'pages' }]);
}));

// The managed docs-figures target and the documentation workflow run `sources` with no option, so
// in a Starlight repository it must read the docs collection: an unknown slug on an .mdx page fails
// it, a known one passes, and an MkDocs site beside it is read too.
test('sources: without --config, the pages of an astro.config.* at the root are read', () => withTempDir((root) => {
  const repo = figureRepo(root);
  unlinkSync(join(root, 'mkdocs.yml'));
  write(join(root, 'astro.config.mjs'), ASTRO_CONFIG);
  write(join(root, 'src', 'content', 'docs', 'guides', 'tour.mdx'), `---\ntitle: Tour\n---\n\n${FIGURE}`);
  assert.deepEqual(repo.sources(), []);
  write(join(root, 'src', 'content', 'docs', 'guides', 'more.mdx'), '```figure\nnope\n```\n');
  const unknown = `${join('src', 'content', 'docs', 'guides', 'more.mdx')}: \`\`\`figure fence names 'nope', which has no spec and JSON`;
  assert.deepEqual(repo.sources(), [unknown]);
  write(join(root, 'mkdocs.yml'), HOOKED);
  write(join(root, 'docs', 'page.md'), '```figure\nalso-nope\n```\n');
  assert.deepEqual(repo.sources(), [`${join('docs', 'page.md')}: \`\`\`figure fence names 'also-nope', which has no spec and JSON`, unknown]);
}));

// First run: a fence naming a spec that has not been rendered yet names the command that renders
// it; a slug without a spec keeps its finding.
test('sources: a fence naming an unrendered spec names the render command', () => withTempDir((root) => {
  const repo = figureRepo(root);
  write(join(root, 'docs/figures/fresh.ts'), 'export default {};\n');
  write(join(root, 'docs/page.md'), '```figure\nfresh\n```\n');
  assert.deepEqual(repo.sources(), [
    `docs/figures/fresh.ts has no ${OUT_DIR}/fresh.json; rebuild with: node tools/figures/build.mjs build`,
    `${join('docs', 'page.md')}: \`\`\`figure fence names 'fresh', whose spec docs/figures/fresh.ts has not been rendered; ` +
      'render it with: node tools/figures/build.mjs build',
  ]);
}));

// ---------------------------------------------------------------------------------------------
// Slots, expansion and portable blocks
// ---------------------------------------------------------------------------------------------

test('the slots fill as the markup fixture records, with and without a link', () => {
  assert.equal(markup(MARKUP.meta), MARKUP.html);
  for (const { base, link, html } of MARKUP.cases) assert.equal(fillSlots(META, base, link), html, `${base} ${link}`);
});

test('the slots fill in one pass: a value that looks like a slot stays literal', () => {
  const block = fillSlots(META, '{{link}}', '{{base}}&x');
  assert.ok(block.includes('srcset="{{link}}/demo.static.svg"'));
  // The link is escaped by core.mjs's escaper, which also breaks a brace pair; a browser reads it the same.
  assert.ok(block.includes('<a href="&#123;{base}}&amp;x">'), block);
  assert.equal(fillSlots({ html: '<p>plain</p>' }, 'b', 'l'), '<p>plain</p>');
  for (const html of [undefined, '', 42, ['<figure>']]) {
    assert.throws(() => fillSlots({ ...META, html }, '.'), /records no html; rebuild with: node tools\/figures\/build\.mjs build/);
  }
});

test('expand replaces top-level fences only, keeps line separators and reports what it cannot render', () => withTempDir((dir) => {
  write(join(dir, 'demo.json'), JSON.stringify(META));
  const { text, errors } = expand('# Page\n\n' + FIGURE + '\n````markdown\n' + FIGURE + '````\n', '..', dir);
  assert.deepEqual(errors, []);
  assert.equal(text.split('<figure class="praetor-figure"').length - 1, 1);
  assert.ok(text.includes('````markdown\n```figure\ndemo\n```\n````'));
  assert.ok(expand('- item\n\n    ' + FIGURE.replaceAll('\n', '\n    '), '.', dir).text.includes('\n    <picture>'));
  for (const separator of ['\f', ' ', '\x85']) {
    const out = expand(`intro${separator}line\n\n${FIGURE}after\n`, '..', dir).text;
    assert.ok(out.startsWith(`intro${separator}line\n\n<figure`), JSON.stringify(out.slice(0, 40)));
    assert.ok(out.endsWith('</details>\nafter\n'));
  }
  const bad = '```figure\nmissing\n```\n```figure\nBad Slug\n```\n';
  const failed = expand(bad, '.', dir);
  assert.equal(failed.text, bad);
  assert.equal(failed.errors.length, 2);
  assert.match(failed.errors[0], /figure 'missing' has no/);
  assert.match(failed.errors[1], /not lowercase kebab-case/);
}));

test('portable: a wiki page gets absolute images and a link; one unknown figure writes nothing', () => withTempDir((root) => {
  write(join(root, OUT_DIR, 'demo.json'), JSON.stringify(META));
  const page = join(root, 'clone', 'Home.md');
  write(page, '# Home\n\n' + FIGURE);
  assert.deepEqual(portable([page], 'https://example.org/praetor/', root), []);
  const text = readFileSync(page, 'utf8');
  assert.ok(text.includes('<img src="https://example.org/praetor/assets/figures/demo.svg"'));
  assert.ok(text.includes('href="https://example.org/praetor/wiki/Home/#fig-demo"'));
  assert.ok(!text.includes('```figure'));
  const [good, bad] = [join(root, 'Good.md'), join(root, 'Bad.md')];
  write(good, FIGURE);
  write(bad, '```figure\nnope\n```\n');
  assert.equal(portable([good, bad], 'https://example.org/', root).length, 1);
  assert.equal(readFileSync(good, 'utf8'), FIGURE);
  write(good, '# Plain\n');
  assert.deepEqual(portable([good], 'https://example.org/', root), []);
  assert.equal(readFileSync(good, 'utf8'), '# Plain\n');
}));

test('portable: --write refreshes marker blocks with a path relative to the file; a CRLF file comes back LF', () => withTempDir((root) => {
  write(join(root, OUT_DIR, 'demo.json'), JSON.stringify(META));
  const nested = join(root, 'docs', 'guide.md');
  write(nested, '<!-- figure:demo -->\r\nold\r\n<!-- /figure -->\r\n');
  assert.deepEqual(portable([nested], null, root), []);
  const text = readFileSync(nested, 'utf8');
  assert.ok(text.includes('<img src="../docs/assets/figures/demo.svg"'), text);
  assert.ok(!text.includes('\r'));
  // Boundary: a file outside the repository has no repository-relative path, so nothing is written.
  withTempDir((other) => {
    const outside = join(other, 'Outside.md');
    write(outside, '<!-- figure:demo -->\nold\n<!-- /figure -->\n');
    assert.throws(() => portable([outside], null, root), /is outside the repository root/);
    assert.equal(readFileSync(outside, 'utf8'), '<!-- figure:demo -->\nold\n<!-- /figure -->\n');
  });
}));

test('refreshMarkers leaves an unknown figure and reports it', () => withTempDir((dir) => {
  const source = '<!-- figure:nope -->\nx\n<!-- /figure -->\n';
  const { text, errors } = refreshMarkers(source, '.', dir);
  assert.equal(text, source);
  assert.match(errors[0], /figure 'nope' has no/);
}));

test('quoted writes strings as Python repr does', () => {
  assert.equal(quoted('demo'), "'demo'");
  assert.equal(quoted("it's"), '"it\'s"');
  assert.equal(quoted('a\\b'), "'a\\\\b'");
  assert.equal(quoted(undefined), 'None');
});

test('filesDigest hashes a sha256sum manifest of the files in order; the engine hash is its ENGINE_FILES case', () => withTempDir((dir) => {
  write(join(dir, 'a.json'), 'a');
  write(join(dir, 'sub', 'b.json'), 'b');
  const manifest = `${sha256('a')}  a.json\n${sha256('b')}  sub/b.json\n`;
  assert.equal(filesDigest(dir, ['a.json', 'sub/b.json']), sha256(manifest));
  assert.equal(engineHash(), filesDigest(ROOT, ENGINE_FILES));
  // The order and the names count, not only the bytes.
  assert.notEqual(filesDigest(dir, ['sub/b.json', 'a.json']), filesDigest(dir, ['a.json', 'sub/b.json']));
  write(join(dir, 'c.json'), 'a');
  assert.notEqual(filesDigest(dir, ['c.json']), filesDigest(dir, ['a.json']));
  // Boundary: no files hash an empty manifest.
  assert.equal(filesDigest(dir, []), sha256(''));
  // Negative: a missing file is an error that names it.
  assert.throws(() => filesDigest(dir, ['absent.json']), (error) => error.code === 'ENOENT' && error.message.includes('absent.json'));
}));

// ---------------------------------------------------------------------------------------------
// The source check
// ---------------------------------------------------------------------------------------------

/** A throwaway repository with one consistent figure, bound the way build.mjs binds one. */
function figureRepo(root) {
  for (const rel of ENGINE_FILES) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    cpSync(join(ROOT, rel), join(root, rel));
  }
  write(join(root, 'src/app.go'), 'package app\n\nfunc Serve() {}\n');
  write(join(root, 'docs/figures/demo.ts'), 'export default {};\n');
  write(join(root, OUT_DIR, 'demo.svg'), '<svg>animated</svg>\n');
  write(join(root, OUT_DIR, 'demo.static.svg'), '<svg>still</svg>\n');
  write(join(root, 'docs/index.md'), '# Home\n');
  write(join(root, 'mkdocs.yml'), HOOKED);
  const repo = { root, meta: { ...META } };
  repo.rebind = () => {
    const hash = (rel) => sha256(readFileSync(join(root, rel)));
    Object.assign(repo.meta, {
      spec_sha256: hash('docs/figures/demo.ts'), svg_sha256: hash(`${OUT_DIR}/demo.svg`), static_sha256: hash(`${OUT_DIR}/demo.static.svg`),
      engine: { commit: 'c', sha256: engineHash(root) },
    });
    write(join(root, OUT_DIR, 'demo.json'), JSON.stringify(repo.meta));
  };
  repo.sources = () => sources(root);
  repo.rebind();
  return repo;
}

test('sources: a consistent figure passes', () => withTempDir((dir) => {
  assert.deepEqual(figureRepo(dir).sources(), []);
}));

test('sources: an edited spec, a hand-edited SVG, an engine change or a missing SVG is stale', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  write(join(dir, 'docs/figures/demo.ts'), 'export default { changed: true };\n');
  assert.deepEqual(repo.sources(), [`${OUT_DIR}/demo.json is stale: the spec docs/figures/demo.ts changed; rebuild with: node tools/figures/build.mjs build`]);
  repo.rebind();
  write(join(dir, OUT_DIR, 'demo.svg'), '<svg>edited</svg>\n');
  assert.match(repo.sources()[0], /the SVG docs\/assets\/figures\/demo\.svg changed/);
  repo.rebind();
  write(join(dir, ENGINE_FILES[0]), `${readFileSync(join(dir, ENGINE_FILES[0]), 'utf8')}// local patch\n`);
  assert.match(repo.sources()[0], /the figure engine changed/);
  repo.rebind();
  unlinkSync(join(dir, OUT_DIR, 'demo.static.svg'));
  assert.match(repo.sources()[0], /docs\/assets\/figures\/demo\.static\.svg is missing/);
}));

test('sources: an orphan JSON and a spec without JSON are reported', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  write(join(dir, OUT_DIR, 'gone.json'), '{}');
  write(join(dir, 'docs/figures/new-one.ts'), 'export default {};\n');
  const errors = repo.sources();
  assert.match(errors[0], /docs\/figures\/new-one\.ts has no docs\/assets\/figures\/new-one\.json/);
  assert.match(errors[1], /docs\/assets\/figures\/gone\.json has no spec docs\/figures\/gone\.ts/);
}));

test('sources: a fence naming an unknown figure, or of a disabled kind, is reported', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  write(join(dir, 'docs/page.md'), '```figure\nnope\n```\n' + FIGURE);
  assert.deepEqual(repo.sources(), [`${join('docs', 'page.md')}: \`\`\`figure fence names 'nope', which has no spec and JSON`]);
  write(join(dir, 'mkdocs.yml'), DECLARED);
  write(join(dir, 'docs/page.md'), FIGURE);
  assert.match(repo.sources()[0], /does not enable figure diagrams/);
  // Without a configuration every kind is accepted.
  unlinkSync(join(dir, 'mkdocs.yml'));
  write(join(dir, 'docs/page.md'), FIGURE + DIAGRAM);
  assert.deepEqual(repo.sources(), []);
}));

test('sources: Mermaid fails on a figures-only site unless the page is excluded', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  write(join(dir, 'mkdocs.yml'), FIGURES_ONLY);
  write(join(dir, 'docs/presets/demo/docs/index.md'), DIAGRAM);
  const errors = repo.sources();
  assert.equal(errors.length, 1);
  assert.match(errors[0], /draw it as a ```figure fence/);
  write(join(dir, 'mkdocs.yml'), `${FIGURES_ONLY}exclude_docs: |\n  /presets/demo/docs/\n`);
  assert.deepEqual(repo.sources(), []);
}));

test('sizes: positive whole numbers pass; missing, zero, text, boolean or fractional sizes fail', () => {
  assert.deepEqual(sizeErrors('demo', META), []);
  assert.deepEqual(sizeErrors('demo', { ...META, width: 1, height: 1, static_width: 1, static_height: 1 }), []);
  for (const change of [{ static_width: undefined }, { static_height: 0 }, { width: 'wide' }, { height: true }, { width: 600.4 }, { static_height: -1 }]) {
    const errors = sizeErrors('demo', { ...META, ...change });
    assert.equal(errors.length, 1, JSON.stringify(change));
    assert.match(errors[0], /records no positive whole-number (static_)?width and (static_)?height; rebuild with/);
  }
});

test('sources: a JSON with a fractional or missing size is reported once', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  delete repo.meta.static_height;
  repo.rebind();
  assert.deepEqual(repo.sources(), [`${OUT_DIR}/demo.json: figure 'demo': its JSON records no positive whole-number static_width and static_height; rebuild with: node tools/figures/build.mjs build`]);
  repo.meta.static_height = 180;
  repo.meta.width = 600.4;
  repo.rebind();
  assert.equal(repo.sources().length, 1);
}));

test('the html must be the markup core.mjs renders from the JSON', () => {
  assert.deepEqual(htmlErrors('demo', META), []);
  const edited = { ...META, html: META.html.replace('Text description', 'Description') };
  assert.match(htmlErrors('demo', edited)[0], /demo\.json is stale: its html is not the markup tools\/figures\/core\.mjs renders from it/);
  // The html follows the rest of the JSON: a title edited alone no longer matches it.
  assert.equal(htmlErrors('demo', { ...META, title: 'Other' }).length, 1);
  // Boundary: a JSON whose text is not a list cannot be rendered, so its html cannot match.
  assert.equal(htmlErrors('demo', { ...META, text: 'one line' }).length, 1);
});

test('sources: a hand-edited html is stale', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  repo.meta.html = repo.meta.html.replace('<figcaption>', '<figcaption class="x">');
  repo.rebind();
  assert.match(repo.sources()[0], /its html is not the markup/);
}));

test('sources: evidence must name a file inside the repository that still holds the symbol', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  repo.meta.evidence = ['src/app.go:Serve', 'src/app.go:Handle', 'src/gone.go:X', '../outside.go:Y', 'src/app.go'];
  repo.rebind();
  const errors = repo.sources();
  assert.equal(errors.length, 4);
  assert.match(errors[0], /Handle no longer occurs in src\/app\.go/);
  assert.match(errors[1], /'src\/gone\.go:X' names no file/);
  assert.match(errors[2], /'\.\.\/outside\.go:Y' names no file/);
  assert.match(errors[3], /'src\/app\.go' names no file/);
}));

test('sources: the README block must match the renderer; portable --write refreshes it', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  const readme = join(dir, 'README.md');
  write(readme, '# Project\n\n<!-- figure:demo -->\nstale\n<!-- /figure -->\n');
  assert.deepEqual(repo.sources(), ['README.md: a portable figure block differs from the renderer; refresh it with: node tools/figures/build.mjs portable --write README.md']);
  assert.deepEqual(portable([readme], null, dir), []);
  assert.ok(readFileSync(readme, 'utf8').includes('<img src="docs/assets/figures/demo.svg"'));
  assert.deepEqual(repo.sources(), []);
  write(readme, '<!-- figure:nope -->\nx\n<!-- /figure -->\n');
  assert.match(repo.sources()[0], /^README\.md: figure 'nope' has no/);
}));

test('sources: an unreadable JSON is a usage failure, not a pass', () => withTempDir((dir) => {
  figureRepo(dir);
  write(join(dir, OUT_DIR, 'demo.json'), '[]');
  assert.throws(() => sources(dir), /does not hold a JSON object/);
  write(join(dir, OUT_DIR, 'demo.json'), '{');
  assert.throws(() => sources(dir), /cannot parse/);
}));

test('readBoundedBytes returns exact bytes at limit, refuses limit + 1 and refuses a missing file', () => withTempDir((dir) => {
  const exactPath = join(dir, 'exact.txt');
  const content = 'hello world';
  write(exactPath, content);
  const limit = Buffer.byteLength(content);

  const exactBytes = readBoundedBytes(exactPath, limit);
  assert.equal(exactBytes.toString('utf8'), content);
  assert.equal(exactBytes.length, limit);

  assert.throws(
    () => readBoundedBytes(exactPath, limit - 1),
    (err) => err instanceof CheckError && err.message.includes(`exceeds ${limit - 1} bytes`),
  );

  const chunked = join(dir, 'chunked.txt');
  const many = 'x'.repeat(200 * 1024);
  write(chunked, many);
  assert.equal(readBoundedBytes(chunked, many.length).length, many.length, 'a file spanning several read chunks is read whole');
  assert.throws(() => readBoundedBytes(chunked, many.length - 1), /exceeds/);

  assert.throws(
    () => readBoundedBytes(join(dir, 'missing.txt'), limit),
    (err) => err instanceof CheckError && err.message.includes('cannot read'),
  );
}));

test('readBoundedBytes refuses a FIFO without blocking', { timeout: 5000 }, (t) => withTempDir((dir) => {
  if (process.platform === 'win32') {
    t.skip('Windows has no kernel FIFO: the Git Bash mkfifo writes a file that Node reads as a regular file');
    return;
  }
  const fifo = join(dir, 'lock.fifo');
  const made = spawnSync('mkfifo', [fifo], { timeout: 2000 });
  if (made.error?.code === 'ENOENT') {
    t.skip('mkfifo is unavailable on this platform');
    return;
  }
  assert.equal(made.status, 0, made.stderr?.toString());
  const moduleUrl = pathToFileURL(join(ROOT, 'tools/figures/checks.mjs')).href;
  const script = `import { CheckError, readBoundedBytes, readBoundedBytesAsync } from ${JSON.stringify(moduleUrl)};
    for (const reader of [readBoundedBytes, readBoundedBytesAsync]) {
      try { await reader(process.argv[1], 64); process.exitCode = 1; }
      catch (error) {
        if (!(error instanceof CheckError) || !error.message.includes(process.argv[1]) ||
            !error.message.includes('not a regular file')) process.exitCode = 1;
      }
    }`;
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', script, fifo], { timeout: 2000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr?.toString());
}));

test('async bounded reads accept exact and empty limits and refuse excess, missing and non-regular files', () => withTempDir(async (dir) => {
  const file = join(dir, 'bytes');
  write(file, 'x'.repeat(200 * 1024));
  assert.equal((await readBoundedBytesAsync(file, 200 * 1024)).length, 200 * 1024);
  await assert.rejects(readBoundedBytesAsync(file, 200 * 1024 - 1), /exceeds/);
  await assert.rejects(readBoundedBytesAsync(join(dir, 'missing'), 64), /cannot read/);
  await assert.rejects(readBoundedBytesAsync(dir, 64), CheckError);
  write(file, '');
  assert.equal((await readBoundedBytesAsync(file, 0)).length, 0);
  write(file, 'x');
  await assert.rejects(readBoundedBytesAsync(file, 0), /exceeds 0 bytes/);
}));

test('async bounded reads cap a regular file growing after descriptor stat at limit + 1 bytes', (t) => withTempDir(async (dir) => {
  const file = join(dir, 'growing');
  write(file, '{}');
  const open = fsPromises.open.bind(fsPromises);
  let bytesRead = 0;
  const opened = t.mock.method(fsPromises, 'open', async (...args) => {
    const handle = await open(...args);
    const stat = handle.stat.bind(handle);
    const create = handle.createReadStream.bind(handle);
    t.mock.method(handle, 'stat', async () => {
      const before = await stat();
      appendFileSync(file, ' '.repeat(1024 * 1024));
      return before;
    });
    t.mock.method(handle, 'createReadStream', (options) => {
      const stream = create(options);
      stream.on('data', (chunk) => { bytesRead += chunk.length; });
      return stream;
    });
    return handle;
  });
  await assert.rejects(readBoundedBytesAsync(file, 64), /exceeds 64 bytes/);
  assert.equal(opened.mock.callCount(), 1);
  assert.equal(bytesRead, 65);
}));

test('async bounded reads reject a stalled open and close its late descriptor without reading', { timeout: 5000 }, (t) => withTempDir(async (dir) => {
  const file = join(dir, 'late');
  write(file, '{}');
  // nosemgrep: javascript_pathtraversal_rule-non-literal-fs-filename -- the fixture path is inside the test's own temporary directory
  const handle = await fsPromises.open(file, 'r');
  const stat = t.mock.method(handle, 'stat');
  const close = handle.close.bind(handle);
  let closed;
  const didClose = new Promise((resolve) => { closed = resolve; });
  t.mock.method(handle, 'close', async () => { await close(); closed(); });
  let release;
  t.mock.method(fsPromises, 'open', () => new Promise((resolve) => { release = resolve; }));
  try {
    await assert.rejects(readBoundedBytesAsync(file, 64, 20), (error) => error.cause?.name === 'TimeoutError');
    release(handle);
    await withTimeout(didClose, 1000, 'closing the late descriptor');
    assert.equal(stat.mock.callCount(), 0);
    assert.equal(handle.fd, -1);
  } finally {
    await close();
  }
}));

test('withTimeout keeps success and operation failures and rejects pending work with a named deadline', async () => {
  assert.equal(await withTimeout(Promise.resolve(42), 1000, 'fast'), 42);
  const failure = new Error('operation failed');
  await assert.rejects(withTimeout(Promise.reject(failure), 1000, 'failed'), (error) => error === failure);
  let cancelled;
  await assert.rejects(withTimeout(new Promise(() => {}), 10, 'stalled', (error) => { cancelled = error; }),
    (error) => error.name === 'TimeoutError' && /stalled.*10 ms/.test(error.message));
  assert.equal(cancelled.name, 'TimeoutError');
});

for (const stage of ['stat', 'close']) {
  test(`async bounded reads enforce the deadline during descriptor ${stage}`, { timeout: 5000 }, (t) => withTempDir(async (dir) => {
    const file = join(dir, 'stalled');
    let release;
    const handle = {
      stat: async () => ({ isFile: () => true }),
      createReadStream: t.mock.fn(() => Readable.from(['{}'])),
      close: t.mock.fn(async () => {}),
    };
    t.mock.method(handle, stage, () => new Promise((resolve) => { release = resolve; }));
    t.mock.method(fsPromises, 'open', async () => handle);
    await assert.rejects(readBoundedBytesAsync(file, 64, 20), (error) => error.cause?.name === 'TimeoutError');
    release({ isFile: () => true });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(handle.createReadStream.mock.callCount(), stage === 'stat' ? 0 : 1);
    assert.equal(handle.close.mock.callCount(), 1);
  }));
}

test('sources: editing the wrapper or the checks keeps the figures current', () => withTempDir((dir) => {
  const repo = figureRepo(dir);
  write(join(dir, 'tools/figures/build.mjs'), '// an edited wrapper\n');
  write(join(dir, 'tools/figures/checks.mjs'), '// edited checks\n');
  assert.deepEqual(repo.sources(), []);
}));

test('sources: the repository itself is consistent', () => {
  assert.deepEqual(sources(ROOT), []);
});

// ---------------------------------------------------------------------------------------------
// The command line
// ---------------------------------------------------------------------------------------------

test('the check commands exit 0 on a pass, 1 on findings and 2 on misuse or an unreadable input', () => withTempDir(async (dir) => {
  const repo = figureRepo(dir);
  let run = await capture(() => main(['sources', '--root', dir]));
  assert.equal(run.result, 0, run.output);
  assert.match(run.output, /figure sources, hashes, markup and evidence are consistent/);
  write(join(dir, 'docs/figures/demo.ts'), '// changed\n');
  run = await capture(() => main(['sources', '--root', dir]));
  assert.equal(run.result, 1);
  assert.match(run.output, /^figures: docs\/assets\/figures\/demo\.json is stale: the spec/m);
  repo.rebind();
  write(join(dir, 'mkdocs.yml'), 'exclude_docs: |\n  **/x/\n');
  run = await capture(() => main(['sources', '--root', dir]));
  assert.equal(run.result, 2);
  assert.match(run.output, /uses gitignore syntax this check does not implement/);
  for (const argv of [['sources', 'extra'], ['sources', '--bogus'], ['site', '--config', 'mkdocs.yml'], ['portable', 'README.md'],
    ['portable', '--write', '--wiki', 'README.md'], ['portable', '--write'], ['portable', '--base']]) {
    run = await capture(() => main(argv, dir));
    assert.equal(run.result, 2, argv.join(' '));
    assert.match(run.output, /usage: node build\.mjs build\|check/);
  }
}));

test('site and portable run from the command line', () => withTempDir(async (dir) => {
  const fixture = figureSite(dir);
  let run = await capture(() => main(['site', '--config', fixture.config, '--docs', fixture.docs, '--site', fixture.site]));
  assert.equal(run.result, 0, run.output);
  assert.match(run.output, /1 diagram\(s\) under .* render\./);
  write(join(dir, OUT_DIR, 'demo.json'), JSON.stringify(META));
  write(join(dir, 'mkdocs.yml'), "site_url: 'https://example.org/p/'\n");
  const page = join(dir, 'Home.md');
  write(page, FIGURE);
  run = await capture(() => main(['portable', '--wiki', '--root', dir, page]));
  assert.equal(run.result, 0, run.output);
  assert.ok(readFileSync(page, 'utf8').includes('href="https://example.org/p/wiki/Home/#fig-demo"'));
  write(page, '```figure\nnope\n```\n');
  run = await capture(() => main(['portable', '--base', 'https://example.org/', '--root', dir, page]));
  assert.equal(run.result, 1);
  assert.match(run.output, /figure 'nope' has no/);
}));
