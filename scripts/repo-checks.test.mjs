// Proofs of scripts/repo-checks.mjs and scripts/ci.sh in five classes (node --test).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { CLAIMS, NAMES, PEOPLE_DOCS, PLACEHOLDER, ROOT, TYPOGRAPHY, anchorOf, brokenLinks, ciSteps, findings, headings, repoFiles, uncheckedDownloads, unpinnedActions, workflowSteps } from './repo-checks.mjs';

const ci = (...args) => spawnSync('bash', [join(ROOT, 'scripts', 'ci.sh'), ...args], { encoding: 'utf8' });
const WORKFLOW = readFileSync(join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');

test('PASSING: the repository as it is holds: every link leads somewhere, no product name, no em dash or emoji, the CI runs every step', () => {
    assert.deepEqual(findings(), []);
    assert.ok(repoFiles().includes('docs/GUIDE.md') && repoFiles().includes('SECURITY.md') && repoFiles().includes('CONTRIBUTING.md'));
});

test('BREAKING: a link to nothing, a heading that does not exist, a product name, an em dash, an emoji, a claim of protection: each found', () => {
    const exists = (p) => p === 'docs/GUIDE.md' || p === 'README.md';
    const headingsOf = () => ['build-and-run'];
    assert.deepEqual(brokenLinks('docs/GUIDE.md', '[a](../README.md) [b](NOPE.md) [c](../README.md#nowhere) [d](../README.md#build-and-run)', exists, headingsOf), ['NOPE.md', '../README.md#nowhere']);
    assert.deepEqual(brokenLinks('README.md', '[escape](../../etc/passwd)', exists, headingsOf), ['../../etc/passwd']);
    assert.ok(NAMES.test(`a tool of ${['Lo', 'cker'].join('')}`), 'the name, built here so that this file does not carry it');
    assert.ok(TYPOGRAPHY.test(`a${String.fromCodePoint(0x2014)}b`));
    assert.ok(TYPOGRAPHY.test(String.fromCodePoint(0x1f512)));
    for (const claim of ['post-quantum safety', 'Post-Quantique', 'quantum-safe', 'future-proof']) assert.ok(CLAIMS.test(claim), claim);
    // Before the repository is opened: an action on a tag, or a field left for the maintainer.
    assert.deepEqual(unpinnedActions('      - uses: actions/checkout@v4\n        uses: a/b@main\n      - uses: c/d@' + 'f'.repeat(40) + '\n'), ['actions/checkout@v4', 'a/b@main']);
    // A download the workflow does not check: piped into tar, or written and never hashed.
    assert.deepEqual(uncheckedDownloads('curl -sSfL https://x.org/a.tgz | tar -xz -C "$T"\ncurl -sSfL -o "$T/b.tgz" https://x.org/b.tgz\ntar -xzf "$T/b.tgz"\n'), ['https://x.org/a.tgz', 'https://x.org/b.tgz']);
    assert.ok(PLACEHOLDER.test(['**[TO BE', 'FILLED BY THE MAINTAINER'].join(' ')));
    const run = ci('nope');
    assert.equal(run.status, 2);
    assert.match(run.stderr, /no step "nope"/);
});

test('NEUTRAL: external links, code blocks and the build output are not read; listing the steps runs none and writes nothing', () => {
    assert.deepEqual(brokenLinks('README.md', '[web](https://example.org/x) [mail](mailto:a@b.c)\n```\n[code](not-a-file.md)\n```\n', () => false), []);
    assert.ok(repoFiles().every((f) => !f.startsWith('target/') && !f.includes('__pycache__')));
    const before = statSync(join(ROOT, 'Cargo.lock')).mtimeMs;
    const run = ci('--list');
    assert.equal(run.status, 0);
    assert.deepEqual(run.stdout.trim().split('\n'), ciSteps());
    assert.equal(statSync(join(ROOT, 'Cargo.lock')).mtimeMs, before);
});

test('INVERSE: the workflow runs every step of the script, and the script declares every step the workflow runs; a download checked is not reported', () => {
    assert.deepEqual(workflowSteps(WORKFLOW), [...ciSteps()].sort());
    const missing = WORKFLOW.replace('- run: scripts/ci.sh deny', '- run: echo no deny');
    assert.ok(!workflowSteps(missing).includes('deny'));
    const extra = `${WORKFLOW}\n      - run: scripts/ci.sh coverage\n`;
    assert.ok(workflowSteps(extra).includes('coverage') && !ciSteps().includes('coverage'));
    // The same download, checked: written, then its SHA-256 compared before it is unpacked.
    const fetched = 'curl -sSfL -o "$T/b.tgz" https://x.org/b.tgz\n';
    assert.deepEqual(uncheckedDownloads(`${fetched}echo "${'a'.repeat(64)}  $T/b.tgz" | shasum -a 256 -c -\ntar -xzf "$T/b.tgz"\n`), []);
    assert.deepEqual(uncheckedDownloads(`${fetched}tar -xzf "$T/b.tgz"\n`), ['https://x.org/b.tgz']);
});

test('DERIVED: the guide names the modes bmk-facts has, its links resolve to headings GitHub would make, the people\'s documents are the ones checked', () => {
    const facts = readFileSync(join(ROOT, 'crates', 'bmk-sources', 'src', 'bin', 'bmk-facts.rs'), 'utf8');
    const guide = readFileSync(join(ROOT, 'docs', 'GUIDE.md'), 'utf8');
    for (const mode of ['light', 'full', 'utxos', 'tables']) {
        assert.match(facts, new RegExp(`bmk-facts ${mode} `), mode);
        assert.match(guide, new RegExp(`\\| \`${mode}\` \\|`), mode);
    }
    assert.equal(anchorOf('BIP 362 version and test vectors'), 'bip-362-version-and-test-vectors');
    assert.ok(headings(readFileSync(join(ROOT, 'README.md'), 'utf8')).includes('build-and-run'));
    assert.ok(PEOPLE_DOCS('docs/GUIDE.md') && PEOPLE_DOCS('.github/ISSUE_TEMPLATE/bug.yml') && !PEOPLE_DOCS('crates/bmk-core/src/level.rs'));
    // Ready to open: reports go through GitHub's private reporting (no personal address in a public file), and every
    // action of the workflow is pinned to a commit, its tag in a comment.
    const security = readFileSync(join(ROOT, 'SECURITY.md'), 'utf8');
    assert.match(security, /private vulnerability reporting on this repository/);
    assert.ok(!PLACEHOLDER.test(security));
    assert.deepEqual(unpinnedActions(WORKFLOW), []);
    assert.deepEqual(uncheckedDownloads(WORKFLOW), []);
    assert.ok(/wasm\/fetch-llvm\.sh/.test(WORKFLOW) && !/brew install/.test(WORKFLOW), 'the CI takes its clang from wasm/fetch-llvm.sh, never from Homebrew');
    assert.ok([...WORKFLOW.matchAll(/uses: \S+@[0-9a-f]{40} # (v\d+)/g)].length >= 2);
});
