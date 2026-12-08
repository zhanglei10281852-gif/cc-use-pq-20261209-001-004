import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { test } from 'node:test';
import { join } from 'node:path';
import { cli, compile, otherBuild, prepare, releaseBuild, temporary } from '../scripts/rehearsal.js';
import { analyze } from '../src/dossier/analyze.js';
import { readReport, saveReport } from '../src/dossier/archive.js';
import { explain } from '../src/dossier/explain.js';
import { depositSupplement } from '../src/dossier/supplement.js';
import { lookup, revisit } from '../src/dossier/revisit.js';
import { sha256 } from '../src/contracts.js';
import { loadSupplement } from '../src/runtime/elf-image.js';

async function strippedRelease(root, runId = 'release') {
  const { debug, stripped } = releaseBuild(root);
  await rename(stripped, join(root, 'candidate.so'));
  const input = await prepare(root, 'candidate', runId);
  const archive = join(root, 'archive');
  const report = await analyze(input.manifest);
  const seal = report.stages.find(stage => stage.phase === 'seal');
  const unknown = seal.episodes[0].evidence['symbol-unavailable'][0];
  const saved = await saveReport(archive, report);
  const envelope = await readReport(archive, runId);
  return { input, archive, report, seal, unknown, saved, envelope, debug };
}

test('stripped release probes are confirmed by the matching debug supplement without rewriting the archive', async () => {
  await temporary(async root => {
    compile(root);
    const fullInput = await prepare(root, 'candidate', 'candidate');
    const { input, archive, report, seal, unknown, saved, envelope, debug } = await strippedRelease(root);
    assert.equal(seal.episodes[0].verdict, 'incomplete');
    assert.deepEqual(seal.episodes[0].reasons, ['symbol-unavailable']);

    const store = join(root, 'supplements');
    const deposited = await depositSupplement(input.manifest, debug, store);
    assert.equal(deposited.created, true);
    assert.equal(deposited.identity, unknown.image);
    assert.equal(deposited.role, 'candidate');
    assert.equal(deposited.release.sha256, report.images.find(image => image.identity === unknown.image).sha256);
    assert.ok(deposited.symbols > 0);

    const review = await revisit(input.manifest, envelope, store);
    assert.equal(review.reportDigest, saved.digest);
    assert.equal(review.archivedVerdict, 'incomplete');
    assert.equal(review.reviewVerdict, 'pass');
    assert.deepEqual(review.totals, { confirmed: 1, pending: 0, unresolved: 0 });
    assert.deepEqual(review.release, report.images);
    assert.deepEqual(review.supplements, [{
      identity: unknown.image,
      sha256: deposited.sha256,
      symbols: deposited.symbols,
    }]);
    const reviewed = review.stages.find(stage => stage.phase === 'seal').episodes[0];
    assert.equal(reviewed.archived.verdict, 'incomplete');
    assert.equal(reviewed.review.verdict, 'pass');
    assert.equal(reviewed.confirmed.length, 1);
    assert.equal(reviewed.confirmed[0].seq, unknown.seq);
    assert.deepEqual(reviewed.confirmed[0].symbols, ['digest_impl']);
    assert.equal(reviewed.confirmed[0].category, 'context');
    assert.deepEqual(reviewed.confirmed[0].supplements, [deposited.sha256]);

    const native = execFileSync('readelf', ['-Ws', debug], { encoding: 'utf8' });
    const match = native.match(/^\s+\d+:\s+([a-f0-9]+)\s+(\d+)\s+FUNC\s+LOCAL\s+DEFAULT\s+\d+\s+digest_impl$/m);
    assert.ok(match);
    const position = BigInt('0x' + reviewed.confirmed[0].virtual);
    const first = BigInt('0x' + match[1]);
    assert.ok(position >= first && position < first + BigInt(match[2]));

    const found = await lookup(input.manifest, envelope, store, unknown.seq);
    assert.equal(found.observed.status, 'symbol-unavailable');
    assert.equal(found.agreement, 'agree');
    assert.deepEqual(found.supplements, [{ supplement: deposited.sha256, symbols: ['digest_impl'] }]);
    assert.deepEqual(found.sameAddress, []);
    const requiredProbe = seal.episodes[0].evidence.required[0];
    const confirmed = await lookup(input.manifest, envelope, store, requiredProbe.seq);
    assert.equal(confirmed.observed.status, 'attributed');
    assert.deepEqual(confirmed.observed.symbols, ['provider_digest']);
    assert.equal(confirmed.agreement, 'agree');

    assert.equal((await readReport(archive, 'release')).digest, saved.digest);
    const explained = await explain(input.manifest, envelope, unknown.seq);
    assert.equal(explained.events[0].attribution.status, 'symbol-unavailable');

    const again = await depositSupplement(input.manifest, debug, store);
    assert.equal(again.created, false);
    assert.equal(again.sha256, deposited.sha256);

    const fullSaved = await saveReport(archive, await analyze(fullInput.manifest));
    const fullReview = await revisit(fullInput.manifest, await readReport(archive, 'candidate'), store);
    assert.equal(fullReview.reportDigest, fullSaved.digest);
    assert.equal(fullReview.archivedVerdict, 'pass');
    assert.equal(fullReview.reviewVerdict, 'pass');
    assert.deepEqual(fullReview.totals, { confirmed: 0, pending: 0, unresolved: 0 });
    assert.deepEqual(fullReview.stages, []);
  });
});

test('same-named material from another build cannot prove the observation', async () => {
  await temporary(async root => {
    compile(root);
    const { input, envelope, unknown, debug } = await strippedRelease(root);
    const store = join(root, 'supplements');

    const otherDebug = otherBuild(root);
    const otherBytes = await readFile(otherDebug);
    const other = loadSupplement(otherBytes);
    assert.notEqual(other.identity, unknown.image);
    const names = other.rows.map(row => row.name);
    assert.ok(names.includes('provider_digest') && names.includes('digest_impl'));

    await assert.rejects(depositSupplement(input.manifest, otherDebug, store), /构建标识与清单执行件无法对应/);

    const ownShelf = join(store, other.identity);
    await mkdir(ownShelf, { recursive: true });
    await writeFile(join(ownShelf, sha256(otherBytes) + '.debug'), otherBytes);
    const review = await revisit(input.manifest, envelope, store);
    assert.deepEqual(review.totals, { confirmed: 0, pending: 0, unresolved: 1 });
    assert.deepEqual(review.supplements, []);
    assert.equal(review.reviewVerdict, 'incomplete');

    const releaseShelf = join(store, unknown.image);
    await mkdir(releaseShelf, { recursive: true });
    const misfiled = join(releaseShelf, sha256(otherBytes) + '.debug');
    await writeFile(misfiled, otherBytes);
    await assert.rejects(revisit(input.manifest, envelope, store), /补件构建标识与库目录不符/);
    await writeFile(misfiled, await readFile(debug));
    await assert.rejects(revisit(input.manifest, envelope, store), /补件库条目摘要与登记不符/);
  });
});

test('conflicting supplements leave the address pending while confirmed paths stay as observed', async () => {
  await temporary(async root => {
    compile(root);
    const { input, envelope, seal, unknown, debug } = await strippedRelease(root);
    const store = join(root, 'supplements');

    const original = (await readFile(debug)).toString('latin1');
    assert.equal(original.split('digest_impl').length - 1, 1);
    const aliased = join(root, 'candidate-alias.debug');
    await writeFile(aliased, Buffer.from(original.replace('digest_impl', 'digest_core'), 'latin1'));

    const first = await depositSupplement(input.manifest, debug, store);
    const second = await depositSupplement(input.manifest, aliased, store);
    assert.equal(first.identity, second.identity);
    assert.notEqual(first.sha256, second.sha256);

    const review = await revisit(input.manifest, envelope, store);
    assert.deepEqual(review.totals, { confirmed: 0, pending: 1, unresolved: 0 });
    assert.equal(review.archivedVerdict, 'incomplete');
    assert.equal(review.reviewVerdict, 'incomplete');
    assert.equal(review.conflicts.length, 1);
    const [conflict] = review.conflicts;
    assert.equal(conflict.image, unknown.image);
    assert.equal(conflict.virtual, unknown.virtual);
    assert.deepEqual(conflict.probes, [unknown.seq]);
    assert.deepEqual(conflict.views.map(view => view.symbols[0]).sort(), ['digest_core', 'digest_impl']);
    assert.deepEqual(conflict.views.map(view => view.supplement).sort(), [first.sha256, second.sha256].sort());

    const reviewed = review.stages.find(stage => stage.phase === 'seal').episodes[0];
    assert.equal(reviewed.review.verdict, 'incomplete');
    assert.deepEqual(reviewed.review.reasons, ['supplement-conflict']);
    assert.equal(reviewed.pending.length, 1);
    assert.equal(reviewed.pending[0].reason, 'supplement-conflict');

    const requiredProbe = seal.episodes[0].evidence.required[0];
    const confirmed = await lookup(input.manifest, envelope, store, requiredProbe.seq);
    assert.equal(confirmed.observed.status, 'attributed');
    assert.deepEqual(confirmed.observed.symbols, ['provider_digest']);
    assert.equal(confirmed.agreement, 'agree');
    assert.equal(confirmed.supplements.length, 2);

    const pending = await lookup(input.manifest, envelope, store, unknown.seq);
    assert.equal(pending.agreement, 'conflict');
    assert.equal(pending.supplements.length, 2);
  });
});

test('supplement commands are available through the daily CLI', async () => {
  await temporary(async root => {
    compile(root);
    const { input, unknown, debug } = await strippedRelease(root);
    const archive = join(root, 'archive');
    const store = join(root, 'supplements');
    const deposited = cli('deposit', input.manifest, debug, store);
    assert.equal(deposited.created, true);
    const review = cli('revisit', input.manifest, archive, 'release', store);
    assert.equal(review.reviewVerdict, 'pass');
    assert.equal(review.totals.confirmed, 1);
    const found = cli('lookup', input.manifest, archive, 'release', store, String(unknown.seq));
    assert.equal(found.agreement, 'agree');
    assert.throws(() => cli('lookup', input.manifest, archive, 'release', store, '1'), /不是已记录的探针/);
  });
});
