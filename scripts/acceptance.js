import assert from 'node:assert/strict';
import { rename } from 'node:fs/promises';
import { join } from 'node:path';
import { cli, compile, otherBuild, prepare, releaseBuild, temporary } from './rehearsal.js';

await temporary(async root => {
  compile(root);
  const archive = join(root, 'archive');
  const findings = {};
  for (const mode of ['baseline', 'candidate', 'loss']) {
    const input = await prepare(root, mode);
    const saved = cli('analyze', input.manifest, archive);
    const again = cli('analyze', input.manifest, archive);
    assert.equal(saved.created, true);
    assert.deepEqual(again, { ...saved, created: false });
    findings[mode] = cli('show', archive, mode);
    const firstProbe = findings[mode].report.stages[0].episodes[0].evidence.required[0];
    const explanation = cli('explain', input.manifest, archive, mode, String(firstProbe.seq));
    assert.equal(explanation.events[0].attribution.status, 'attributed');
    assert.equal(explanation.events[0].attribution.symbols[0], 'provider_digest');
  }
  const improvement = cli('compare', archive, 'baseline', 'candidate');
  const missing = cli('compare', archive, 'candidate', 'loss');
  assert.equal(findings.baseline.report.verdict, 'violation');
  assert.equal(findings.candidate.report.verdict, 'pass');
  assert.equal(findings.loss.report.verdict, 'incomplete');
  assert.equal(improvement.stages.find(stage => stage.stage === 'worker/seal').disposition, 'resolved');
  assert.equal(missing.stages.find(stage => stage.stage === 'worker/seal').disposition, 'not-comparable');

  const { debug, stripped } = releaseBuild(root);
  await rename(stripped, join(root, 'candidate.so'));
  const releaseInput = await prepare(root, 'candidate', 'release');
  cli('analyze', releaseInput.manifest, archive);
  const releaseReport = cli('show', archive, 'release');
  assert.equal(releaseReport.report.verdict, 'incomplete');
  const store = join(root, 'supplements');
  const deposited = cli('deposit', releaseInput.manifest, debug, store);
  assert.equal(deposited.created, true);
  const review = cli('revisit', releaseInput.manifest, archive, 'release', store);
  assert.equal(review.archivedVerdict, 'incomplete');
  assert.equal(review.reviewVerdict, 'pass');
  assert.equal(review.totals.confirmed, 1);
  const confirmedProbe = review.stages.flatMap(stage => stage.episodes).flatMap(episode => episode.confirmed)[0];
  assert.equal(confirmedProbe.symbols[0], 'digest_impl');
  const looked = cli('lookup', releaseInput.manifest, archive, 'release', store, String(confirmedProbe.seq));
  assert.equal(looked.agreement, 'agree');
  assert.throws(() => cli('deposit', releaseInput.manifest, otherBuild(root), store), /构建标识与清单执行件无法对应/);
  assert.equal(cli('show', archive, 'release').digest, releaseReport.digest);

  console.log(JSON.stringify({
    runs: Object.fromEntries(Object.entries(findings).map(([name, data]) => [name, data.report.verdict])),
    improvedStage: 'worker/seal',
    verifiedProbeSymbol: 'provider_digest',
    supplement: {
      run: 'release',
      confirmed: review.totals.confirmed,
      reviewVerdict: review.reviewVerdict,
      confirmedSymbol: confirmedProbe.symbols[0],
    },
  }, null, 2));
});
