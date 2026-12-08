import { canonical, check, integer } from '../contracts.js';
import { analyze } from './analyze.js';
import { sealReport } from './archive.js';
import { loadSupplementStore } from './supplement.js';

function verifyBasis(rederived, envelope) {
  check(rederived.run === envelope.report.run, '采集演练编号与归档不一致');
  check(rederived.capture.sha256 === envelope.report.capture.sha256, '采集内容与归档不一致');
  check(rederived.policy.sha256 === envelope.report.policy.sha256, '规则与归档不一致');
  check(canonical(rederived.images) === canonical(envelope.report.images), '执行件目录与归档不一致');
  check(sealReport(rederived).digest === envelope.digest, '重查结论与归档不一致');
}

function coveringViews(shelf, virtual) {
  return shelf
    .map(entry => ({ supplement: entry.sha256, symbols: entry.find(virtual) }))
    .filter(view => view.symbols.length > 0);
}

function decorate(store) {
  return attribution => {
    if (attribution.status !== 'symbol-unavailable') {
      return attribution;
    }
    const shelf = store.get(attribution.image);
    if (!shelf || shelf.length === 0) {
      return attribution;
    }
    const views = coveringViews(shelf, BigInt('0x' + attribution.virtual));
    if (views.length === 0) {
      return attribution;
    }
    const groups = new Map();
    for (const view of views) {
      const key = JSON.stringify(view.symbols);
      if (!groups.has(key)) {
        groups.set(key, { symbols: view.symbols, supplements: [] });
      }
      groups.get(key).supplements.push(view.supplement);
    }
    if (groups.size === 1) {
      const [{ symbols, supplements }] = Array.from(groups.values());
      return { ...attribution, status: 'attributed', symbols, review: { supplements } };
    }
    return { ...attribution, status: 'supplement-conflict', review: { views } };
  };
}

function episodeKey(detail) {
  return detail.instance + '/' + detail.episode;
}

export async function revisit(manifestPath, envelope, storeDir) {
  const base = await analyze(manifestPath);
  verifyBasis(base, envelope);
  const store = await loadSupplementStore(storeDir, base.images.map(image => image.identity));
  const findings = [];
  const review = await analyze(manifestPath, (event, instance, resolved, detail) => {
    if (event.kind !== 'probe') {
      return;
    }
    const row = { seq: event.seq, pc: event.pc.toString(16), image: resolved.image, virtual: resolved.virtual };
    if (resolved.review && resolved.status === 'attributed') {
      findings.push({
        outcome: 'confirmed',
        detail,
        row: {
          ...row,
          symbols: resolved.symbols,
          category: detail?.category ?? null,
          supplements: resolved.review.supplements,
        },
      });
    } else if (resolved.status === 'supplement-conflict') {
      findings.push({ outcome: 'pending', detail, row: { ...row, reason: 'supplement-conflict' }, views: resolved.review.views });
    } else if (resolved.status === 'symbol-unavailable') {
      findings.push({ outcome: 'unresolved', detail, row: { ...row, status: 'symbol-unavailable' } });
    }
  }, decorate(store));

  const archivedEpisodes = new Map();
  for (const stage of envelope.report.stages) {
    for (const episode of stage.episodes) {
      archivedEpisodes.set(episodeKey(episode), episode);
    }
  }
  const byEpisode = new Map();
  const outsidePolicy = [];
  for (const finding of findings) {
    if (!finding.detail) {
      outsidePolicy.push({ outcome: finding.outcome, ...finding.row });
      continue;
    }
    const key = episodeKey(finding.detail);
    if (!byEpisode.has(key)) {
      byEpisode.set(key, { confirmed: [], pending: [], unresolved: [] });
    }
    byEpisode.get(key)[finding.outcome].push(finding.row);
  }
  const stages = [];
  for (const stage of review.stages) {
    const episodes = [];
    for (const episode of stage.episodes) {
      const found = byEpisode.get(episodeKey(episode));
      if (!found) {
        continue;
      }
      const archived = archivedEpisodes.get(episodeKey(episode));
      episodes.push({
        process: episode.process,
        phase: episode.phase,
        instance: episode.instance,
        episode: episode.episode,
        archived: { verdict: archived.verdict, reasons: archived.reasons },
        review: { verdict: episode.verdict, reasons: episode.reasons },
        ...found,
      });
    }
    if (episodes.length > 0) {
      stages.push({ process: stage.process, phase: stage.phase, episodes });
    }
  }
  const conflicts = new Map();
  const totals = { confirmed: 0, pending: 0, unresolved: 0 };
  for (const finding of findings) {
    totals[finding.outcome] += 1;
    if (finding.outcome !== 'pending') {
      continue;
    }
    const key = finding.row.image + '/' + finding.row.virtual;
    if (!conflicts.has(key)) {
      conflicts.set(key, { image: finding.row.image, virtual: finding.row.virtual, probes: [], views: finding.views });
    }
    conflicts.get(key).probes.push(finding.row.seq);
  }
  return {
    schema: 1,
    run: base.run,
    reportDigest: envelope.digest,
    capture: { events: base.capture.events, sha256: base.capture.sha256 },
    release: base.images,
    supplements: base.images.flatMap(image => (store.get(image.identity) ?? []).map(entry => ({
      identity: image.identity,
      sha256: entry.sha256,
      symbols: entry.symbols,
    }))),
    archivedVerdict: envelope.report.verdict,
    reviewVerdict: review.verdict,
    stages,
    outsidePolicy,
    conflicts: Array.from(conflicts.values()).sort((a, b) => (a.image + a.virtual).localeCompare(b.image + b.virtual, 'en')),
    totals,
  };
}

export async function lookup(manifestPath, envelope, storeDir, seq) {
  integer(seq, '探针序号', 1, 75000);
  const probes = new Map();
  const base = await analyze(manifestPath, (event, instance, resolved) => {
    if (event.kind === 'probe') {
      probes.set(event.seq, { pc: event.pc.toString(16), resolved });
    }
  });
  verifyBasis(base, envelope);
  const target = probes.get(seq);
  check(target, '序号不是已记录的探针：' + seq);
  const result = {
    run: base.run,
    reportDigest: envelope.digest,
    seq,
    pc: target.pc,
    observed: target.resolved,
  };
  const { resolved } = target;
  if (!resolved.image || !resolved.virtual) {
    return { ...result, supplements: [], agreement: 'not-applicable', sameAddress: [] };
  }
  const store = await loadSupplementStore(storeDir, base.images.map(image => image.identity));
  const virtual = BigInt('0x' + resolved.virtual);
  const supplements = (store.get(resolved.image) ?? [])
    .map(entry => ({ supplement: entry.sha256, symbols: entry.find(virtual) }));
  const covering = supplements.filter(view => view.symbols.length > 0);
  const distinct = new Set(covering.map(view => JSON.stringify(view.symbols)));
  const agreement = supplements.length === 0 ? 'no-supplement'
    : covering.length === 0 ? 'no-coverage'
    : distinct.size > 1 ? 'conflict'
    : 'agree';
  const sameAddress = [];
  for (const [other, record] of probes) {
    if (other !== seq && record.resolved.image === resolved.image && record.resolved.virtual === resolved.virtual) {
      sameAddress.push(other);
    }
  }
  return { ...result, supplements, agreement, sameAddress: sameAddress.sort((a, b) => a - b) };
}
