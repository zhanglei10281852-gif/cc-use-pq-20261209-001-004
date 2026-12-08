import { enclosedFile, readBounded } from '../contracts.js';
import { readManifest } from '../capture/manifest.js';
import { readTrace, TRACE_LIMIT } from '../capture/stream.js';
import { ProcessEpisodes } from '../runtime/address-space.js';
import { ArtifactCatalog } from '../runtime/catalog.js';
import { AuditPolicy } from '../audit/policy.js';
import { Coverage } from '../audit/coverage.js';

export async function analyze(manifestPath, observe, resolve) {
  const { root, manifest } = await readManifest(manifestPath);
  const policy = new AuditPolicy(manifest.policy);
  const trace = readTrace(await readBounded(await enclosedFile(root, manifest.trace), TRACE_LIMIT));
  const images = await ArtifactCatalog.from(manifest.artifacts, root);
  const processes = new ProcessEpisodes();
  const coverage = new Coverage(policy);

  for (const event of trace.events) {
    const { instance, attribution } = processes.observe(event);
    let resolved = attribution ? images.observe(attribution) : undefined;
    if (resolved && resolve) {
      resolved = resolve(resolved) ?? resolved;
    }
    const detail = coverage.observe(event, instance, resolved);
    observe?.(event, instance, resolved, detail);
  }
  return {
    schema: 1,
    run: trace.header.run,
    capture: {
      machine: trace.header.machine,
      clock: trace.header.clock,
      events: trace.events.length,
      sha256: trace.traceDigest,
    },
    images: images.identities(),
    policy: policy.identity(),
    ...coverage.report(processes.openInstances()),
  };
}
