import { dirname, resolve } from 'node:path';
import { check, fields, parseJson, readBounded } from '../contracts.js';

export async function readManifest(manifestPath) {
  const path = resolve(manifestPath);
  const raw = await readBounded(path, 512 * 1024);
  const manifest = parseJson(raw.toString('utf8'), '演练清单');
  fields(manifest, ['schema', 'trace', 'artifacts', 'policy']);
  check(manifest.schema === 1, '不支持的演练清单版本');
  return { path, root: dirname(path), manifest };
}
