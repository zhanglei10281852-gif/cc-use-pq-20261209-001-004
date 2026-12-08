import { randomUUID } from 'node:crypto';
import { link, lstat, mkdir, open, readdir, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import {
  buildId, check, digest, enclosedFile, fields, identifier, list, readBounded, sha256, unique,
} from '../contracts.js';
import { readManifest } from '../capture/manifest.js';
import { loadSupplement, verifiedImage } from '../runtime/elf-image.js';
import { syncDirectory } from './archive.js';

export const SUPPLEMENT_LIMIT = 32 * 1024 * 1024;
const MAX_SHELF_ENTRIES = 64;
const ENTRY_NAME = /^[a-f0-9]{64}\.debug$/;

function releaseRecord(row) {
  fields(row, ['identity', 'role', 'path', 'sha256']);
  buildId(row.identity);
  identifier(row.role, '执行件角色');
  digest(row.sha256);
  check(typeof row.path === 'string', '执行件路径无效');
  return row;
}

export async function depositSupplement(manifestPath, source, storeDir) {
  const { root, manifest } = await readManifest(manifestPath);
  const bytes = await readBounded(resolve(source), SUPPLEMENT_LIMIT);
  const supplement = loadSupplement(bytes);
  check(supplement.count > 0, '补件不含可用的函数符号');
  const records = list(manifest.artifacts, '执行件', releaseRecord, 64);
  unique(records, item => item.identity, 'build ID');
  const record = records.find(item => item.identity === supplement.identity);
  check(record, '补件构建标识与清单执行件无法对应：' + supplement.identity);
  const releasedBytes = await readBounded(await enclosedFile(root, record.path), SUPPLEMENT_LIMIT);
  check(sha256(releasedBytes) === record.sha256, '执行件摘要不匹配：' + record.identity);
  const released = verifiedImage(releasedBytes, record.identity);
  for (const symbol of supplement.rows) {
    const covered = released.execRanges.some(([start, end]) => symbol.start >= start && symbol.end <= end);
    check(covered, '补件符号越出发行件可执行范围：' + symbol.name);
  }

  const sha = sha256(bytes);
  const shelf = join(resolve(storeDir), supplement.identity);
  await mkdir(shelf, { recursive: true });
  const temporary = join(shelf, '.pending-' + randomUUID());
  try {
    const file = await open(temporary, 'wx', 0o600);
    try {
      await file.writeFile(bytes);
      await file.sync();
    } finally {
      await file.close();
    }
    let created = true;
    try {
      await link(temporary, join(shelf, sha + '.debug'));
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
      const existing = await readBounded(join(shelf, sha + '.debug'), SUPPLEMENT_LIMIT);
      check(sha256(existing) === sha, '补件库已有条目内容与登记不符：' + sha);
      created = false;
    }
    await syncDirectory(shelf);
    return {
      identity: supplement.identity,
      sha256: sha,
      symbols: supplement.count,
      role: record.role,
      release: { identity: record.identity, sha256: record.sha256 },
      created,
    };
  } finally {
    await unlink(temporary).catch(error => {
      if (error.code !== 'ENOENT') {
        throw error;
      }
    });
  }
}

export async function loadSupplementStore(storeDir, identities) {
  const root = resolve(storeDir);
  check((await lstat(root)).isDirectory(), '补件库目录不存在：' + storeDir);
  const shelves = new Map();
  for (const identity of identities) {
    let names;
    try {
      names = await readdir(join(root, identity));
    } catch (error) {
      if (error.code !== 'ENOENT') {
        throw error;
      }
      names = [];
    }
    check(names.length <= MAX_SHELF_ENTRIES, '补件库条目超限：' + identity);
    const supplements = [];
    for (const name of names.sort()) {
      if (name.startsWith('.')) {
        continue;
      }
      check(ENTRY_NAME.test(name), '补件库含有无法核实的条目：' + name);
      const bytes = await readBounded(join(root, identity, name), SUPPLEMENT_LIMIT);
      check(sha256(bytes) === name.slice(0, 64), '补件库条目摘要与登记不符：' + name);
      const parsed = loadSupplement(bytes);
      check(parsed.identity === identity, '补件构建标识与库目录不符：' + name);
      supplements.push({ sha256: name.slice(0, 64), symbols: parsed.count, find: parsed.find });
    }
    shelves.set(identity, supplements);
  }
  return shelves;
}
