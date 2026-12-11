// Proves where the third-party files came from. For every file in vendor/manifest.json that names a registry
// package, downloads that exact version from the npm registry, pulls the same file out of it and compares the two
// byte for byte. Also says when a newer version has been published. Needs the network; run by the security workflow.
//   node tests/verify-vendor.mjs
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// Reads one file out of a .tar archive held in memory.
export function tarFile(tar, name) {
  for (let off = 0; off + 512 <= tar.length;) {
    const head = tar.subarray(off, off + 512);
    if (head.every((b) => b === 0)) break;
    const str = (a, b) => head.subarray(a, b).toString('utf8').replace(/\0.*$/s, '');
    const full = (str(345, 500) ? str(345, 500) + '/' : '') + str(0, 100);
    const size = parseInt(str(124, 136).trim() || '0', 8);
    if (full === name && (head[156] === 48 || head[156] === 0)) return tar.subarray(off + 512, off + 512 + size);
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return null;
}
const newer = (a, b) => { const x = a.split('.').map(Number); const y = b.split('.').map(Number); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };

async function main() {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'vendor/manifest.json'), 'utf8'));
  let bad = 0;
  for (const x of manifest.files) {
    const local = fs.readFileSync(path.join(root, x.file));
    if (sha256(local) !== x.sha256) { console.log(`::error::${x.file} does not match the hash in vendor/manifest.json`); bad++; continue; }
    if (!x.registry) { console.log(`ok       ${x.file}  ${x.package} (pinned by hash, no registry source)`); continue; }
    const res = await fetch(x.registry);
    if (!res.ok) { console.log(`::error::${x.file}: could not download ${x.package} ${x.version} (HTTP ${res.status})`); bad++; continue; }
    const upstream = tarFile(zlib.gunzipSync(Buffer.from(await res.arrayBuffer())), x.path);
    if (!upstream) { console.log(`::error::${x.file}: ${x.path} is not in ${x.package} ${x.version}`); bad++; continue; }
    if (sha256(upstream) !== x.sha256) { console.log(`::error::${x.file} differs from the published ${x.package} ${x.version}`); bad++; continue; }
    console.log(`ok       ${x.file}  identical to ${x.package} ${x.version} as published`);
    const meta = await fetch(`https://registry.npmjs.org/${x.package}/latest`);
    if (meta.ok) {
      const latest = (await meta.json()).version;
      if (latest && newer(latest, x.version)) console.log(`::warning::${x.package} ${latest} is available; this repository ships ${x.version}`);
    }
  }
  if (bad) process.exit(1);
  console.log('All third-party files verified.');
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main().catch((e) => { console.log(`::error::${e.message}`); process.exit(1); });
