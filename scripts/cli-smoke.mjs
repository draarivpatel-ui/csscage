import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'csscage.mjs');
const safe = spawnSync(process.execPath, [cli, 'audit', '-'], { input: '.a{color:red}', encoding: 'utf8' });
const unsafe = spawnSync(process.execPath, [cli, 'audit', '-'], { input: '.a{width:expression(alert(1))}', encoding: 'utf8' });
if (safe.status !== 0 || !safe.stdout.includes('safe')) {
  console.error('safe CLI smoke failed');
  process.exit(1);
}
if (unsafe.status !== 1 || !unsafe.stdout.includes('unsafe')) {
  console.error('unsafe CLI smoke failed');
  process.exit(1);
}
console.log('CLI smoke passed');
