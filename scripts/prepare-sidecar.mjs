import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readdirSync, rmSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const mode = process.argv[2];
if (!['dev', 'build'].includes(mode)) throw new Error('Usage: prepare-sidecar.mjs dev|build');
function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit', ...options });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
  return result;
}
let target = process.env.TAURI_ENV_TARGET_TRIPLE;
if (!target) {
  const result = run('rustc', ['-vV'], { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8' });
  target = result.stdout.match(/^host: (.+)$/m)?.[1]?.trim();
}
if (!target || !/^[a-zA-Z0-9_-]+$/.test(target)) throw new Error('Missing or invalid Rust target');
const stagedDir = join(root, 'src-tauri', 'binaries');
// Configuration is platform-specific; discard Windows helpers from older builds
// so a cached staging directory cannot reintroduce the removed service.
if (target.includes('windows') && existsSync(stagedDir)) {
  for (const name of readdirSync(stagedDir)) {
    if (/^vanelock-service(?:-.*windows.*)?\.exe$/i.test(name)) rmSync(join(stagedDir, name));
  }
}
if (target.endsWith('-apple-darwin')) {
  const debug = mode === 'dev' || process.env.TAURI_ENV_DEBUG === 'true';
  run('cargo', ['build', '--package', 'vanelock-service', '--bin', 'vanelock-service', '--target', target,
    ...(debug ? [] : ['--release'])]);
  const metadata = run('cargo', ['metadata', '--no-deps', '--format-version', '1'], {
    stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8',
  });
  const targetDir = JSON.parse(metadata.stdout).target_directory;
  const filename = 'vanelock-service';
  const source = join(targetDir, target, debug ? 'debug' : 'release', filename);
  mkdirSync(stagedDir, { recursive: true });
  copyFileSync(source, join(stagedDir, `vanelock-service-${target}`));
  // tauri dev without --target runs the application out of target/debug; with
  // --target it uses target/<triple>/debug, where Cargo already placed the helper.
  if (mode === 'dev') {
    const devDir = join(targetDir, 'debug');
    mkdirSync(devDir, { recursive: true });
    copyFileSync(source, join(devDir, filename));
  }
}
run(process.platform === 'win32' ? 'pnpm.cmd' : 'pnpm', [mode === 'dev' ? 'dev' : 'build'], {
  // On Windows pnpm is a command shim; shell execution is required for .cmd.
  shell: process.platform === 'win32',
});
