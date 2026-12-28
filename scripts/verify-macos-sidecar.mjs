import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const target = process.argv[2];
if (!['aarch64-apple-darwin', 'x86_64-apple-darwin'].includes(target)) throw new Error('Expected macOS Rust target');
const dmgDir = join(root, 'target', target, 'release', 'bundle', 'dmg');
const { version } = JSON.parse(readFileSync(join(root, 'src-tauri', 'tauri.conf.json'), 'utf8'));
const dmgs = readdirSync(dmgDir).filter(name => name.startsWith(`VaneLock_${version}_`) && name.endsWith('.dmg'));
if (dmgs.length !== 1) throw new Error(`Expected one DMG for ${target}, got ${dmgs.length}`);
function run(command, args) {
  const result = spawnSync(command, args, { stdio: 'inherit' });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${command} exited ${result.status}`);
}
const mount = mkdtempSync(join(tmpdir(), 'vanelock-dmg-check-'));
let attached = false;
try {
  run('hdiutil', ['attach', '-readonly', '-nobrowse', '-mountpoint', mount, join(dmgDir, dmgs[0])]);
  attached = true;
  const apps = readdirSync(mount).filter(name => name.endsWith('.app'));
  if (apps.length !== 1) throw new Error('Expected exactly one app in DMG');
  const binDir = join(mount, apps[0], 'Contents', 'MacOS');
  const helper = join(binDir, 'vanelock-service');
  const main = join(binDir, 'vanelock');
  if (!statSync(main).isFile() || !statSync(helper).isFile() || !(statSync(helper).mode & 0o111)) {
    throw new Error('DMG must contain the main executable and executable sibling service');
  }
  const arch = target.startsWith('aarch64') ? 'arm64' : 'x86_64';
  run('lipo', [main, '-verify_arch', arch]);
  run('lipo', [helper, '-verify_arch', arch]);
  const hash = path => createHash('sha256').update(readFileSync(path)).digest('hex');
  // Tauri may ad-hoc sign the sidecar while bundling. Compare the DMG against
  // the signed .app bundle, not the original pre-signing Cargo output.
  const appDir = join(root, 'target', target, 'release', 'bundle', 'macos');
  const builtApps = readdirSync(appDir).filter(name => name.endsWith('.app'));
  if (builtApps.length !== 1 || hash(helper) !== hash(join(appDir, builtApps[0], 'Contents', 'MacOS', 'vanelock-service'))) {
    throw new Error('DMG service differs from the completed app bundle');
  }
  if (process.env.REQUIRE_APPLE_SIGNED === '1') {
    const mountedApp = join(mount, apps[0]);
    run('codesign', ['--verify', '--deep', '--strict', '--verbose=2', mountedApp]);
    const info = spawnSync('codesign', ['-dvvv', helper], { encoding: 'utf8' });
    const sigText = `${info.stdout ?? ''}\n${info.stderr ?? ''}`;
    if (
      info.status !== 0 ||
      !sigText.includes('Authority=Developer ID Application:') ||
      !/flags=.*runtime/.test(sigText) ||
      !sigText.includes('Timestamp=')
    ) {
      throw new Error(`Bundled vanelock-service missing Developer ID + hardened runtime + timestamp signature:\n${sigText}`);
    }
    run('xcrun', ['stapler', 'validate', mountedApp]);
    console.log(`Verified Apple Developer ID signature & notarization staple for ${dmgs[0]}`);
  }
  console.log(`Verified ${dmgs[0]}: sibling service present, executable, correct architecture and bundle hash`);
} finally {
  if (attached) run('hdiutil', ['detach', mount]);
  rmSync(mount, { recursive: true, force: true });
}
