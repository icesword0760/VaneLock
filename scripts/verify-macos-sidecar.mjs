import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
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
const dmg = join(dmgDir, dmgs[0]);
const mount = mkdtempSync(join(tmpdir(), 'vanelock-dmg-check-'));
let attached = false;
try {
  run('hdiutil', ['attach', '-readonly', '-nobrowse', '-mountpoint', mount, join(dmgDir, dmgs[0])]);
  attached = true;
  const apps = readdirSync(mount).filter(name => name.endsWith('.app'));
  if (apps.length !== 1) throw new Error('Expected exactly one app in DMG');
  const mountedApp = join(mount, apps[0]);
  const versionCheck = spawnSync('/usr/libexec/PlistBuddy', ['-c', 'Print :CFBundleShortVersionString', join(mountedApp, 'Contents', 'Info.plist')], { encoding: 'utf8' });
  if (versionCheck.status !== 0 || versionCheck.stdout.trim() !== version) throw new Error('Packaged app version differs from source');
  // Keep the helper for the 0.6.4 macOS in-app updater migration even though
  // the current app no longer installs or starts the privileged service.
  const binDir = join(mountedApp, 'Contents', 'MacOS');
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
  const signed = process.env.REQUIRE_APPLE_SIGNED === '1';
  if (signed) {
    run('codesign', ['--verify', '--deep', '--strict', '--verbose=2', mountedApp]);
    let team;
    for (const path of [mountedApp, main, helper, dmg]) {
      run('codesign', ['--verify', '--strict', '--verbose=2', path]);
      const info = spawnSync('codesign', ['-dvvv', path], { encoding: 'utf8' });
      const sigText = `${info.stdout ?? ''}\n${info.stderr ?? ''}`;
      const currentTeam = sigText.match(/^TeamIdentifier=(.+)$/m)?.[1];
      if (info.status !== 0 || !sigText.includes('Authority=Developer ID Application:') ||
          !sigText.includes('Timestamp=') || !currentTeam || currentTeam === 'not set' ||
          (path !== dmg && !/flags=.*runtime/.test(sigText)) || (team && currentTeam !== team)) {
        throw new Error('App, service and DMG must have matching Developer ID timestamped signatures; executable code must use hardened runtime');
      }
      team = currentTeam;
    }
    // Individual Mach-O executables cannot carry a stapled ticket. Ask Apple
    // for their notarization tickets by code hash, then verify both containers.
    for (const binary of [main, helper]) {
      run('codesign', ['--verify', '--strict', '--check-notarization', '--verbose=2', binary]);
    }
    run('xcrun', ['stapler', 'validate', mountedApp]);
    run('xcrun', ['stapler', 'validate', dmg]);
    run('spctl', ['--assess', '--type', 'execute', '--verbose=2', mountedApp]);
    run('spctl', ['--assess', '--type', 'open', '--context', 'context:primary-signature', '--verbose=2', dmg]);
  }
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' });
  if (commit.status !== 0) throw new Error('Cannot resolve source commit');
  const key = target.startsWith('aarch64') ? 'macos-aarch64' : 'macos-x86_64';
  writeFileSync(join(dmgDir, `verification-${key}.json`), JSON.stringify({
    target: key, version, commit: commit.stdout.trim(), fileName: dmgs[0], sha256: hash(dmg),
    signingState: signed ? 'signed-notarized' : 'unsigned',
    checks: signed ? ['app-signature', 'service-signature', 'dmg-signature', 'app-notary', 'main-notary', 'service-notary', 'dmg-notary'] : ['app-structure', 'service-hash', 'architecture', 'app-version'],
  }, null, 2));
  console.log(signed ? 'Verified signed app, service and DMG; app/DMG notarization and Gatekeeper passed. Compatibility updater helper is retained; privileged service startup is not tested.' : 'Verified unsigned build structure, versions, architecture and sidecar hash. 未公证构建: signing and notarization are not verified; installed service startup is not tested.');
  console.log(`Verified ${dmgs[0]}: sibling service present, executable, correct architecture and bundle hash`);
} finally {
  if (attached) run('hdiutil', ['detach', mount]);
  rmSync(mount, { recursive: true, force: true });
}
