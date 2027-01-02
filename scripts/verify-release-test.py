import importlib.util
import hashlib
import json
import pathlib
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('release', pathlib.Path(__file__).with_name('verify-release.py'))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

class ReleaseTests(unittest.TestCase):
    def fixture(self, root):
        for name in ['VaneLock_0.5.0_aarch64.dmg', 'VaneLock_0.5.0_x64.dmg', 'VaneLock_0.5.0_x64-setup.exe', 'VaneLock_0.5.0_x64_en-US.msi']:
            (root/name).write_bytes(name.encode())
        for key in ['macos-aarch64', 'macos-x86_64']:
            name = f'VaneLock_0.5.0_{release.TARGETS[key]}'
            (root/f'verification-{key}.json').write_text(json.dumps({
                'target': key, 'version': '0.5.0', 'commit': 'a'*40, 'fileName': name, 'signingState': 'signed-notarized',
                'sha256': hashlib.sha256((root/name).read_bytes()).hexdigest(),
                'checks': ['app-signature', 'service-signature', 'dmg-signature', 'app-notary', 'main-notary', 'service-notary', 'dmg-notary'],
            }))

        names = ['VaneLock_0.5.0_x64-setup.exe', 'VaneLock_0.5.0_x64_en-US.msi']
        (root/'verification-windows-x86_64.json').write_text(json.dumps({
            'target': 'windows-x86_64', 'version': '0.5.0', 'commit': 'a'*40,
            'checks': ['nsis-main-hash', 'nsis-app-version', 'nsis-no-sidecar',
                       'msi-main-hash', 'msi-app-version', 'msi-no-sidecar'],
            'artifacts': [{'fileName': name, 'sha256': hashlib.sha256((root/name).read_bytes()).hexdigest()} for name in names],
        }))

    def test_windows_payload_hashes_only_allow_the_tauri_format_marker(self):
        with tempfile.TemporaryDirectory() as raw:
            main = pathlib.Path(raw) / "desktop.exe"
            original = b"MZ-prefix__TAURI_BUNDLE_TYPE_VAR_UNK-suffix"
            main.write_bytes(original)
            hashes = release.windows_payload_hashes(main)
            for kind, token in [("nsis", b"NSS"), ("msi", b"MSI")]:
                expected = original.replace(b"_UNK", b"_" + token)
                self.assertEqual(hashes[kind], hashlib.sha256(expected).hexdigest())
                self.assertNotEqual(hashes[kind], hashlib.sha256(expected + b"!").hexdigest())
            self.assertNotEqual(hashes["nsis"], hashes["msi"])
            self.assertEqual(main.read_bytes(), original)
            for invalid in [b"MZ", original + original]:
                main.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    release.windows_payload_hashes(main)

    def test_windows_evidence_is_required_and_bound_to_both_installers(self):
        for mutation in ['missing', 'wrong-hash', 'missing-no-sidecar', 'wrong-source']:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                self.fixture(root)
                path = root/'verification-windows-x86_64.json'
                if mutation == 'missing':
                    path.unlink()
                else:
                    data = json.loads(path.read_text())
                    if mutation == 'wrong-hash': data['artifacts'][1]['sha256'] = '0'*64
                    if mutation == 'missing-no-sidecar': data['checks'].remove('msi-no-sidecar')
                    if mutation == 'wrong-source': data['commit'] = 'b'*40
                    path.write_text(json.dumps(data))
                with self.assertRaises((ValueError, FileNotFoundError)):
                    release.generate_manifest(root, 'v0.5.0', 'example/project', 'a'*40)

    def test_sidecar_configuration_is_macos_only(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        config = json.loads((root/'src-tauri/tauri.conf.json').read_text())
        self.assertEqual(config['bundle'].get('externalBin', []), [])
        macos = json.loads((root/'src-tauri/tauri.macos.conf.json').read_text())
        self.assertEqual(macos, {'bundle': {'externalBin': ['binaries/vanelock-service']}})

    @unittest.skipIf(os.name == 'nt', 'POSIX command fixtures; Windows exercises real hook in installer CI')
    def test_windows_hook_skips_service_build_and_removes_staged_residue(self):
        import shutil
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root/'scripts').mkdir()
            shutil.copyfile(pathlib.Path(__file__).with_name('prepare-sidecar.mjs'), root/'scripts/prepare-sidecar.mjs')
            staged = root/'src-tauri/binaries'
            staged.mkdir(parents=True)
            stale = staged/'vanelock-service-x86_64-pc-windows-msvc.exe'
            stale.write_bytes(b'old helper')
            mac = staged/'vanelock-service-aarch64-apple-darwin'
            mac.write_bytes(b'mac helper')
            commands = root/'commands'
            commands.mkdir()
            for name, body in [('cargo', 'exit 97'), ('rustc', 'exit 98'), ('pnpm', 'exit 0')]:
                path = commands/name
                path.write_text('#!/bin/sh\n'+body+'\n')
                path.chmod(0o755)
            result = subprocess.run(['node', str(root/'scripts/prepare-sidecar.mjs'), 'build'],
                env=os.environ | {'PATH': str(commands)+os.pathsep+os.environ['PATH'],
                                  'TAURI_ENV_TARGET_TRIPLE': 'x86_64-pc-windows-msvc'}, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertFalse(stale.exists())
            self.assertTrue(mac.exists())

    @unittest.skipIf(os.name == 'nt', 'POSIX command fixtures; real macOS hook runs in installer CI')
    def test_macos_hook_preserves_compatibility_helper_for_both_architectures(self):
        import shutil
        for target in ['aarch64-apple-darwin', 'x86_64-apple-darwin']:
            for mode in ['dev', 'build']:
                with self.subTest(target=target, mode=mode), tempfile.TemporaryDirectory() as raw:
                    root = pathlib.Path(raw)
                    (root/'scripts').mkdir()
                    shutil.copyfile(pathlib.Path(__file__).with_name('prepare-sidecar.mjs'), root/'scripts/prepare-sidecar.mjs')
                    output = root/'target'
                    source = output/target/('debug' if mode == 'dev' else 'release')/'vanelock-service'
                    source.parent.mkdir(parents=True)
                    source.write_bytes(b'compatibility helper')
                    commands = root/'commands'
                    commands.mkdir()
                    cargo = commands/'cargo'
                    cargo.write_text('#!/usr/bin/env node\nconst fs = require("node:fs"); if (process.argv[2] === "metadata") console.log(JSON.stringify({target_directory: process.env.TEST_SIDECAR_TARGET_DIR})); else fs.writeFileSync(process.env.TEST_SIDECAR_BUILD_LOG, process.argv.slice(2).join(" "));\n')
                    cargo.chmod(0o755)
                    pnpm = commands/'pnpm'
                    pnpm.write_text('#!/bin/sh\nexit 0\n')
                    pnpm.chmod(0o755)
                    result = subprocess.run(['node', str(root/'scripts/prepare-sidecar.mjs'), mode],
                        env=os.environ | {'PATH': str(commands)+os.pathsep+os.environ['PATH'],
                                          'TAURI_ENV_TARGET_TRIPLE': target, 'TAURI_ENV_DEBUG': 'false',
                                          'TEST_SIDECAR_TARGET_DIR': str(output), 'TEST_SIDECAR_BUILD_LOG': str(root/'build.log')},
                        capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.assertEqual((root/f'src-tauri/binaries/vanelock-service-{target}').read_bytes(), source.read_bytes())
                    args = (root/'build.log').read_text()
                    self.assertIn('--target '+target, args)
                    self.assertEqual('--release' in args, mode == 'build')
                    if mode == 'dev': self.assertEqual((output/'debug/vanelock-service').read_bytes(), source.read_bytes())

    def test_exact_targets_and_evidence(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            self.fixture(root)
            release.generate_manifest(root, 'v0.5.0', 'example/project', 'a'*40)
            manifest = json.loads((root/'latest.json').read_text())
            self.assertEqual(set(manifest['targets']), set(release.TARGETS))
            self.assertEqual(manifest['version'], '0.5.0')
            msi = root/'VaneLock_0.5.0_x64_en-US.msi'
            self.assertEqual(manifest['windowsMsi']['fileName'], msi.name)
            self.assertEqual(manifest['windowsMsi']['sha256'], hashlib.sha256(msi.read_bytes()).hexdigest())
            self.assertTrue(manifest['targets']['windows-x86_64']['fileName'].endswith('-setup.exe'))
            (root/'VaneLock_0.5.0_x64.dmg').write_bytes(b'tampered')
            with self.assertRaises(ValueError):
                release.generate_manifest(root, 'v0.5.0', 'example/project', 'a'*40)

    def test_missing_duplicate_version_or_extra_platform_rejected(self):
        for mutation in ['missing', 'old-version', 'extra-platform', 'wrong-source', 'unverified', 'no-service-ticket']:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as raw:
                root = pathlib.Path(raw)
                self.fixture(root)
                if mutation == 'missing': (root/'VaneLock_0.5.0_x64-setup.exe').unlink()
                if mutation == 'old-version': (root/'VaneLock_0.4.4_x64.dmg').write_bytes(b'old')
                if mutation == 'extra-platform': (root/'VaneLock_0.5.0_arm64-setup.exe').write_bytes(b'extra')
                if mutation in ['wrong-source', 'unverified', 'no-service-ticket']:
                    path = root/'verification-macos-aarch64.json'
                    data = json.loads(path.read_text())
                    if mutation == 'wrong-source': data['commit'] = 'b'*40
                    else: data['checks'].remove('service-notary' if mutation == 'no-service-ticket' else 'dmg-notary')
                    path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    release.generate_manifest(root, 'v0.5.0', 'example/project', 'a'*40)

    def test_unsigned_and_mixed_mode_handling(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            self.fixture(root)
            for key in ['macos-aarch64', 'macos-x86_64']:
                path = root/f'verification-{key}.json'
                data = json.loads(path.read_text())
                data['signingState'] = 'unsigned'
                data['checks'] = ['app-structure', 'service-hash', 'architecture', 'app-version']
                path.write_text(json.dumps(data))
                if key == 'macos-aarch64':
                    with self.assertRaises(ValueError): release.generate_manifest(root, 'v0.5.0', 'example/project', 'a'*40)
            release.generate_manifest(root, 'v0.5.0', 'example/project', 'a'*40)
            manifest = json.loads((root/'latest.json').read_text())
            self.assertIn('未公证构建', manifest['notes'][1])

    def test_signing_preflight_supports_explicit_modes(self):
        script = pathlib.Path(__file__).with_name('sign-release-dmg.sh')
        base = {'PATH': os.environ['PATH']}
        certificate = {'APPLE_CERTIFICATE': 'placeholder', 'APPLE_CERTIFICATE_PASSWORD': 'placeholder', 'APPLE_SIGNING_IDENTITY': 'placeholder'}
        cases = [({}, True), ({'APPLE_CERTIFICATE': 'placeholder'}, False),
                 (certificate | {'APPLE_ID': 'placeholder', 'APPLE_PASSWORD': 'placeholder', 'APPLE_TEAM_ID': 'placeholder'}, True),
                 (certificate | {'APPLE_API_KEY': 'placeholder', 'APPLE_API_ISSUER': 'placeholder', 'APPLE_API_KEY_PATH': 'placeholder'}, True)]
        for env, expected in cases:
            result = subprocess.run(['bash', str(script), '--check'], env=base | env, capture_output=True)
            self.assertEqual(result.returncode == 0, expected)

    def test_tag_source_and_all_versions_must_match(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root/'src-tauri').mkdir()
            for file in [root/'package.json', root/'src-tauri/tauri.conf.json']:
                file.write_text('{"version":"0.5.0"}')
            (root/'Cargo.toml').write_text('[workspace.package]\nversion = "0.5.0"\n')
            with patch.object(release, 'git', return_value='a'*40):
                self.assertEqual(release.verify_source(root, 'v0.5.0', 'a'*40), 'a'*40)
                with self.assertRaises(ValueError): release.verify_source(root, 'v0.5.0', 'b'*40)
                (root/'package.json').write_text('{"version":"0.4.4"}')
                with self.assertRaises(ValueError): release.verify_source(root, 'v0.5.0')
            with patch.object(release, 'git', side_effect=['a'*40, 'b'*40]):
                with self.assertRaises(ValueError): release.verify_source(root, 'v0.5.0')
            with self.assertRaises(ValueError): release.verify_source(root, '../branch')

if __name__ == '__main__': unittest.main()
