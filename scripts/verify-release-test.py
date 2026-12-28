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

    def test_exact_targets_and_evidence(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            self.fixture(root)
            release.generate_manifest(root, 'v0.5.0', 'example/project', 'a'*40)
            manifest = json.loads((root/'latest.json').read_text())
            self.assertEqual(set(manifest['targets']), set(release.TARGETS))
            self.assertEqual(manifest['version'], '0.5.0')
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

    def test_unsigned_build_is_explicit_and_mixed_mode_rejected(self):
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
            self.assertEqual(set(manifest['targets']), set(release.TARGETS))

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
