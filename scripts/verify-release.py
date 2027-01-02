#!/usr/bin/env python3
"""Fail closed on source/tag/version or release artifact inconsistencies."""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import tomllib

TARGETS = {"macos-aarch64": "aarch64.dmg", "macos-x86_64": "x64.dmg", "windows-x86_64": "x64-setup.exe"}

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

def verify_source(root, tag, expected_commit=None):
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("Release tag must be vMAJOR.MINOR.PATCH")
    commit = git(root, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    if commit != git(root, "rev-parse", "HEAD") or (expected_commit and commit != expected_commit):
        raise ValueError("Tag, checked-out source and resolved release commit must match")
    version = tag[1:]
    versions = [json.loads((root / "package.json").read_text())["version"],
                json.loads((root / "src-tauri/tauri.conf.json").read_text())["version"],
                tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]]
    if any(v != version for v in versions):
        raise ValueError("Source versions do not match release tag")
    return commit

def windows_payload_hashes(main):
    # Tauri patches the bundle marker, then restores the original executable
    # between NSIS and WiX. Model that single exact change on the build output.
    # Never normalize or modify the untrusted payload extracted from a package.
    raw = main.read_bytes()
    marker = b"__TAURI_BUNDLE_TYPE_VAR_UNK"
    if raw.count(marker) != 1:
        raise ValueError("Expected one unpatched Tauri bundle marker in the build output")
    offset = raw.index(marker) + len(marker) - 3
    view = memoryview(raw)
    prefix = hashlib.sha256(view[:offset])
    hashes = {}
    for kind, tag in [("nsis", b"NSS"), ("msi", b"MSI")]:
        digest = prefix.copy()
        digest.update(tag)
        digest.update(view[offset + 3:])
        hashes[kind] = digest.hexdigest()
    return hashes

def generate_manifest(directory, tag, repo, commit):
    version = tag[1:]
    expected = {f"VaneLock_{version}_{suffix}" for suffix in TARGETS.values()} | {f"VaneLock_{version}_x64_en-US.msi"}
    actual = {p.name for p in directory.iterdir() if p.suffix in {".dmg", ".exe", ".msi"}}
    if actual != expected:
        raise ValueError(f"Exactly four expected installers required; missing={expected-actual}, unexpected={actual-expected}")
    windows = json.loads((directory / "verification-windows-x86_64.json").read_text())
    windows_names = [f"VaneLock_{version}_x64-setup.exe", f"VaneLock_{version}_x64_en-US.msi"]
    if (windows.get("target") != "windows-x86_64" or windows.get("version") != version
        or windows.get("commit") != commit
        or windows.get("checks") != ["nsis-main-hash", "nsis-app-version", "nsis-no-sidecar",
                                     "msi-main-hash", "msi-app-version", "msi-no-sidecar"]
        or windows.get("artifacts") != [{"fileName": name, "sha256": hashlib.sha256((directory/name).read_bytes()).hexdigest()}
                                       for name in windows_names]):
        raise ValueError("Missing matching Windows installer verification evidence")
    evidence = []
    for key in ("macos-aarch64", "macos-x86_64"):
        entry = json.loads((directory / f"verification-{key}.json").read_text())
        name = f"VaneLock_{version}_{TARGETS[key]}"
        state = entry.get("signingState")
        checks = (["app-signature", "service-signature", "dmg-signature", "app-notary", "main-notary", "service-notary", "dmg-notary"]
                  if state == "signed-notarized" else ["app-structure", "service-hash", "architecture", "app-version"])
        if (state not in {"signed-notarized", "unsigned"} or entry.get("target") != key or entry.get("version") != version
            or entry.get("commit") != commit or entry.get("fileName") != name
            or entry.get("sha256") != hashlib.sha256((directory/name).read_bytes()).hexdigest()
            or entry.get("checks") != checks):
            raise ValueError(f"Missing matching verification evidence for {key}")
        evidence.append(entry)
    states = {entry["signingState"] for entry in evidence}
    if len(states) != 1:
        raise ValueError("Both macOS architectures must use the same declared signing mode")
    signed = states == {"signed-notarized"}
    signing_note = ("macOS 应用、主程序、兼容更新程序与 DMG 已通过匹配发布者的 Developer ID 签名检查；主程序和兼容程序的公证查询、应用和 DMG 的公证票据及 Gatekeeper 检查已通过。"
                    if signed else "macOS：未公证构建。仅验证包结构、版本、架构及兼容程序摘要；未验证 Developer ID 签名、公证或 Gatekeeper 放行。")
    base = f"https://github.com/{repo}/releases/download/{tag}"
    targets = {}
    msi = None
    sums = []
    for name in sorted(expected):
        path = directory / name
        if not 0 < path.stat().st_size <= 256*1024*1024:
            raise ValueError(f"Invalid installer size: {name}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        sums.append(f"{digest}  {name}")
        asset = {"fileName": name, "url": f"{base}/{name}", "size": path.stat().st_size, "sha256": digest}
        if name == windows_names[1]:
            msi = asset
        for target, suffix in TARGETS.items():
            if name == f"VaneLock_{version}_{suffix}":
                targets[target] = asset
    if set(targets) != set(TARGETS) or not msi:
        raise ValueError("The updater manifest must include all three platforms")
    manifest = {"version": version, "releaseDate": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "releasePageUrl": f"https://github.com/{repo}/releases/tag/{tag}",
                "notes": ["Windows 安装包已移除后台服务程序。macOS 保留旧版应用内更新所需的兼容程序。", signing_note],
                "targets": targets, "windowsMsi": msi}
    (directory / "latest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2)+"\n")
    (directory / "SHA256SUMS.txt").write_text("\n".join(sums)+"\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tag", nargs="?")
    parser.add_argument("--windows-payload-hashes", type=pathlib.Path)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    parser.add_argument("--commit")
    parser.add_argument("--assets", type=pathlib.Path)
    parser.add_argument("--repo")
    args = parser.parse_args()
    if args.windows_payload_hashes:
        if args.tag or args.assets or args.repo or args.commit:
            parser.error("Use --windows-payload-hashes separately from release verification")
        print(json.dumps(windows_payload_hashes(args.windows_payload_hashes)))
        raise SystemExit(0)
    if not args.tag:
        parser.error("Release verification requires a tag")
    commit = verify_source(args.root, args.tag, args.commit)
    if args.assets:
        if not args.repo or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
            parser.error("--repo OWNER/REPO required with --assets")
        generate_manifest(args.assets, args.tag, args.repo, commit)
    print(commit)
