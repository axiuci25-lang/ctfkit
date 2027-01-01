#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""构建 CTFkit 2.0 发布用方向包与离线全量包。

读取 v2/manifest/manifest.v2.json 的版本与包声明，按包方向收集运行所需文件，
输出可重复构建的 zip，并生成包 SHA-256 映射（可选回填 manifest 哈希来源）。

用法：
    python v2/packaging/build_release_packages.py --out dist/releases/2.1.0-beta2
    python v2/packaging/build_release_packages.py --out ... --write-manifest-hashes
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
V2 = HERE.parent
REPO = V2.parent
MANIFEST = V2 / "manifest" / "manifest.v2.json"
SHA_SOURCE = V2 / "manifest" / "package_sha256.json"
ZIP_DATE = (2027, 1, 1, 0, 0, 0)

# 包 id -> 相对仓库根目录的打包项（目录递归、文件单收）
PACKAGE_PATHS: dict[str, list[str]] = {
    "core": [
        "scripts/manifest.json",
        "scripts/_dicts.py",
        "scripts/dicts",
        "v2/sidecar/ctfkit_sidecar.py",
        "v2/tools/npu/npu_backend.py",
        "v2/tools/solver/solver_iface.py",
        "recipes",
        "README.md",
        "LICENSE",
    ],
    "web": ["scripts/web", "v2/tools/web"],
    "pwn": ["scripts/pwn", "scripts/kernel", "v2/tools/pwn", "v2/tools/kernel"],
    "crypto": ["scripts/crypto"],
    "reverse": ["scripts/reverse", "v2/tools/reverse"],
    "misc": ["scripts/misc", "scripts/forensics"],
    "traffic": ["scripts/traffic"],
    "ai-security": ["scripts/ai_security"],
    "academy": ["scripts/academy", "scripts/web/lab"],
    "cloud": ["scripts/cloud"],
    "chain": ["scripts/blockchain"],
    "mobile": ["scripts/mobile"],
    "ops": ["scripts/automation"],
    "full-offline": ["scripts", "v2/tools", "v2/sidecar", "recipes", "README.md", "LICENSE"],
}

EXCLUDE_PARTS = {"__pycache__", ".DS_Store", "Thumbs.db"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo"}


def collect_files(entries: list[str]) -> list[tuple[str, Path]]:
    """返回 (zip 内相对路径, 源文件路径) 列表，去重并按路径排序。"""
    collected: dict[str, Path] = {}
    for entry in entries:
        src = REPO / entry
        if not src.exists():
            raise SystemExit(f"[!] 打包项不存在: {entry}")
        if src.is_file():
            files = [src]
        else:
            files = sorted(p for p in src.rglob("*") if p.is_file())
        for path in files:
            rel_parts = path.relative_to(REPO).parts
            if any(part in EXCLUDE_PARTS for part in rel_parts) or path.suffix in EXCLUDE_SUFFIXES:
                continue
            rel = path.relative_to(REPO).as_posix()
            collected[rel] = path
    if not collected:
        raise SystemExit(f"[!] 打包项为空: {entries}")
    return sorted(collected.items())


def build_zip(out_path: Path, files: list[tuple[str, Path]], pack_meta: dict) -> str:
    payload = json.dumps(pack_meta, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    items: list[tuple[str, bytes]] = [("pack.json", payload)]
    for rel, path in files:
        items.append((rel, path.read_bytes()))

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel, data in items:
            info = zipfile.ZipInfo(rel, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 0
            info.external_attr = 0o644 << 16
            zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    digest = hashlib.sha256()
    with out_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="构建 CTFkit 2.0 发布用方向包与离线全量包")
    ap.add_argument("--out", required=True, help="输出目录")
    ap.add_argument("--write-manifest-hashes", action="store_true",
                    help="将包 SHA-256 写入 v2/manifest/package_sha256.json 作为 manifest 哈希来源")
    args = ap.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    version = manifest["app"]["version"]
    packages = manifest["packages"]
    declared = {p["id"] for p in packages}
    if declared != set(PACKAGE_PATHS):
        missing = sorted(declared - set(PACKAGE_PATHS))
        extra = sorted(set(PACKAGE_PATHS) - declared)
        raise SystemExit(f"[!] 包映射与 manifest 不一致: 缺 {missing} 多 {extra}")

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    assets: dict[str, str] = {}
    summary: list[dict] = []

    for pkg in packages:
        pid = pkg["id"]
        asset = pkg["asset"]
        files = collect_files(PACKAGE_PATHS[pid])
        meta = {
            "id": pid,
            "name": pkg["name"],
            "desc": pkg["desc"],
            "tier": pkg["tier"],
            "directions": pkg["directions"],
            "version": version,
            "file_count": len(files),
        }
        out_path = out_dir / asset
        sha = build_zip(out_path, files, meta)
        assets[asset] = sha
        size = out_path.stat().st_size
        summary.append({"id": pid, "asset": asset, "files": len(files), "bytes": size, "sha256": sha})
        print(f"[+] {asset}  files={len(files)}  bytes={size}  sha256={sha[:16]}…")

    hashes_doc = {"version": version, "assets": assets}
    (out_dir / "package_sha256.json").write_text(
        json.dumps(hashes_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "packages_summary.json").write_text(
        json.dumps({"version": version, "packages": summary}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    if args.write_manifest_hashes:
        SHA_SOURCE.write_text(json.dumps(hashes_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[+] 回填哈希来源: {SHA_SOURCE}")

    total_bytes = sum(x["bytes"] for x in summary)
    print(f"[✓] {version} 共 {len(summary)} 个包，总大小 {total_bytes} B，输出目录: {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
