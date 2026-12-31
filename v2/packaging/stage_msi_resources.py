#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""为 Tauri MSI 准备运行资源暂存目录（排除 docs 等非运行时文件）。

WiX 3.14（zh-CN，代码页 936）无法包含含非 GBK 字符的旧文档文件名；
运行时只需要脚本、契约、sidecar、tools、recipes 与 manifest，
因此将运行时资源复制到 v2/packaging/msi_resources（已 gitignore），
由 tauri.conf.json 的 bundle.resources 映射到安装目录根下对应位置。
"""
from __future__ import annotations

import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
V2 = HERE.parent
REPO = V2.parent
STAGE = HERE / "msi_resources"


def ignore_common(_dir: str, names: list[str]) -> set[str]:
    return {n for n in names if n in {"__pycache__", ".DS_Store", "Thumbs.db"}}


def ignore_scripts(_dir: str, names: list[str]) -> set[str]:
    # scripts 下各方向的历史 docs 含非 GBK 字符文件名，不进入 WiX 3 资源表
    return ignore_common(_dir, names) | {n for n in names if n == "docs"}


def main() -> int:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    STAGE.mkdir(parents=True)

    # scripts 下各方向的 docs/ 是历史文档（含乱码文件名），不进入 MSI 运行时资源
    src_scripts = REPO / "scripts"
    dst_scripts = STAGE / "scripts"
    dst_scripts.mkdir()
    for child in sorted(src_scripts.iterdir()):
        if child.name == "docs":
            continue
        target = dst_scripts / child.name
        if child.is_dir():
            shutil.copytree(child, target, ignore=ignore_scripts)
        else:
            shutil.copy2(child, target)

    shutil.copytree(REPO / "recipes", STAGE / "recipes", ignore=ignore_common)
    shutil.copytree(V2 / "sidecar", STAGE / "v2" / "sidecar", ignore=ignore_common)
    shutil.copytree(V2 / "tools", STAGE / "v2" / "tools", ignore=ignore_common)
    manifest_dst = STAGE / "v2" / "manifest" / "manifest.v2.json"
    manifest_dst.parent.mkdir(parents=True)
    shutil.copy2(V2 / "manifest" / "manifest.v2.json", manifest_dst)

    files = [p for p in STAGE.rglob("*") if p.is_file()]
    total = sum(p.stat().st_size for p in files)
    print(f"[+] stage {STAGE}: {len(files)} files, {total} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
