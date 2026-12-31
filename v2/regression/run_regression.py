#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0 lightweight real-challenge regression runner.

Usage (from repository root or anywhere):
    python v2/regression/run_regression.py
    python v2/regression/run_regression.py --filter web,pwn
    python v2/regression/run_regression.py --report report.json --md RESULTS.md

The runner is stdlib-only.  It:
  1. validates the manifest asset list (sha256, size, and <= 100 MiB total);
  2. runs `ctfkit-core plan ... --json` for each challenge;
  3. for pwn challenges first asserts the `pwn_strategy` decision phase, then
     re-runs with `--choose <option>` and asserts the generated template;
  4. for web challenges starts the offline local harness on an ephemeral
     127.0.0.1 port, runs the sqli/lfi plan with `--authorize`, then stops it;
  5. exits 0 only when every selected challenge passes.
"""
import argparse
import datetime
import fnmatch
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_REPO = HERE.parent.parent
DEFAULT_MANIFEST = HERE / "manifest.json"
MAX_ASSET_BYTES = 100 * 1024 * 1024


def eprint(*a):
    print(*a, file=sys.stderr)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def find_core(repo, explicit):
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise SystemExit("core binary not found: %s" % p)
        return p.resolve()
    names = ["ctfkit-core.exe", "ctfkit-core"] if os.name == "nt" else ["ctfkit-core", "ctfkit-core.exe"]
    for sub in ("debug", "release"):
        for name in names:
            p = repo / "v2" / "core" / "target" / sub / name
            if p.is_file():
                return p.resolve()
    raise SystemExit(
        "ctfkit-core binary not found under %s/v2/core/target/{debug,release}; "
        "build it with `cargo build --manifest-path v2/core/Cargo.toml` or pass --core PATH" % repo
    )


def git_info(repo):
    out = {"commit": None, "branch": None, "dirty": None}
    try:
        out["commit"] = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], stderr=subprocess.DEVNULL
        ).decode().strip()
        out["branch"] = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"], stderr=subprocess.DEVNULL
        ).decode().strip()
        st = subprocess.check_output(
            ["git", "-C", str(repo), "status", "--porcelain"], stderr=subprocess.DEVNULL
        ).decode()
        out["dirty"] = bool(st.strip())
    except Exception:
        pass
    return out


def validate_manifest(manifest, reg_dir):
    errors = []
    challenges = manifest.get("challenges")
    if not isinstance(challenges, list) or not challenges:
        return ["manifest.challenges is empty or invalid"], {"files": 0, "bytes": 0}
    ids = set()
    seen = {}
    reg_root = reg_dir.resolve()
    for c in challenges:
        cid = c.get("id") or "<missing-id>"
        if cid in ids:
            errors.append("duplicate challenge id: %s" % cid)
        ids.add(cid)
        files = c.get("files") or []
        sha_map = c.get("sha256") or {}
        if not files:
            errors.append("%s: no files listed" % cid)
        csize = 0
        for rel in files:
            p = (reg_dir / rel).resolve()
            try:
                p.relative_to(reg_root)
            except ValueError:
                errors.append("%s: file escapes regression dir: %s" % (cid, rel))
                continue
            if not p.is_file():
                errors.append("%s: missing file: %s" % (cid, rel))
                continue
            data_len = p.stat().st_size
            csize += data_len
            seen[rel] = data_len
            expect_sha = sha_map.get(rel)
            if not expect_sha:
                errors.append("%s: no sha256 for %s" % (cid, rel))
            elif sha256_file(p) != expect_sha:
                errors.append("%s: sha256 mismatch for %s" % (cid, rel))
        if c.get("size_bytes") is not None and c.get("size_bytes") != csize:
            errors.append("%s: size_bytes mismatch (%s != %s)" % (cid, c.get("size_bytes"), csize))
        mode = c.get("mode")
        if mode in ("attachment", "decision"):
            att = c.get("attachment")
            if not att or att not in files:
                errors.append("%s: attachment missing or not listed in files" % cid)
        elif mode == "target":
            h = c.get("harness")
            if not h or h not in files:
                errors.append("%s: harness missing or not listed in files" % cid)
            if not c.get("type"):
                errors.append("%s: target mode requires type" % cid)
        else:
            errors.append("%s: unknown mode %r" % (cid, mode))
        if mode == "decision":
            dec = c.get("decision") or {}
            if not dec.get("choose"):
                errors.append("%s: decision.choose missing" % cid)
            elif dec.get("choose") not in ((c.get("expected") or {}).get("decision") or {}).get("options", []):
                errors.append("%s: decision.choose not in expected decision options" % cid)
    total = sum(seen.values())
    max_bytes = manifest.get("max_total_bytes", MAX_ASSET_BYTES)
    if total > MAX_ASSET_BYTES or total > max_bytes:
        errors.append("asset byte budget exceeded: %d > %d" % (total, min(MAX_ASSET_BYTES, max_bytes)))
    declared = manifest.get("totals") or {}
    if declared.get("asset_files") is not None and declared.get("asset_files") != len(seen):
        errors.append("manifest.totals.asset_files mismatch: %s != %s" % (declared.get("asset_files"), len(seen)))
    if declared.get("asset_bytes") is not None and declared.get("asset_bytes") != total:
        errors.append("manifest.totals.asset_bytes mismatch: %s != %s" % (declared.get("asset_bytes"), total))
    if declared.get("challenges") is not None and declared.get("challenges") != len(challenges):
        errors.append("manifest.totals.challenges mismatch: %s != %s" % (declared.get("challenges"), len(challenges)))
    return errors, {"files": len(seen), "bytes": total}


def select_challenges(challenges, filter_arg):
    if not filter_arg:
        return challenges
    tokens = [t.strip().lower() for t in filter_arg.replace(";", ",").split(",") if t.strip()]
    out = []
    for c in challenges:
        hay = " ".join(str(c.get(k, "")) for k in ("id", "direction", "title", "event")).lower()
        for t in tokens:
            if fnmatch.fnmatch(str(c.get("id", "")).lower(), t) or t in hay:
                out.append(c)
                break
    return out


def run_core_plan(core, repo, plan_args, timeout):
    cmd = [str(core), "--repo", str(repo), "plan"] + [str(a) for a in plan_args] + ["--json"]
    started = time.time()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("ctfkit-core plan timed out after %ss: %s" % (timeout, " ".join(cmd))) from exc
    stdout = proc.stdout.decode("utf-8", "replace")
    stderr = proc.stderr.decode("utf-8", "replace")
    idx = stdout.find("{")
    if idx < 0:
        raise RuntimeError(
            "ctfkit-core produced no JSON (exit=%s)\nstdout tail: %s\nstderr tail: %s"
            % (proc.returncode, stdout[-600:], stderr[-600:])
        )
    try:
        data, _end = json.JSONDecoder().raw_decode(stdout[idx:])
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "failed to parse ctfkit-core JSON (exit=%s): %s\nstdout tail: %s"
            % (proc.returncode, exc, stdout[-600:])
        ) from exc
    return data, proc.returncode, time.time() - started, cmd


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


class HarnessProcess(object):
    def __init__(self, script, port):
        self.script = Path(script)
        self.port = port
        self.proc = None
        self.stdout = None
        self.stderr = None

    def __enter__(self):
        self.proc = subprocess.Popen(
            [sys.executable, str(self.script), "--port", str(self.port)],
            cwd=str(self.script.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 10.0
        last_err = None
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.stderr else ""
                raise RuntimeError(
                    "web harness exited early (code=%s): %s" % (self.proc.returncode, err[-500:])
                )
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.3):
                    return self
            except OSError as exc:
                last_err = exc
                time.sleep(0.05)
        self._stop()
        raise RuntimeError("web harness did not open port %d within 10s: %s" % (self.port, last_err))

    def _stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        if self.proc:
            try:
                self.stdout = self.proc.stdout.read().decode("utf-8", "replace") if self.proc.stdout else ""
                self.stderr = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.stderr else ""
            except Exception:
                pass
            for stream in (self.proc.stdout, self.proc.stderr):
                try:
                    if stream:
                        stream.close()
                except Exception:
                    pass

    def __exit__(self, exc_type, exc, tb):
        self._stop()
        return False


def _subst_port(value, port):
    if port is None:
        return value
    if isinstance(value, str):
        return value.replace("{port}", str(port))
    if isinstance(value, list):
        return [_subst_port(v, port) for v in value]
    if isinstance(value, dict):
        return {k: _subst_port(v, port) for k, v in value.items()}
    return value


def _add_check(checks, name, ok, expected, actual):
    checks.append({"check": name, "ok": bool(ok), "expected": expected, "actual": actual})


def assert_plan(data, expected, port=None):
    """Return (checks, observed) for one plan JSON document."""
    exp = _subst_port(expected, port)
    plan = data.get("plan") or {}
    ws = data.get("workspace") or {}
    facts = ws.get("facts_map") or {}
    actions = ws.get("actions") or []
    artifacts = ws.get("artifacts") or []
    checks = []
    observed = {
        "status": plan.get("status"),
        "chain": (plan.get("detected") or {}).get("chain"),
        "flag": plan.get("flag") or None,
        "actions": ["%s:%s" % (a.get("tool"), a.get("status")) for a in actions],
        "artifacts": [
            a.get("path") if isinstance(a, dict) else a for a in artifacts
        ],
    }

    _add_check(checks, "status", plan.get("status") == exp.get("status"), exp.get("status"), plan.get("status"))
    if exp.get("chain") is not None:
        chain = (plan.get("detected") or {}).get("chain")
        _add_check(checks, "chain", chain == exp.get("chain"), exp.get("chain"), chain)
    if "flag" in exp:
        _add_check(checks, "flag", (plan.get("flag") or None) == exp.get("flag"), exp.get("flag"), plan.get("flag") or None)
    elif exp.get("status") in ("done", "needs_decision"):
        _add_check(checks, "no_false_flag", not (plan.get("flag") or None), None, plan.get("flag") or None)

    if exp.get("decision"):
        d_exp = exp["decision"]
        dec = plan.get("decision") or {}
        opts = [o.get("id") for o in (dec.get("options") or []) if isinstance(o, dict)]
        _add_check(checks, "decision.id", dec.get("id") == d_exp.get("id"), d_exp.get("id"), dec.get("id"))
        want_opts = d_exp.get("options") or []
        _add_check(checks, "decision.options", all(o in opts for o in want_opts), want_opts, opts)

    for key, want in (exp.get("facts") or {}).items():
        got = facts.get(key)
        _add_check(checks, "facts[%s]" % key, got == want, want, got)

    for key, needles in (exp.get("facts_contains") or {}).items():
        got = str(facts.get(key, ""))
        if isinstance(needles, str):
            needles = [needles]
        missing = [n for n in needles if n not in got]
        _add_check(checks, "facts_contains[%s]" % key, not missing, needles, got)

    ok_actions = {a.get("tool") for a in actions if a.get("status") == "ok"}
    present_actions = {a.get("tool") for a in actions}
    for tool in (exp.get("actions_include") or []):
        _add_check(checks, "action_ok[%s]" % tool, tool in ok_actions, "ok", "ok" if tool in ok_actions else ("failed-only" if tool in present_actions else "missing"))
    for tool in (exp.get("actions_present") or []):
        _add_check(checks, "action_present[%s]" % tool, tool in present_actions, "present", "present" if tool in present_actions else "missing")

    art_paths = [a.get("path") if isinstance(a, dict) else a for a in artifacts]
    for rel in (exp.get("artifacts_include") or []):
        _add_check(checks, "artifact[%s]" % rel, rel in art_paths, rel, art_paths)

    return checks, observed


def run_one(ch, ctx):
    cid = ch["id"]
    mode = ch["mode"]
    repo = ctx["repo"]
    core = ctx["core"]
    reg_dir = ctx["reg_dir"]
    timeout = ctx["timeout"]
    result = {
        "id": cid,
        "direction": ch.get("direction"),
        "title": ch.get("title"),
        "event": ch.get("event"),
        "category": ch.get("category"),
        "mode": mode,
        "passed": False,
        "duration_ms": 0,
        "phases": [],
        "error": None,
    }
    t0 = time.time()
    try:
        if mode in ("attachment", "decision"):
            att = (reg_dir / ch["attachment"]).resolve()
            base_args = ["--attachment", str(att), "--type", ch.get("type", "auto")]
            if mode == "attachment":
                data, rc, dur, _cmd = run_core_plan(core, repo, base_args, timeout)
                checks, observed = assert_plan(data, ch["expected"])
                phase = {
                    "phase": "plan",
                    "exit_code": rc,
                    "duration_ms": int(dur * 1000),
                    "passed": all(c["ok"] for c in checks),
                    "checks": checks,
                }
                result["phases"].append(phase)
                result["observed"] = observed
            else:
                # phase 1: must stop at pwn_strategy decision
                data, rc, dur, _cmd = run_core_plan(core, repo, base_args, timeout)
                checks, observed = assert_plan(data, ch["expected"])
                result["phases"].append({
                    "phase": "decision",
                    "exit_code": rc,
                    "duration_ms": int(dur * 1000),
                    "passed": all(c["ok"] for c in checks),
                    "checks": checks,
                })
                result["observed"] = observed
                if all(c["ok"] for c in checks):
                    choose = ch["decision"]["choose"]
                    data2, rc2, dur2, _cmd2 = run_core_plan(core, repo, base_args + ["--choose", choose], timeout)
                    checks2, observed2 = assert_plan(data2, ch["decision"]["expected"])
                    result["phases"].append({
                        "phase": "after_choose",
                        "choose": choose,
                        "exit_code": rc2,
                        "duration_ms": int(dur2 * 1000),
                        "passed": all(c["ok"] for c in checks2),
                        "checks": checks2,
                    })
                    result["observed"] = observed2
        elif mode == "target":
            port = free_port()
            script = (reg_dir / ch["harness"]).resolve()
            target_url = "http://127.0.0.1:%d%s" % (port, ch["target_path"])
            args = [
                "--target", target_url,
                "--type", ch["type"],
                "--authorize",
                "--budget-requests", str(ch.get("budget_requests", 30)),
                "--budget-seconds", str(ch.get("budget_seconds", 60)),
            ]
            with HarnessProcess(script, port) as hp:
                data, rc, dur, _cmd = run_core_plan(core, repo, args, timeout)
                checks, observed = assert_plan(data, ch["expected"], port=port)
                hp._stop()
            result["phases"].append({
                "phase": "web_plan",
                "target": ch["target_path"],
                "exit_code": rc,
                "duration_ms": int(dur * 1000),
                "passed": all(c["ok"] for c in checks),
                "checks": checks,
            })
            result["observed"] = observed
        else:
            raise RuntimeError("unknown mode: %s" % mode)
        result["passed"] = bool(result["phases"]) and all(p["passed"] for p in result["phases"])
    except Exception as exc:
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
        result["traceback_tail"] = traceback.format_exc().splitlines()[-6:]
    result["duration_ms"] = int((time.time() - t0) * 1000)
    return result


def baseline_label(ch):
    exp = ch.get("expected") or {}
    if ch.get("mode") == "decision":
        dec = ch.get("decision") or {}
        return "needs_decision(%s) → done(choose=%s)" % ((exp.get("decision") or {}).get("id", ""), dec.get("choose", ""))
    if exp.get("flag"):
        return "%s + flag" % exp.get("status")
    if exp.get("facts"):
        keys = list(exp["facts"].keys())
        return "%s + %d facts(%s)" % (exp.get("status"), len(keys), ", ".join(keys[:3]))
    return str(exp.get("status"))


def observed_label(res):
    if res.get("error"):
        return "ERROR: " + res["error"].splitlines()[0][:120]
    parts = []
    if res.get("phases"):
        obs = res.get("observed") or {}
        parts.append("status=%s" % obs.get("status"))
        if obs.get("chain"):
            parts.append("chain=%s" % obs["chain"])
        if obs.get("flag"):
            parts.append("flag=%s" % obs["flag"])
        if any(not p.get("passed") for p in res["phases"]):
            for p in res["phases"]:
                for c in p.get("checks", []):
                    if not c.get("ok"):
                        parts.append("FAIL[%s.%s exp=%r got=%r]" % (p.get("phase"), c.get("check"), c.get("expected"), c.get("actual")))
    return "; ".join(parts) if parts else "-"


def write_markdown(path, report, manifest):
    lines = []
    lines.append("# CTFkit 2.0 真题回归集结果")
    lines.append("")
    lines.append("- 生成时间（UTC）：%s" % report["started_at"])
    lines.append("- 套件：`%s` v%s（schema %s）" % (manifest.get("name"), manifest.get("version"), manifest.get("schema")))
    lines.append("- 资产校验：%d 题 / %d 文件 / %s B（%.2f MB）/ 上限 %s B（100 MB）" % (
        report["totals"]["challenges_total"],
        report["totals"]["asset_files"],
        format(report["totals"]["asset_bytes"], ","),
        report["totals"]["asset_bytes"] / 1048576.0,
        format(report["totals"].get("max_total_bytes", MAX_ASSET_BYTES), ","),
    ))
    lines.append("- 本次执行：%d 题，**%d 通过 / %d 失败**，耗时 %.2fs" % (
        report["totals"]["challenges_run"],
        report["totals"]["passed"],
        report["totals"]["failed"],
        report.get("duration_ms", 0) / 1000.0,
    ))
    if report.get("filter"):
        lines.append("- 过滤条件：`%s`" % report["filter"])
    lines.append("")
    lines.append("## 结果明细")
    lines.append("")
    lines.append("| 方向 | 题目（赛事） | 模式 | 预期基线 | 实测摘要 | 结果 | 耗时(ms) |")
    lines.append("|---|---|---|---|---|---|---|")
    by_id = {c["id"]: c for c in manifest["challenges"]}
    for r in report["results"]:
        ch = by_id.get(r["id"], {})
        title = "%s（%s）" % (ch.get("title"), ch.get("event"))
        if ch.get("mode") == "target":
            mode = "target:%s" % ch.get("type")
        elif ch.get("mode") == "decision":
            mode = "decision"
        else:
            mode = "attachment:%s" % ch.get("type", "auto")
        obs = observed_label(r).replace("|", "\\|")
        lines.append("| %s | %s | %s | %s | %s | %s | %d |" % (
            ch.get("direction", r.get("direction")),
            title,
            mode,
            baseline_label(ch).replace("|", "\\|"),
            obs,
            "✅ PASS" if r.get("passed") else "❌ FAIL",
            r.get("duration_ms", 0),
        ))
    lines.append("")
    lines.append("## 口径说明")
    lines.append("")
    lines.append("- 回归基于 `ctfkit-core plan --json` 的确定性断言：`status`、`chain`、`flag`（如有）、`facts_map` 关键事实、关键 action 及 Pwn 模板产物；不依赖 LLM 或网络。")
    lines.append("- Pwn 为两段式：先断言 `needs_decision` + `pwn_strategy` 三个选项，再用 `--choose` 断言 `done` 与 `scripts/exp.py` 产物。")
    lines.append("- Web 为离线本地 replay harness（仅监听 `127.0.0.1` 临时端口，约 1 秒内结束）；原题来源、动态 flag 固定方式与许可说明见 `README.md` 与 `manifest.json`。")
    lines.append("- 完整来源、commit、sha256 与每题备注见 `manifest.json`；机器可读结果可由 `--report` 输出。")
    lines.append("")
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description="CTFkit 2.0 real-challenge regression runner")
    ap.add_argument("--repo", default=str(DEFAULT_REPO), help="ctfkit repository root (default: %(default)s)")
    ap.add_argument("--core", default=None, help="ctfkit-core binary path (default: auto-detect debug/release)")
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST), help="manifest.json path")
    ap.add_argument("--filter", default="", help="comma-separated direction/id substrings or globs (e.g. web,pwn)")
    ap.add_argument("--list", action="store_true", help="list challenges and exit")
    ap.add_argument("--timeout", type=int, default=180, help="per-plan timeout seconds (default: 180)")
    ap.add_argument("--report", default=None, help="write JSON report to this path")
    ap.add_argument("--md", default=None, help="write Markdown report to this path")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    reg_dir = HERE
    manifest_path = Path(args.manifest).resolve()
    if not manifest_path.is_file():
        raise SystemExit("manifest not found: %s" % manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    errors, asset_stats = validate_manifest(manifest, reg_dir)
    if errors:
        eprint("Manifest validation FAILED:")
        for e in errors:
            eprint("  - " + e)
        return 1
    selected = select_challenges(manifest["challenges"], args.filter)
    if args.list:
        for c in selected:
            print("%-42s %-8s %s" % (c["id"], c.get("direction"), c.get("title")))
        print("total: %d challenge(s), %d asset file(s), %d bytes" % (len(selected), asset_stats["files"], asset_stats["bytes"]))
        return 0
    if not selected:
        eprint("no challenges matched filter: %r" % args.filter)
        return 2
    core = find_core(repo, args.core)
    ctx = {"repo": repo, "core": core, "reg_dir": reg_dir, "timeout": args.timeout}
    started_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    results = []
    print("CTFkit 2.0 regression: %d challenge(s), core=%s" % (len(selected), core))
    for ch in selected:
        res = run_one(ch, ctx)
        results.append(res)
        mark = "PASS" if res["passed"] else "FAIL"
        extra = ""
        if not res["passed"]:
            if res.get("error"):
                extra = " error=" + res["error"].splitlines()[0][:160]
            else:
                bad = []
                for p in res.get("phases", []):
                    for c in p.get("checks", []):
                        if not c.get("ok"):
                            bad.append("%s.%s exp=%r got=%r" % (p.get("phase"), c.get("check"), c.get("expected"), c.get("actual")))
                extra = " " + "; ".join(bad[:2])[:240]
        print("  [%s] %-42s %5dms%s" % (mark, ch["id"], res["duration_ms"], extra))
    duration_ms = int((time.time() - t0) * 1000)
    passed = sum(1 for r in results if r["passed"])
    failed = len(results) - passed
    report = {
        "schema": 1,
        "suite": manifest.get("name"),
        "suite_version": manifest.get("version"),
        "started_at": started_at,
        "duration_ms": duration_ms,
        "filter": args.filter or None,
        "core": str(core),
        "repo": str(repo),
        "git": git_info(repo),
        "totals": {
            "challenges_total": len(manifest["challenges"]),
            "challenges_run": len(results),
            "passed": passed,
            "failed": failed,
            "asset_files": asset_stats["files"],
            "asset_bytes": asset_stats["bytes"],
            "max_total_bytes": manifest.get("max_total_bytes", MAX_ASSET_BYTES),
        },
        "results": results,
    }
    print("Summary: %d/%d passed, asset %d files / %d bytes (%.2f MB), %.2fs" % (
        passed, len(results), asset_stats["files"], asset_stats["bytes"], asset_stats["bytes"] / 1048576.0, duration_ms / 1000.0
    ))
    if args.report:
        rp = Path(args.report)
        if not rp.is_absolute():
            rp = Path.cwd() / rp
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("JSON report: %s" % rp)
    if args.md:
        mp = Path(args.md)
        if not mp.is_absolute():
            mp = Path.cwd() / mp
        write_markdown(mp, report, manifest)
        print("Markdown report: %s" % mp)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
