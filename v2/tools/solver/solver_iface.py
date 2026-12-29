#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0 beta2 求解器接口：z3 / sympy / 约束建模 / 符号执行。

用途：
- 给 Plan 引擎及后续 Crypto / Reverse / Pwn 方向包复用的统一约束求解入口；
- 依赖按插件包声明：crypto/reverse/pwn/misc 的 python_deps 声明 z3-solver / sympy；
- 缺失依赖时返回可执行的安装引导（pip install ...），不崩溃；
- 协议：stdin JSON -> stdout JSON
  {"kind":"probe"}
  {"kind":"solve","backend":"auto|z3|sympy","smt2":"(declare-const x Int) ..."}
  {"kind":"solve","equations":["x**2 - 4 = 0"],"variables":["x"]}
  {"kind":"solve","statements":["a = x + 1","b = a * 2"],"target":"b","assignments":{"x":3}}
"""
import importlib.util
import json
import sys

INSTALL_HINT = "pip install z3-solver sympy（z3-solver 用于 SMT/约束，sympy 用于方程/符号执行）"
DECLARED_BY = ["crypto", "reverse", "pwn", "misc"]


def _probe_one(name, mod_name):
    found = importlib.util.find_spec(mod_name) is not None
    version = None
    if found:
        try:
            mod = __import__(mod_name)
            version = getattr(mod, "get_version_string", lambda: None)() if mod_name == "z3" else getattr(mod, "__version__", None)
        except Exception:  # noqa: BLE001
            version = None
    return {"found": found, "module": mod_name, "version": version, "install_hint": None if found else f"pip install {mod_name}"}


def probe():
    z3 = _probe_one("z3", "z3")
    sympy = _probe_one("sympy", "sympy")
    return {
        "ok": True,
        "kind": "probe",
        "backends": {"z3": z3, "sympy": sympy},
        "capabilities": ["z3.smt2", "sympy.equations", "symbolic.straightline"],
        "declared_by": DECLARED_BY,
        "install_hint": INSTALL_HINT,
        "available": bool(z3["found"] or sympy["found"]),
    }


def _solve_z3(smt2):
    if not smt2:
        return {"ok": False, "backend": "z3", "error": "缺少 smt2 约束文本", "install_hint": INSTALL_HINT}
    try:
        import z3  # type: ignore
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "backend": "z3", "available": False, "error": f"z3 未安装: {e}", "install_hint": "pip install z3-solver"}
    try:
        solver = z3.Solver()
        solver.add(z3.parse_smt2_string(smt2))
        status = str(solver.check())
        out = {"ok": True, "backend": "z3", "status": status, "solution": {}, "constraints": smt2}
        if status == "sat":
            model = solver.model()
            sol = {}
            for d in model.decls():
                sol[str(d.name())] = str(model[d])
            out["solution"] = sol
        return out
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "backend": "z3", "error": f"z3 求解失败: {e}", "install_hint": INSTALL_HINT}


def _normalize_equations(equations):
    exprs = []
    for eq in equations:
        s = str(eq).strip()
        if not s:
            continue
        if "=" in s and "==" not in s:
            left, right = s.split("=", 1)
            exprs.append(f"({left}) - ({right})")
        else:
            exprs.append(s)
    return exprs


def _solve_sympy_equations(equations, variables):
    try:
        import sympy as sp  # type: ignore
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "backend": "sympy", "available": False, "error": f"sympy 未安装: {e}", "install_hint": "pip install sympy"}
    try:
        varnames = [str(v) for v in variables] if variables else ["x"]
        syms = sp.symbols(varnames)
        exprs = [sp.sympify(e, locals=dict(zip(varnames, syms if isinstance(syms, tuple) else (syms,)))) for e in _normalize_equations(equations)]
        sols = sp.solve(exprs, syms if isinstance(syms, tuple) else (syms,), dict=True)
        solution = [{str(k): str(v) for k, v in sol.items()} for sol in sols]
        return {"ok": True, "backend": "sympy", "status": "sat" if solution else "unsat", "solutions": solution}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "backend": "sympy", "error": f"sympy 求解失败: {e}", "install_hint": INSTALL_HINT}


def _solve_symbolic(statements, target, assignments):
    try:
        import sympy as sp  # type: ignore
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "backend": "sympy", "available": False, "error": f"sympy 未安装: {e}", "install_hint": "pip install sympy"}
    try:
        env = {}
        for s in statements or []:
            line = str(s).strip()
            if not line or "=" not in line:
                continue
            name, rhs = line.split("=", 1)
            env[name.strip()] = sp.sympify(rhs.strip(), locals=env)
        tgt = target or (list(env.keys())[-1] if env else None)
        if not tgt or tgt not in env:
            return {"ok": False, "backend": "sympy", "error": f"符号执行目标不存在: {tgt}"}
        expr = env[tgt]
        symbolic_expr = str(expr)
        result = expr
        if assignments:
            subs = {sp.Symbol(k): sp.sympify(v) for k, v in assignments.items()}
            result = sp.simplify(expr.subs(subs))
        return {"ok": True, "backend": "sympy", "status": "sat", "target": tgt, "symbolic": symbolic_expr, "result": str(result)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "backend": "sympy", "error": f"符号执行失败: {e}", "install_hint": INSTALL_HINT}


def solve(req):
    backend = str(req.get("backend") or "auto").lower()
    if req.get("smt2"):
        if backend in ("auto", "z3"):
            return _solve_z3(req.get("smt2"))
        if backend == "sympy":
            return {"ok": False, "error": "smt2 约束请使用 z3 后端"}
    if req.get("equations") is not None:
        return _solve_sympy_equations(req.get("equations") or [], req.get("variables") or ["x"])
    if req.get("statements") is not None:
        return _solve_symbolic(req.get("statements") or [], req.get("target"), req.get("assignments") or {})
    # 约束建模：支持 variables + constraints(字符串表达式，AND 关系)
    if req.get("constraints"):
        constraints = req.get("constraints") or []
        variables = req.get("variables") or ["x"]
        if all(isinstance(c, str) and "=" in c for c in constraints):
            return _solve_sympy_equations(constraints, variables)
        return {"ok": False, "error": "无法识别 constraints 形式；可传 equations 或 smt2", "install_hint": INSTALL_HINT}
    return {"ok": False, "error": "缺少求解规格（smt2 / equations / statements / constraints）", "install_hint": INSTALL_HINT}


def main():
    raw = sys.stdin.read() if not sys.stdin.isatty() else "{}"
    try:
        req = json.loads(raw) if raw.strip() else {}
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": f"请求不是合法 JSON: {e}"}, ensure_ascii=False))
        return
    kind = str(req.get("kind") or "solve").lower()
    out = probe() if kind == "probe" else solve(req)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
