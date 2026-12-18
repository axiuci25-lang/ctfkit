#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""swagger_parse.py — Swagger 2.0 / OpenAPI 3 文档（JSON）解析摘要（CTFkit 原创 · web 扩展 · 第 12 轮）

拿到 swagger.json / openapi.json：列出 base URL、全部端点（method + path + summary）、
每个端点的参数（name/in/required），以及去重后的参数名清单 —— API 资产侦察第一步。

用法示例：
    python scripts/web/21_extra/swagger_parse.py --file swagger.json
"""
import argparse
import json
import sys

METHODS = ("get", "post", "put", "delete", "patch", "head", "options")


def main():
    ap = argparse.ArgumentParser(description="解析 Swagger 2.0 / OpenAPI 3 JSON：基础 URL、端点列表（method/path/summary）、参数（name/in/required）",
                                 epilog="示例: swagger_parse.py --file swagger.json")
    ap.add_argument("--file", required=True, help="swagger/openapi JSON 文件路径")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        with open(a.file, encoding="utf-8") as f:
            doc = json.load(f)
    except Exception as e:
        msg = "读不到或不是 JSON: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if not isinstance(doc, dict) or not ("swagger" in doc or "openapi" in doc):
        msg = "不像 swagger/openapi 文档（没有 swagger/openapi 字段）"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    version = str(doc.get("swagger") or doc.get("openapi") or "")
    title = str((doc.get("info") or {}).get("title", ""))
    if "swagger" in doc:
        host = str(doc.get("host", ""))
        base_path = str(doc.get("basePath", ""))
        base_url = (("http://" + host) if host else "") + base_path
    else:
        servers = doc.get("servers") or [{}]
        base_url = str((servers[0] or {}).get("url", ""))
    endpoints, param_names = [], []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for m in METHODS:
            op = item.get(m)
            if not isinstance(op, dict):
                continue
            params = []
            for p in list(shared) + list(op.get("parameters") or []):
                if not isinstance(p, dict):
                    continue
                if "name" not in p:
                    continue
                rec = {"name": p.get("name"), "in": p.get("in", "")}
                if p.get("required"):
                    rec["required"] = True
                params.append(rec)
                if rec["name"] not in param_names:
                    param_names.append(rec["name"])
            endpoints.append({"method": m.upper(), "path": path, "summary": str(op.get("summary", "")), "params": params})
    out = {"ok": True, "spec_version": version, "title": title, "base_url": base_url,
           "path_count": len(doc.get("paths") or {}), "endpoint_count": len(endpoints),
           "endpoints": endpoints, "param_names": param_names}
    log = ["[swagger] %s  %s  version=%s  base=%s" % (title, a.file, version, base_url),
           "  路径 %d 条 / 端点 %d 个；参数名: %s" % (out["path_count"], len(endpoints), ", ".join(param_names) or "-")]
    for ep in endpoints[:60]:
        ps = ", ".join("%s(%s%s)" % (p["name"], p["in"], "*" if p.get("required") else "") for p in ep["params"])
        log.append("  %-6s %-30s %s  %s" % (ep["method"], ep["path"], ep["summary"] or "", ps))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())