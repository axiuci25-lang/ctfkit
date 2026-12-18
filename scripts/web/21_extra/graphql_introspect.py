#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""graphql_introspect.py — GraphQL introspection 查询与摘要（CTFkit 原创 · web 扩展）

向内省端点 POST 标准 introspection 查询，把返回的 __schema 压成摘要：
query/mutation 根类型名、类型数量、每个对象类型的字段名列表（前 10 个）、带参数的字段（可注入点）。
端点关闭了 introspection 会原样返回 errors 提示。

用法示例：
    python scripts/web/21_extra/graphql_introspect.py --url http://127.0.0.1:8899/graphql
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

QUERY = ("{ __schema { queryType { name } mutationType { name } types { kind name "
         "fields { name args { name } type { name kind ofType { name kind } } } } } }")


def main():
    ap = argparse.ArgumentParser(description="向 GraphQL 端点发 introspection 查询并输出 schema 摘要（类型/字段/带参字段）",
                                 epilog="示例: graphql_introspect.py --url http://127.0.0.1:8899/graphql")
    ap.add_argument("--url", required=True, help="GraphQL 端点 URL")
    ap.add_argument("--timeout", type=float, default=6, help="超时秒数（默认 6）")
    ap.add_argument("--max-types", type=int, default=40, help="最多列出多少个对象类型（默认 40）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    body = json.dumps({"query": QUERY}).encode("utf-8")
    r = urllib.request.Request(a.url, data=body, method="POST",
                               headers={"Content-Type": "application/json", "User-Agent": "CTFkit-gql/1.0"})
    try:
        with urllib.request.urlopen(r, timeout=a.timeout) as resp:
            status = resp.status
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status = e.code
        raw = e.read().decode("utf-8", "replace")
    except Exception as e:
        msg = "请求失败: %s: %s" % (type(e).__name__, e)
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        data = json.loads(raw)
    except Exception:
        msg = "响应不是 JSON（status=%d）：%s" % (status, raw[:120])
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 1
    if data.get("errors") and not (data.get("data") or {}).get("__schema"):
        msg = "introspection 被拒/出错: %s" % json.dumps(data["errors"], ensure_ascii=False)[:200]
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 1
    schema = (data.get("data") or {}).get("__schema") or {}
    types = schema.get("types") or []
    objs = []
    arg_fields = []
    for t in types:
        if t.get("kind") != "OBJECT" or not t.get("name") or str(t.get("name")).startswith("__"):
            continue
        fnames = [f.get("name") for f in (t.get("fields") or []) if f.get("name")]
        for f in (t.get("fields") or []):
            args = [x.get("name") for x in (f.get("args") or []) if x.get("name")]
            if args:
                arg_fields.append({"type": t.get("name"), "field": f.get("name"), "args": args})
        objs.append({"name": t.get("name"), "fields": fnames[:10], "field_count": len(fnames)})
    out = {"ok": True, "url": a.url, "status": status,
           "query_type": ((schema.get("queryType") or {}).get("name")),
           "mutation_type": ((schema.get("mutationType") or {}).get("name")),
           "type_count": len(types), "object_types": objs[:a.max_types], "arg_fields": arg_fields[:40]}
    log = ["[GraphQL] %s  query=%s mutation=%s 共 %d 个类型" % (a.url, out["query_type"], out["mutation_type"], len(types))]
    for o in out["object_types"]:
        log.append("  %s: %s" % (o["name"], ", ".join(o["fields"])))
    if arg_fields:
        log.append("[带参字段（可注入点）] " + "; ".join("%s.%s(%s)" % (x["type"], x["field"], ",".join(x["args"])) for x in arg_fields[:15]))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())