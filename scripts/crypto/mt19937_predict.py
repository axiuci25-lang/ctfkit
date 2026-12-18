#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mt19937_predict.py — MT19937 伪随机数预测：624 个输出还原内部状态并向后预测 / 时间戳种子爆破（CTFkit · 密码学原创 · 第 20 轮）

两种常见题型：
  1) 服务吐了几个「随机数」（比如 624 个 rand()/getrandbits(32)）→ untemper 还原 MT 状态数组 → 克隆状态机 → 预测后续输出；
  2) 只给了一两个输出 + 大约种子时间（CTF 里最常见的 seed=int(time.time())）→ 在 --time-seed 时间窗里逐秒试 Python random.Random(ts) 的首个输出。
只对「32 位输出」的 MT19937 生效（Python random.getrandbits(32) / C 的 rand()&0xffffffff 类）。

用法示例：
    python scripts/crypto/mt19937_predict.py --outputs "<624 个逗号分隔的 32 位整数>" --count 3
    python scripts/crypto/mt19937_predict.py --outputs "123456789,987654321" --time-seed "1700000000-1700000100" --json
"""
import argparse
import json
import random
import sys

N = 624
M = 0xFFFFFFFF


def unshift_right(y, shift):
    x = y
    for _ in range(5):
        x = (y ^ (x >> shift)) & M
    return x


def unshift_left(y, shift, mask):
    x = y
    for _ in range(5):
        x = (y ^ ((x << shift) & mask)) & M
    return x


def untemper(y):
    y = unshift_right(y, 18)
    y = unshift_left(y, 15, 0xEFC60000)
    y = unshift_left(y, 7, 0x9D2C5680)
    y = unshift_right(y, 11)
    return y


def temper(y):
    y = (y ^ (y >> 11)) & M
    y = (y ^ ((y << 7) & 0x9D2C5680)) & M
    y = (y ^ ((y << 15) & 0xEFC60000)) & M
    y = (y ^ (y >> 18)) & M
    return y


class MTClone:
    def __init__(self, state):
        self.mt = list(state)
        self.index = N

    def _twist(self):
        mt = self.mt
        for i in range(N):
            y = (mt[i] & 0x80000000) | (mt[(i + 1) % N] & 0x7FFFFFFF)
            mt[i] = mt[(i + 397) % N] ^ (y >> 1) ^ (0x9908B0DF if (y & 1) else 0)
        self.index = 0

    def next(self):
        if self.index >= N:
            self._twist()
        y = self.mt[self.index]
        self.index += 1
        return temper(y)


def parse_int(s: str):
    t = s.strip()
    return int(t, 16) if t.lower().startswith("0x") else int(t, 10)


def main():
    ap = argparse.ArgumentParser(description="MT19937 预测：624 个 32 位输出还原状态并向后预测；或按时间窗爆破种子",
                                 epilog="示例: mt19937_predict.py --outputs \"1,2,3\" --time-seed 1700000000-1700000100 --json")
    ap.add_argument("--outputs", required=True, help="观测到的 32 位输出（十进制或 0x 十六进制，逗号分隔）")
    ap.add_argument("--count", type=int, default=3, help="向后预测几个输出（默认 3）")
    ap.add_argument("--time-seed", default="", help="时间种子爆破窗口：\"起始时间戳-结束时间戳\"（秒；Python random.seed(ts)）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        outs = [parse_int(x) & M for x in a.outputs.split(",") if x.strip()]
    except ValueError:
        return fail("--outputs 要是逗号分隔的整数（十进制或 0x）")
    if not outs:
        return fail("--outputs 为空")
    if a.count < 1 or a.count > 1000:
        return fail("--count 合法范围 1..1000")

    if a.time_seed:
        if "-" not in a.time_seed:
            return fail("--time-seed 格式：\"起始-结束\"，如 1700000000-1700000100")
        lo_s, _, hi_s = a.time_seed.partition("-")
        try:
            lo, hi = int(lo_s), int(hi_s)
        except ValueError:
            return fail("--time-seed 两端要是整数时间戳")
        if hi < lo or hi - lo > 5_000_000:
            return fail("时间窗非法或过大（上限 500 万秒）")
        hit = None
        for ts in range(lo, hi + 1):
            r = random.Random(ts)
            if all(r.getrandbits(32) == o for o in outs):
                hit = ts
                pred = [r.getrandbits(32) for _ in range(a.count)]
                break
        if hit is None:
            log = ["[MT19937 种子爆破] %d..%d 窗口内没找到能匹配 %d 个输出的时间种子" % (lo, hi, len(outs))]
            print(json.dumps({"ok": True, "seed_found": False, "predicted": []}, ensure_ascii=False) if a.json else "\n".join(log))
            return 0
        log = ["[MT19937 种子爆破] 命中 seed=%d（时间戳，对应 Python random.seed(ts)）" % hit]
        log.append("  预测后续 %d 个输出: %s" % (a.count, ", ".join(str(x) for x in pred)))
        payload = {"ok": True, "mode": "time_seed", "seed": hit, "seed_found": True, "verified_outputs": len(outs), "predicted": pred}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
        return 0

    if len(outs) < N:
        return fail("状态还原需要至少 %d 个连续 32 位输出，只给了 %d 个（少于 624 时请用 --time-seed 爆破时间种子）" % (N, len(outs)))
    state = [untemper(x) for x in outs[:N]]
    clone = MTClone(state)
    pred = [clone.next() for _ in range(a.count)]
    log = ["[MT19937 状态还原] 用 624 个输出 untemper 还原内部状态，预测后续 %d 个输出:" % a.count]
    log.append("  " + ", ".join(str(x) for x in pred))
    log.append("  提示: Python random 的 randrange(n) 走 getrandbits 拒绝采样，若是 randint 需按同样逻辑用预测流重放")
    payload = {"ok": True, "mode": "state", "predicted": pred, "seed_found": None}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())