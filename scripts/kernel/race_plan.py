#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""race_plan.py — 内核 UAF / 竞态 / 越界题利用路线规划（按 bug 类型 + 原语 + 缓解措施给路线清单与坑）（CTFkit · 内核原创 · 第 20 轮）

内核 pwn 走到「有个漏洞了」之后最迷茫：我该走什么数据对象占位、要不要 ROP、SMEP/SMAP/KASLR 开着怎么办。
本工具按 --bug（uaf / race / oob / double-free / null-deref）+ --primitive（write / leak / rip / arbitrary-rw）
+ --mitigations（smep,smap,kpti,kaslr,cfi）输出候选路线步骤、推荐顺序和每个路线的坑（纯知识库规划，不执行任何攻击）。

用法示例：
    python scripts/kernel/race_plan.py --bug uaf --primitive rip --mitigations smep,smap,kaslr
    python scripts/kernel/race_plan.py --bug oob --primitive write --json
"""
import argparse
import json
import sys

ROUTES = {
    ("uaf", "rip"): [
        ("tty_struct 占位 + ops 劫持", ["释放 tty_struct 后立刻 open /dev/ptmx 占位", "用 UAF 写回 tty_struct->ops 指向伪造 ops 表", "触发 ioctl 调到伪造函数指针 → 栈迁移 → ROP", "先 commit_creds(prepare_kernel_cred(0)) 或 modprobe_path"], ["CONFIG_SLAB_FREELIST_HARDENED 下占位顺序要靠喷射（多个 ptmx）", "KASLR 需要先泄露 text 地址"]),
        ("seq_operations 占位 + 函数指针劫持", ["/proc/self/stat 打开的 seq_file 分配 seq_operations(32B)", "释放后同大小 kmalloc-32 占位 → UAF 改 start/show 指针", "read() 触发 → 控制 rip", "配合 pivot gadget 走 ROP"], ["只适合小对象 UAF", "内核 6.x 后 seq_operations 在只读区，先确认"]),
    ],
    ("uaf", "write"): [
        ("msg_msg 占位（堆风水）", ["用 msgsnd 喷 msg_msg 占到释放的槽位", "UAF 覆写 msg_msg->m_ts 放大读取 / 覆写 next 指针做任意读", "再结合 msg_msgseg 实现任意写", "写到 modprobe_path/core_pattern 提权"], ["需要先知道堆地址可读回", "CONFIG_CHECKPOINT_RESTORE 关了也不影响 msg_msg"]),
        ("pipe_buffer 占位", ["释放后喷 pipe_buffer（64B，kmalloc-1k/4k 看内核版本）", "改 pipe_buffer->flags 或 ops 指针", "触发 splice/read 泄露页缓存或劫持控制流"], ["6.1+ pipe_buffer 结构变化需重新对偏移"]),
    ],
    ("uaf", "arbitrary-rw"): [("dirty cred 思路", ["准备两个进程 A(高权限)/B(低权限)", "用 UAF 把 A 的 cred 指针复制到 B 或反之", "swap 后 B 拿到 root credential"], ["cred 是 kmem_cache 独立池，要能写到 cred 指针"]),
                              ("modprobe_path / core_pattern 覆盖", ["任意写直接改 modprobe_path(可写全局字符数组)", "触发未知格式执行 → 内核 root 跑你的脚本", "脚本里 chmod u+s /bin/sh 或拷贝 flag"], ["CONFIG_STATIC_USERMODEHELPER 开了则无效"])],
    ("race", "arbitrary-rw"): [("userfaultfd / FUSE 放大窗口", ["userfaultfd 注册缺页 handler 卡住 copy_from_user 线程", "另一线程完成释放/复用", "恢复后继续写已释放对象 → 任意写"], ["vm.unprivileged_userfaultfd=0 时改用 FUSE 或 setxattr 竞态"]),
                               ("经典 double-free 竞态", ["两线程并发 close/ioctl 触发同一对象 free 两次", "占位 → 同 uaf 路线"] , ["确认内核是否打了该子系统补丁"])],
    ("oob", "write"): [("相邻堆对象覆写", ["根据 oob 偏移和对象大小选喷射对象（msg_msg / setxattr / user_key_payload）", "溢出覆盖相邻对象的长度字段或指针", "放大读/写 → 任意地址读写"], ["SLUB 随机化 freelist 时先用泄露确定位置"]),
                       ("cred 覆写", ["把 oob 写到紧邻的 cred 对象上", "将 uid/gid/capabilities 清零", "当前进程直接变 root"], ["cred 分配频率低，需要 fork 多个子进程增加命中概率"])],
    ("double-free", "arbitrary-rw"): [("同 uaf 路线", ["第一次 free 后先占位，第二次 free 时 free 的是你的假对象", "之后对占位对象的写就是任意写起点"], ["注意 CONFIG_SLAB_FREELIST_HARDENED 的 freelist 指针异或"])],
    ("null-deref", "rip"): [("mmap_min_addr 为 0 → 映射 NULL 页", ["检查 /proc/sys/vm/mmap_min_addr", "mmap(0x10000 以下) 放伪造虚表", "触发内核 NULL 解引用 → 调到用户态伪造函数指针（注意 SMEP）"], ["SMEP 开着就当数据攻击来用（写 NULL+off 处数据）"])],
    ("oob", "leak"): [("溢出长度字段读超界", ["覆盖相邻对象长度字段", "read 接口把相邻内存吐出来 → 泄露堆/内核指针", "用泄露解 KASLR 后转 write/rip 路线"], ["read 接口要存在"])],
    ("race", "write"): [("同 race + arbitrary-rw", ["用竞态拿到 UAF 或 double free 后，按 uaf/write 路线占位"], ["先确认竞态胜率，多线程重试"])],
}


def plan(bug: str, primitive: str, mits: set):
    routes = ROUTES.get((bug, primitive), [])
    if not routes and primitive in ("write", "leak"):
        routes = ROUTES.get((bug, "write"), ROUTES.get(("uaf", "write"), []))
    if not routes:
        routes = ROUTES.get(("uaf", "write"), [])
    notes = []
    if "kaslr" in mits:
        notes.append("KASLR 开：第一步必须先泄露内核 text/堆指针（看 leak 原语，或 msg_msg 二次读）")
    if "smep" in mits and "smap" in mits:
        notes.append("SMEP+SMAP 开：别回用户态执行/访问；走 modprobe_path / core_pattern / cred 等数据攻击，或 ROP 时用内核里的 gadget 清 CR4 或换成纯内核链")
    elif "smep" in mits:
        notes.append("SMEP 开：不能直接跳用户态 shellcode；走 ROP 或数据攻击")
    if "kpti" in mits:
        notes.append("KPTI 开：swapgs_restore_regs_and_return_to_usermode 或 trampoline 走 iretq 帧（user_cs/ss/rflags/rsp/rip）")
    if "cfi" in mits:
        notes.append("CFI 开：函数指针劫持受限，优先数据攻击（modprobe_path/cred）")
    if not mits or mits == {"none"}:
        notes.append("没给缓解措施：先跑 kernel/protect_check 从 vmlinux/.config 抽出 SMEP/SMAP/KASLR/KPTI 实际状态")
    return routes, notes


def main():
    ap = argparse.ArgumentParser(description="内核 UAF/竞态/越界题利用路线规划（bug 类型 + 原语 + 缓解措施 → 路线清单与坑）",
                                 epilog="示例: race_plan.py --bug uaf --primitive rip --mitigations smep,smap,kaslr --json")
    ap.add_argument("--bug", required=True, choices=["uaf", "race", "oob", "double-free", "null-deref"])
    ap.add_argument("--primitive", default="write", choices=["write", "leak", "rip", "arbitrary-rw"])
    ap.add_argument("--mitigations", default="", help="逗号分隔：smep,smap,kpti,kaslr,cfi（或 none）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    mits = {x.strip().lower() for x in a.mitigations.replace(";", ",").split(",") if x.strip()}
    routes, notes = plan(a.bug, a.primitive, mits)
    out_routes = [{"name": n, "steps": s, "pitfalls": p} for n, s, p in routes]
    log = ["[内核利用路线规划] bug=%s primitive=%s mitigations=%s" % (a.bug, a.primitive, ",".join(sorted(mits)) or "-")]
    for i, r in enumerate(out_routes, 1):
        log.append("  路线 %d: %s" % (i, r["name"]))
        for s in r["steps"]:
            log.append("    - " + s)
        for p in r["pitfalls"]:
            log.append("    ! " + p)
    for n in notes:
        log.append("  [注意] " + n)
    payload = {"ok": True, "bug": a.bug, "primitive": a.primitive, "mitigations": sorted(mits), "routes": out_routes, "notes": notes}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())