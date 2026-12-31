#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vuln_lab.py —— 本地 Web 靶场「VulnLab · CTF 新手村」（只用来练手，别部署到公网）
------------------------------------------------------------------
一个文件、零依赖、内存 SQLite。开机即用：

    python scripts/web/lab/vuln_lab.py            # 默认 127.0.0.1:8899
    python scripts/web/lab/vuln_lab.py --port 9000
    python scripts/web/lab/vuln_lab.py --list     # 列出全部 34 关（标题 / 难度 / 路径 / 剧情 / 提示）

第 30 轮（v1.1.0）：
  * 34 个关卡全部换成「有趣题面 + 直白提示」：每关都有 story（小剧场吐槽）和 hint（大白话解法方向），
    首页是故事化新手村地图；
  * 旧 14 个 /vuln/* 注入靶位扩成 **两阶段**：阶段 1 拿原 flag，阶段 2 是 Boss 彩蛋（每个靶位各有
    独立线索与第二颗 flag；其中 SQL 家族的 Boss 宝箱在 secrets 表 name='stage2'）。
  * 所有机器可读标记保持兼容（<h1>user</h1> / <h1>error</h1> / <pre>XPATH...</pre> / OK / FAIL /
    (slept) / JSON 字段 / X-Injected: W7XK），已有脚本与 lab_patrol 不受影响。

关卡分类（34 关）：
  SQL 注入 6（旧） / 注入与绕过 8（旧） / 信息泄露 7（easy） / 编码与弱口令 6（easy） / 逻辑与权限 7（easy）

为什么自己造靶场：脚本库里的每个工具都得有东西能打，否则写完就是死代码。
"""
import sys, os, re, json, time, sqlite3, argparse, urllib.parse, html, html as html_mod, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MYSQL_ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line 1"

def build_db():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    c = db.cursor()
    c.execute("CREATE TABLE users(id INTEGER, username TEXT, password TEXT, flag TEXT)")
    c.executemany("INSERT INTO users VALUES(?,?,?,?)", [
        (1, "admin",  "5f4dcc3b5aa765d61d8327deb882cf99", "flag{l4b_union_1s_e4sy}"),
        (2, "alice",  "e10adc3949ba59abbe56e057f20f883e", "flag{l4b_bool_bl1nd_0k}"),
        (3, "bob",    "25d55ad283aa400af464c76d713c07ad", "flag{l4b_t1me_bl1nd_0k}"),
    ])
    c.execute("CREATE TABLE secrets(id INTEGER, name TEXT, value TEXT)")
    c.executemany("INSERT INTO secrets VALUES(?,?,?)", [
        (1, "api_key", "sk-lab-demo-0001"),
        (2, "relic",   "flag{l4b_r3l1c_b0x_2077}"),
        # 第 30 轮（v1.1.0）：旧 SQL 靶位「两阶段」的 Boss 宝箱 —— 阶段 1 拿到原 flag 后，
        # 再用同样的注入读 secrets.name='stage2' 拿第二颗 Boss flag。
        (3, "stage2",  "flag{s2_sql_boss_box}"),
    ])
    db.commit()
    return db

DB = build_db()

def q(sql):
    """执行拼接 SQL —— 故意不参数化，这就是靶场的漏洞本身"""
    cur = DB.cursor()
    cur.execute(sql)
    return cur.fetchall()

def handles_sleep(s):
    """模拟 sleep()：从 payload 里抠秒数，真睡"""
    m = re.search(r"(?:sleep|pg_sleep)\s*\(\s*(\d+(?:\.\d+)?)\s*\)", s, re.I)
    if m:
        time.sleep(min(float(m.group(1)), 20))
        return True
    if re.search(r"benchmark\s*\(", s, re.I):
        time.sleep(1.0)
        return True
    if re.search(r"waitfor\s+delay\s+'0:0:(\d+)'", s, re.I):
        return True
    return False

def extract_report(payload):
    """模拟报错注入：把 extractvalue(1,concat(0x7e,(表达式))) 里的表达式真跑一遍，
    然后按 MySQL 的样子把值塞进 XPATH 报错。这样 err_payload.py 能拿到真数据。"""
    m = re.search(r"extractvalue\s*\(\s*1\s*,\s*concat\s*\(\s*0x7e\s*,\s*\((.+)\)\s*\)\s*\)", payload, re.I | re.S)
    if not m:
        m = re.search(r"updatexml\s*\(\s*1\s*,\s*concat\s*\(\s*0x7e\s*,\s*\((.+?)\)\s*\)\s*,\s*1\s*\)", payload, re.I | re.S)
    if not m:
        return None
    expr = m.group(1).strip()
    expr = expr.replace("database()", "'wardrobe'").replace("user()", "'lab@localhost'")
    expr = expr.replace("version()", "'5.7.44-lab'")
    try:
        rows = q(expr)                       # extractvalue 的内层本来就是完整 SELECT
        val = str(rows[0][0]) if rows else ""
    except Exception:
        try:
            rows = q("SELECT " + expr)       # 兼容只写表达式不写 SELECT 的写法
            val = str(rows[0][0]) if rows else ""
        except Exception:
            val = "1"
    return "XPATH syntax error: '~%s'" % val[:32]

NL = chr(10)   # 换行简写，给下面几个模拟函数用

# beta2：文件上传靶位（内存存储，模拟 uploaded webshell 可访问/可执行）
UPLOAD_STORE = {}

# 第 31 轮（v1.2.0）：学习模式题解（独立内部模块 _lab_guides.py，T8 允许 _ 前缀不计 manifest）
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import _lab_guides as _LG
    GUIDES = _LG.GUIDES
except Exception:
    GUIDES = {}

# 第 45/46 轮（v1.11.0/v1.13.0）：靶场新篇（Reverse/Misc/Crypto/Pwn 各 5 关，内部模块 _arena.py 生成附件与页面）
try:
    import _arena as _ARENA
    ARENA_CHALLENGES = _ARENA.ARENA_CHALLENGES
except Exception:
    ARENA_CHALLENGES = []


# ── 第 30 轮（v1.1.0）：34 关元数据：标题有梗 + story 小剧场（有趣） + hint 大白话（直白） ──────────
OLD_CHALLENGES = [
    ("sqli_union", "酒馆点单：给我来 3 列（联合查询）", "SQL 注入", "进阶", "/vuln/get?id=1",
     "酒馆老板把菜单拼进了 SQL，还拍胸脯说「本店菜单只有 3 列，多一列都不给」。可他忘了，账本 secrets 表和菜单在同一个数据库里。",
     "id 没过滤：先 ORDER BY 二分试列数（≤3），再 UNION SELECT 1,2,3 或把第 3 列换成子查询查 users.flag / secrets.value。阶段 2：secrets 表 name='stage2' 还藏着 Boss 宝箱。"),
    ("sqli_err", "报错比嘴还快（报错注入）", "SQL 注入", "进阶", "/vuln/err?id=1",
     "这个后台一被问烦就把数据库的牢骚全喷到页面上——它嘴上说「语法错误」，其实把答案也夹在牢骚里了。",
     "用 extractvalue(1,concat(0x7e,(查询语句))) 让结果出现在 XPATH 报错里；阶段 2 读 secrets 表 name='stage2'。"),
    ("sqli_bool", "薛定谔的登录框（布尔盲注）", "SQL 注入", "进阶", "/vuln/bool?id=1",
     "这个接口惜字如金，只会回 OK / FAIL，像极了只会说「行 / 不行」的甲方。好在真假本身就是信息。",
     "构造真假条件（and 1=1 / and 1=2）确认页面有 OK/FAIL 两种状态，再用脚本一位位把 users.flag 问出来；阶段 2 问 secrets 表 name='stage2'。"),
    ("sqli_time", "让服务器打个哈欠（时间盲注）", "SQL 注入", "进阶", "/vuln/time?id=1",
     "页面连 OK / FAIL 都懒得说，只会在你猜对的时候……多打一个哈欠（延迟几秒）。",
     "把 sleep(2) 拼在条件后面：条件真就慢，条件假就秒回。用时间差判断真假；阶段 2 盲猜 secrets 表 name='stage2'。"),
    ("sqli_post", "表单里的缝（POST 注入）", "SQL 注入", "进阶", "POST /vuln/post",
     "登录表单看起来人畜无害，直到你把 id 填成一段 SQL——后厨连食材带锅一起端走。",
     "POST 表单字段 id 同样拼接 SQL：正常 id=1 会回显用户；用 union select 1,2,(select value from secrets where name='stage2') -- 拿 Boss 宝箱。"),
    ("sqli_json", "JSON 里藏着暗号（JSON/NoSQL 注入）", "SQL 注入", "进阶", "POST /vuln/json",
     "前端拍了拍后端说「给你个 JSON」，后端看都没看就把它拼进了 SQL，还顺手支持了 Mongo 风格的 $ne。",
     "POST JSON：{\"username\":\"' union select (select value from secrets where name='stage2') -- \"} 走 SQL 注入；或 {\"username\":{\"$ne\":null}} 试 NoSQL 绕过。"),
    ("nosql", "Mongo 也怕「不等于」（NoSQL 绕过）", "注入与绕过", "简单", "/vuln/nosql?user=admin",
     "保安问：「你是 admin 吗？」你说：「我不等于不存在。」保安沉默三秒，放你进去了。",
     "user[$ne]=1 或 user[$regex]=^admin 都能绕过登录；阶段 2：换 $regex 操作符会弹出隐藏抽屉。"),
    ("xss", "会说话的公告牌（反射型 XSS）", "注入与绕过", "简单", "/vuln/xss?q=hi",
     "村口公告牌会把你的留言一字不改地贴出来，连 <script> 也照单全收——公告牌表示：我只是个传话筒。",
     "q 参数直接回显进 HTML：先试 <script>alert(1)</script>；阶段 2：把 document.cookie 塞进 payload 偷管理员饼干。"),
    ("cmd", "网管的心极大（命令注入）", "注入与绕过", "简单", "/vuln/cmd?host=127.0.0.1",
     "网管写了个 ping 小工具，用户输入拼进命令行时连引号都懒得加，还留了句「别乱试啊」。",
     "host 里拼 ;id 或 |id 看模拟回显；阶段 2：试试 cat /flag 读老板的保险箱。"),
    ("path", "卷帘门后的文件夹（路径穿越）", "注入与绕过", "简单", "/vuln/path?file=readme.txt",
     "下载接口说只让看 readme.txt，但目录楼道没锁门，../ 一路走就能走到机房。",
     "file=../../etc/passwd 看模拟 Linux 用户表；阶段 2：系统根目录下的 /flag 也能穿过去读。"),
    ("ssrf", "替服务器跑腿（SSRF）", "注入与绕过", "简单", "/vuln/ssrf?url=http://example.com/",
     "服务器热心肠：你给个 URL，它帮你去取。问题是它连家里的保险箱地址也照取不误。",
     "url 传 http://169.254.169.254/latest/meta-data/ 看云元数据；阶段 2：翻翻 user-data 或 IAM 凭证。"),
    ("ssti", "模板里住了个魔法师（SSTI）", "注入与绕过", "简单", "/vuln/ssti?name=guest",
     "欢迎语模板居然听得懂 {{ }} 里的算术——你写 7*7，它就真给你端出 49。",
     "name 里试 {{7*7}} 看到 49 说明模板执行了；阶段 2：试试 {{flag}} 直接读全局变量。"),
    ("crlf", "回车换行搞事情（CRLF 注入）", "注入与绕过", "简单", "/vuln/crlf?next=/",
     "跳转链接被直接塞进了 HTTP 响应头——如果你会「回车+换行」，就能在响应头里夹带私货。",
     "next 里用 %0d%0a 注入新响应头（如 X-Injected: W7XK）；阶段 2：再夹带一个 X-Boss 头拿彩蛋。"),
    ("xxe", "XML 是个贪吃蛇（XXE）", "注入与绕过", "进阶", "POST /vuln/xxe",
     "XML 解析器太听话了：你声明一个外部实体，它就真的去把服务器上的文件叼回来放你面前。",
     "POST XML 带 <!ENTITY x SYSTEM \"file:///etc/passwd\"> 看回显；阶段 2：让它去叼 file:///flag。"),
]

EASY_CHALLENGES = [
    ("robots", "村口黑板上的禁止清单（robots.txt）", "信息泄露", "入门", "/robots.txt",
     "村长在村口立了块 robots.txt，特意写了「游客止步」，生怕别人不知道那里有东西。",
     "看 /robots.txt 里 Disallow 了什么路径，直接访问那个路径。"),
    ("headers", "响应头里夹了张小纸条", "信息泄露", "入门", "/easy/headers",
     "页面正文干干净净，但 HTTP 响应头里似乎有人用铅笔写了点什么。",
     "看响应头（curl -i / 抓包 / 浏览器开发者工具），找 X-Flag。"),
    ("comment", "源码里的悄悄话", "信息泄露", "入门", "/easy/comment",
     "设计师把心事写进了 HTML 注释，以为没人会右键查看源代码。",
     "右键查看网页源代码，找 <!-- ... --> 注释。"),
    ("source", "管理员忘了关灯（源码泄露）", "信息泄露", "入门", "/easy/source",
     "页面说「仅管理员可见源码」，但它的权限检查只认一个好骗的 URL 参数。",
     "给地址加上 ?source=1 试试。"),
    ("backup", "程序员的「临时备份」", "信息泄露", "入门", "/easy/backup.txt",
     "每个程序员都爱留备份，尤其爱把备份放在能被直接下载的地方，名字还特别好猜。",
     "凭直觉猜备份文件：/easy/backup.txt。"),
    ("js", "前端脚本出卖了一切", "信息泄露", "入门", "/easy/js",
     "后端把秘密交给了前端，前端又把它写进了谁都能打开的 .js 文件里。",
     "页面引用了哪个 <script src>？直接访问那个 JS 文件。"),
    ("api", "接口的调试开关", "信息泄露", "入门", "/easy/api/user",
     "接口看起来只返回访客信息，但开发者的调试模式忘了关——debug 一开，什么都说。",
     "GET /easy/api/user?debug=1。"),
    ("cookie", "饼干里写着管理员身份", "逻辑与权限", "简单", "/easy/cookie",
     "网站判断你是不是管理员的标准，居然是你浏览器里那块叫 cookie 的小饼干。",
     "先看响应头 Set-Cookie: admin=0，再带 Cookie: admin=1 重发请求（浏览器 F12 或 curl -H）。"),
    ("idor", "换个工号就能看老板档案（IDOR）", "逻辑与权限", "简单", "/easy/idor?uid=1",
     "系统只检查「你登录了没」，不检查「这个工号是不是你的」，于是 uid 数字成了万能钥匙。",
     "uid=1 是普通用户，试试 uid=0。"),
    ("waf", "保安只认小写", "逻辑与权限", "简单", "/easy/waf?q=hi",
     "WAF 保安拿着小本本：「只拦小写 flag！」你当着他的面把输入敲成了大写，他愣了一下。",
     "输入小写 flag 会被拦截，试试大写 FLAG。"),
    ("params", "保安只信一张纸（伪造请求头）", "逻辑与权限", "简单", "/easy/params",
     "服务器判断「你是不是本机」时不看门牌，只看请求头里别人随手写的一行 X-Forwarded-For。",
     "加请求头 X-Forwarded-For: 127.0.0.1。"),
    ("ua", "只接待 CTFbot 的 VIP 门", "逻辑与权限", "入门", "/easy/ua",
     "门口挂着牌子：「非 CTFbot 不得入内。」牌子没有脚，你的请求头却可以随便改。",
     "把 User-Agent 改成包含 CTFbot 的字符串。"),
    ("method", "走正门不行？那就翻墙（请求方法）", "逻辑与权限", "入门", "/easy/method",
     "GET 在门口喊了半天被拒，换件马甲（POST）就从后门进去了。",
     "用 POST 请求 /easy/method（curl -X POST）。"),
    ("redirect", "302 的下一站", "逻辑与权限", "入门", "/easy/redirect",
     "页面说「请走这边」，然后把 302 的 Location 指向了另一条街——跟过去就对了。",
     "跟随 302 跳转，看最终页面。"),
    ("base64", "一串看起来很眼熟的乱码（Base64）", "编码与弱口令", "入门", "/easy/base64",
     "页面贴了张纸条：ZmxhZ3ti...，末尾的等号像极了它在说「我只是被 base64 了一下」。",
     "把页面上的字符串做 base64 解码。"),
    ("rot13", "字母集体挪了 13 个座位（ROT13）", "编码与弱口令", "入门", "/easy/rot13",
     "古早的加密仪式：所有字母往后挪 13 位，s 变成 f，y 变成 l……",
     "对页面上的字符串做 ROT13 解码。"),
    ("urlencode", "百分号开会（URL 编码）", "编码与弱口令", "入门", "/easy/urlencode",
     "一串 %66%6c... 挤在页面角落，每个百分号后面都跟着两个十六进制数字。",
     "把 %XX 做 URL 解码（percent-decode）。"),
    ("hex", "十六进制小抄（Hex 编码）", "编码与弱口令", "入门", "/easy/hex",
     "每两个字符是一组，66 是 f、6c 是 l……看起来很像 flag 的出生证明。",
     "用 bytes.fromhex 或 CyberChef 做 Hex 解码。"),
    ("md5", "一条走投无路的哈希（MD5 弱口令）", "编码与弱口令", "简单", "/easy/md5",
     "数据库里只存了密码的 MD5：5f4dcc...。它没说密码是什么，但它的明文常年霸占弱口令排行榜第一名。",
     "猜最常见的弱密码（password 等），加 ?pass=明文 验证。"),
    ("weakpass", "老板的密码是 123456", "编码与弱口令", "入门", "/easy/weakpass",
     "IT 部门贴了张便利贴：「管理员密码已改成超强密码，绝对猜不到！」便利贴上还粘着另一半：123456。",
     "试 ?pass=123456 或 admin123。"),
]

CHALLENGES = OLD_CHALLENGES + EASY_CHALLENGES + ARENA_CHALLENGES

# 第 30 轮（v1.1.0）：旧 14 关第二阶段（Boss 彩蛋）说明；SQL 家族共用一个 secrets 表 Boss 宝箱
STAGE2 = {
    "sqli_union": "用 UNION 读 secrets 表里的 Boss 宝箱：name='stage2'。",
    "sqli_err": "用 extractvalue 报错把 secrets 表里 name='stage2' 的 value 带出来。",
    "sqli_bool": "布尔盲注条件里换成 (select value from secrets where name='stage2')。",
    "sqli_time": "时间盲注条件里换成 (select value from secrets where name='stage2')。",
    "sqli_post": "POST 表单里 union select 1,2,(select value from secrets where name='stage2') --。",
    "sqli_json": "username 填 ' union select (select value from secrets where name='stage2') -- 。",
    "nosql": "别用 $ne 了，换 $regex 操作符——保安会打开隐藏抽屉。",
    "xss": "把 document.cookie 塞进 payload，公告牌会贴出管理员被偷的饼干。",
    "cmd": "host 里拼 ;cat /flag（或 |cat /flag）。",
    "path": "file 传 ../../flag，机房根目录的保险箱没上锁。",
    "ssrf": "url 传 http://169.254.169.254/latest/user-data（或 IAM security-credentials）。",
    "ssti": "name 传 {{flag}}，模板魔法师会把全局变量念给你听。",
    "crlf": "next 里 %0d%0a 注入一个新的响应头 X-Boss: 1。",
    "xxe": "POST XML 让外部实体读 file:///flag。",
}

REGION_STORY = {
    "SQL 注入": "🏮 酒馆区：老板把一切都拼进 SQL——菜单、账本、还有他藏起来的 Boss 宝箱。六张桌子，每张都有两级秘密。",
    "注入与绕过": "🛡️ 城墙根：公告牌、网管、门卫大爷都在摸鱼。八道老靶位全部升级为「两阶段」——第一颗 flag 在明面，第二颗在彩蛋里。",
    "信息泄露": "📜 信息泄露巷：村口的黑板、源代码、备份文件、响应头、JS 文件……总有人忘记收拾。",
    "编码与弱口令": "🔤 译码铺 & 弱口令茶摊：乱码、哈希和 123456，新手的快乐老家。",
    "逻辑与权限": "🎭 身份迷宫：Cookie、UID、WAF、请求头和请求方法，每个门卫都有自己的小毛病。",
    "Reverse": "🧩 逆向工坊：门禁脚本、字节码、RC4 密码本和迷宫——把程序读回它本来的意思。",
    "Misc": "🔍 杂项集市：图片尾巴、看不见的字符、外星咒语、收音机摩斯和压缩包备注，眼力与脑洞都要。",
    "Crypto": "🔐 密码茶摊：凯撒位移、双胞胎异或、小指数 RSA、弱口令哈希和共用素数的保险柜——数学比撬锁快。",
    "Pwn": "💥 栈上竞技场：纯 Python 模拟判题——ret2win 偏移、Canary 逐字节、格式化串、ROP 链和 ret2libc 泄漏。",
}


CHALLENGES_BY_ID = {c[0]: c for c in CHALLENGES}

# ── 第 32 轮（v1.3.0）：flag 提交 & 进度同步（学习记录） ─────────────────────────────
# 33 颗唯一 flag 的「归属关卡」（用于提交 flag 后告诉你是哪一关完成了）
# 33 颗唯一 flag 的「归属关卡」放在 _lab_guides.py（避免答案字面量在 vuln_lab 里重复）
FLAG_OWNERS = dict(getattr(_LG, "FLAG_OWNERS", {})) if "GUIDES" in globals() else {}
FLAG_INDEX = {f: {"id": cid, "title": CHALLENGES_BY_ID[cid][1], "category": CHALLENGES_BY_ID[cid][2],
                  "difficulty": CHALLENGES_BY_ID[cid][3]} for f, cid in FLAG_OWNERS.items() if cid in CHALLENGES_BY_ID}
PROGRESS_LOCK = threading.Lock()
PROGRESS_DONE = set()
PROGRESS_FILE = "lab_progress.json"   # 第 33 轮（v1.4.0）：进度持久化文件（--progress-file 可改），重启不丢

# ── 第 39 轮（v1.9.0）：错题本（错误提交 + 查看题解，同权 1+1；看题解 5 分钟冷却） ──────────────
MISTAKES_LOCK = threading.Lock()
MISTAKES = {}                     # cid -> {"wrong": int, "guide_views": int, "last_wrong_at": float, "last_guide_at": float}
MISTAKES_UNATTRIBUTED = 0         # 没带 challenge_id 的错误提交次数（单列，不进关卡排行）
MISTAKES_FILE = "lab_mistakes.json"
GUIDE_COOLDOWN = 300              # 同一关 5 分钟内重复看题解只计 1 次


def _load_mistakes_file(path):
    """读错题本 JSON；缺失/坏 JSON/字段类型不对 一律容错回退为空，不抛异常。"""
    global MISTAKES_UNATTRIBUTED
    try:
        if not os.path.isfile(path):
            return 0
        obj = json.loads(open(path, "r", encoding="utf-8").read())
        if not isinstance(obj, dict):
            return 0
        items = obj.get("items") if isinstance(obj.get("items"), dict) else {}
        un = obj.get("unattributed_wrong", 0)
        try:
            un = max(0, int(un))
        except Exception:
            un = 0
        clean = {}
        for cid, it in items.items():
            if cid not in CHALLENGES_BY_ID or not isinstance(it, dict):
                continue
            def _num(k):
                v = it.get(k, 0)
                if isinstance(v, bool):
                    return 0
                if isinstance(v, (int, float)):
                    return max(0, int(v)) if k in ("wrong", "guide_views") else max(0.0, float(v))
                return 0
            clean[cid] = {"wrong": _num("wrong"), "guide_views": _num("guide_views"),
                          "last_wrong_at": _num("last_wrong_at"), "last_guide_at": _num("last_guide_at")}
        with MISTAKES_LOCK:
            MISTAKES.clear()
            MISTAKES.update(clean)
            MISTAKES_UNATTRIBUTED = un
        return len(MISTAKES)
    except Exception as e:
        sys.stderr.write("[lab] 读取错题本失败（忽略并从空错题本开始）: %s\n" % e)
        return 0


def _save_mistakes_locked():
    """调用方必须持有 MISTAKES_LOCK。原子写。"""
    try:
        tmp = MISTAKES_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "updated_at": int(time.time()),
                       "unattributed_wrong": MISTAKES_UNATTRIBUTED, "items": MISTAKES},
                      f, ensure_ascii=False, sort_keys=True)
        os.replace(tmp, MISTAKES_FILE)
    except Exception as e:
        sys.stderr.write("[lab] 保存错题本失败: %s\n" % e)


def _mistake_item_locked(cid):
    return MISTAKES.setdefault(cid, {"wrong": 0, "guide_views": 0, "last_wrong_at": 0.0, "last_guide_at": 0.0})


def _record_wrong(cid):
    """带 challenge_id 的错误提交：对应关卡的 wrong +1。返回是否记录成功。"""
    if cid not in CHALLENGES_BY_ID:
        return False
    with MISTAKES_LOCK:
        it = _mistake_item_locked(cid)
        it["wrong"] += 1
        it["last_wrong_at"] = time.time()
        _save_mistakes_locked()
    return True


def _record_unattributed():
    """未带 challenge_id 的错误提交：记入未归因总数，不污染关卡排行。"""
    global MISTAKES_UNATTRIBUTED
    with MISTAKES_LOCK:
        MISTAKES_UNATTRIBUTED += 1
        _save_mistakes_locked()
    return MISTAKES_UNATTRIBUTED


def _record_guide_view(cid, now=None):
    """查看题解：同一关 5 分钟内重复刷新只计 1 次。返回本次是否 +1。"""
    if cid not in GUIDES or cid not in CHALLENGES_BY_ID:
        return False
    now = time.time() if now is None else now
    with MISTAKES_LOCK:
        it = _mistake_item_locked(cid)
        if now - float(it.get("last_guide_at", 0) or 0) < GUIDE_COOLDOWN:
            return False
        it["guide_views"] += 1
        it["last_guide_at"] = now
        _save_mistakes_locked()
    return True


def _reset_mistakes():
    global MISTAKES_UNATTRIBUTED
    with MISTAKES_LOCK:
        MISTAKES.clear()
        MISTAKES_UNATTRIBUTED = 0
        _save_mistakes_locked()


def _mistakes_payload():
    """错题本 JSON：score = wrong + guide_views（同权）；排序 (-score, -wrong, cid)。"""
    with PROGRESS_LOCK:
        done = set(PROGRESS_DONE)
    with MISTAKES_LOCK:
        snap = {k: dict(v) for k, v in MISTAKES.items()}
        un = MISTAKES_UNATTRIBUTED
    items = []
    for cid, it in snap.items():
        wrong = int(it.get("wrong", 0))
        gv = int(it.get("guide_views", 0))
        if wrong <= 0 and gv <= 0:
            continue
        c = CHALLENGES_BY_ID[cid]
        items.append({"id": cid, "title": c[1], "category": c[2], "difficulty": c[3], "path": c[4],
                      "guide": "/guide/%s" % cid, "wrong": wrong, "guide_views": gv,
                      "score": wrong + gv, "done": cid in done,
                      "last_wrong_at": it.get("last_wrong_at", 0), "last_guide_at": it.get("last_guide_at", 0)})
    items.sort(key=lambda x: (-x["score"], -x["wrong"], x["id"]))
    return {"ok": True, "rule": "score = wrong + guide_views（同权）；看题解 5 分钟冷却",
            "total_challenges": len(CHALLENGES), "tracked": len(items),
            "unattributed_wrong": un, "top": items[:5], "items": items}


def render_mistakes():
    m = _mistakes_payload()
    rows = []
    for i, it in enumerate(m["items"], 1):
        done_tag = ' <span class="tag">已过关</span>' if it["done"] else ""
        rows.append('<li>#%d <span class="tag">%s</span> <a href="/guide/%s">%s</a> <code>%s</code>%s'
                    '<br>错题 <b>%d</b> × 1 + 看题解 <b>%d</b> × 1 = 得分 <b>%d</b></li>'
                    % (i, html.escape(it["difficulty"]), urllib.parse.quote(it["id"]), html.escape(it["title"]),
                       html.escape(it["id"]), done_tag, it["wrong"], it["guide_views"], it["score"]))
    top = "".join(rows[:5]) if rows else '<li>还没有卡关记录：去 <a href="/">新手村地图</a> 挑战一关，提交错了或看题解都会自动记在这里。</li>'
    rest = "".join('<li>%s <code>%s</code> 错题 %d · 题解 %d · 得分 %d</li>'
                   % (html.escape(it["title"]), html.escape(it["id"]), it["wrong"], it["guide_views"], it["score"])
                   for it in m["items"][5:])
    un_line = ("<p>另有未归因错误提交 <b>%d</b> 次（提交时没选关卡，不进关卡排行）。</p>" % m["unattributed_wrong"]
               if m["unattributed_wrong"] else "")
    return ("""<!doctype html><meta charset=utf-8><title>VulnLab · 错题本</title><style>
body{background:#090A0B;color:#e7e8ea;font:14px/1.75 ui-monospace,Consolas,monospace;padding:40px;max-width:980px;margin:auto}
h1{color:#f97316;font-size:22px}h2{color:#38bdf8;font-size:17px;margin-top:24px}a{color:#38bdf8}
code{background:#16171B;padding:1px 6px;border-radius:4px}li{margin:8px 0}
.tag{display:inline-block;background:#16171B;border:1px solid #2a2c33;border-radius:6px;padding:0 6px;font-size:12px;color:#9aa4b2}
blockquote{border-left:3px solid #f97316;margin:10px 0;padding:4px 12px;color:#cbd5e1}
button{background:#16171B;color:#e7e8ea;border:1px solid #2a2c33;border-radius:6px;padding:6px 12px;cursor:pointer}</style>
<h1>📕 VulnLab · 错题本</h1>
<blockquote>规则：<b>错题 × 1 + 看题解 × 1</b> 同权计分；同一关 5 分钟内反复看题解只计 1 次（防 F5 灌水）。<br>
只有<b>错误提交</b>和<b>打开题解页</b>会被记录；提交正确 flag 或看 <code>?format=json</code> 不计。</blockquote>
<p>已记录 <b>%d</b> 关卡关；<a href="/progress">进度板</a> ｜ <a href="/guide">题解目录</a> ｜ <a href="/api/mistakes">/api/mistakes JSON</a> ｜ <a href="/">新手村地图</a></p>
%s
<h2>🔥 最常卡的 5 关</h2><ul>%s</ul>
%s
<form method="post" action="/mistakes/reset" onsubmit="return confirm('只清空错题本（不影响学习进度），确定？')"><button type="submit">只清空错题本</button></form>"""
            % (m["tracked"], un_line, top,
               ("<h2>其他卡关记录</h2><ul>%s</ul>" % rest) if rest else ""))


def render_mistakes_card():
    """给 /progress 进度板下方用的「卡关排行」HTML 片段。"""
    m = _mistakes_payload()
    if not m["items"]:
        return ('<h2>📕 卡关排行（错题本）</h2><p>还没有卡关记录。做错提交或打开题解页后会自动记账，详见 '
                '<a href="/mistakes">/mistakes 错题本</a>。</p>')
    lis = "".join(
        '<li>#%d <a href="/guide/%s">%s</a> <code>%s</code> · 错题 %d + 题解 %d = <b>%d</b></li>'
        % (i, urllib.parse.quote(it["id"]), html.escape(it["title"]), html.escape(it["id"]),
           it["wrong"], it["guide_views"], it["score"])
        for i, it in enumerate(m["top"], 1))
    un = ("<p>另有未归因错误提交 <b>%d</b> 次（提交时没选关卡）。</p>" % m["unattributed_wrong"]
          if m["unattributed_wrong"] else "")
    return ('<h2>📕 卡关排行（错题本 Top 5）</h2><p>按「错题 × 1 + 看题解 × 1」排序；'
            '<a href="/mistakes">查看错题本</a> ｜ <a href="/api/mistakes">/api/mistakes JSON</a></p><ul>%s</ul>%s' % (lis, un))


def _load_progress_file(path):
    try:
        if not os.path.isfile(path):
            return 0
        obj = json.loads(open(path, "r", encoding="utf-8").read())
        done = obj.get("done") if isinstance(obj, dict) else None
        if isinstance(done, list):
            with PROGRESS_LOCK:
                PROGRESS_DONE.clear()
                PROGRESS_DONE.update(x for x in done if isinstance(x, str) and x in CHALLENGES_BY_ID)
        return len(PROGRESS_DONE)
    except Exception as e:
        sys.stderr.write("[lab] 读取进度文件失败（忽略并从空进度开始）: %s\n" % e)
        return 0


def _save_progress_locked():
    """调用方必须已持有 PROGRESS_LOCK。原子写：先写 .tmp 再 replace。"""
    try:
        tmp = PROGRESS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"done": sorted(PROGRESS_DONE), "updated_at": int(time.time())}, f, ensure_ascii=False)
        os.replace(tmp, PROGRESS_FILE)
    except Exception as e:
        sys.stderr.write("[lab] 保存进度文件失败: %s\n" % e)


def _progress_payload():
    with PROGRESS_LOCK:
        done = sorted(PROGRESS_DONE)
    total = len(CHALLENGES)
    return {"ok": True, "total": total, "count": len(done),
            "percent": round(100.0 * len(done) / total, 1) if total else 0.0,
            "done": done, "done_titles": [CHALLENGES_BY_ID[i][1] for i in done if i in CHALLENGES_BY_ID]}


DIFF_RANK = {"入门": 0, "简单": 1, "进阶": 2}


def _next_payload():
    """第 34 轮（v1.5.0）：按难度（入门→简单→进阶）推荐下一关（跳过已完成），给前 3 个候选。"""
    with PROGRESS_LOCK:
        done = set(PROGRESS_DONE)
    remaining = [c for c in CHALLENGES if c[0] not in done]
    ranked = sorted(remaining, key=lambda c: (DIFF_RANK.get(c[3], 9), CHALLENGES.index(c)))
    picks = [{"id": c[0], "title": c[1], "category": c[2], "difficulty": c[3], "path": c[4],
              "guide": "/guide/%s" % c[0], "guide_json": "/guide/%s?format=json" % c[0]} for c in ranked[:3]]
    pl = _progress_payload()
    nxt = picks[0] if picks else None
    if nxt:
        msg = "下一关推荐：%s（%s · %s · %s）" % (nxt["title"], nxt["id"], nxt["difficulty"], nxt["path"])
    else:
        msg = "全部 %d 关已完成，恭喜通关新手村！" % pl["total"]
    return {"ok": True, "progress": {"total": pl["total"], "count": pl["count"], "percent": pl["percent"]},
            "done": pl["done"], "remaining": len(remaining), "all_done": not remaining,
            "next": nxt, "suggestions": picks, "message": msg}


def render_progress():
    pl = _progress_payload()
    pct = pl["percent"]
    done_set = set(pl["done"])
    rows = []
    for cid, title, cat, diff, path, story, hint in CHALLENGES:
        mark = "✅" if cid in done_set else "⬜"
        rows.append('<li>%s <span class="tag">%s</span> <a href="/guide/%s">%s</a> <code>%s</code></li>'
                    % (mark, html.escape(diff), urllib.parse.quote(cid), html.escape(title), html.escape(path)))
    return ("""<!doctype html><meta charset=utf-8><title>VulnLab · 学习进度板</title><style>
body{background:#090A0B;color:#e7e8ea;font:14px/1.75 ui-monospace,Consolas,monospace;padding:40px;max-width:980px;margin:auto}
h1{color:#22c55e;font-size:22px}a{color:#38bdf8}code{background:#16171B;padding:1px 6px;border-radius:4px}
.tag{display:inline-block;background:#16171B;border:1px solid #2a2c33;border-radius:6px;padding:0 6px;font-size:12px;color:#9aa4b2}
.bar{background:#16171B;border-radius:8px;height:14px;overflow:hidden;margin:8px 0}.fill{background:#22c55e;height:14px}
blockquote{border-left:3px solid #22c55e;margin:10px 0;padding:4px 12px;color:#cbd5e1}</style>
<h1>📊 VulnLab · 学习进度板</h1>
<p>已完成 <b>%d</b> / %d 关（%.1f%%）</p><div class="bar"><div class="fill" style="width:%.1f%%"></div></div>
<blockquote>进度来源：app「Flag 提交」成功后自动同步，或 <code>study_progress.py --sync</code> 批量同步；清空提交记录会用空进度覆盖这里。<br>
<a href="/">新手村地图</a> ｜ <a href="/guide">学习模式题解</a> ｜ <a href="/mistakes">错题本</a> ｜ <a href="/api/progress">/api/progress JSON</a></blockquote><ul>%s</ul>%s"""
            % (pl["count"], pl["total"], pct, pct, "".join(rows), render_mistakes_card()))




def guide_json(gid):
    c = CHALLENGES_BY_ID[gid]
    g = GUIDES[gid]
    return {"id": gid, "title": c[1], "category": c[2], "difficulty": c[3], "path": c[4],
            "story": c[5], "hint": c[6], "stages": 2 if gid in STAGE2 else 1,
            "stage2_hint": STAGE2.get(gid), "knowledge": g["knowledge"], "steps": g["steps"],
            "commands": g["commands"], "answers": g["answers"], "pitfalls": g["pitfalls"]}


def render_guide_index():
    groups = []
    for c in CHALLENGES:
        if c[2] not in groups:
            groups.append(c[2])
    pl = _progress_payload()
    done_set = set(pl["done"])
    nx = _next_payload()
    next_line = (('下一关推荐：<a href="%s">%s</a> <code>%s</code>（%s）'
                  % (nx["next"]["guide"], html.escape(nx["next"]["title"]), html.escape(nx["next"]["id"]), html.escape(nx["next"]["difficulty"])))
                 if nx.get("next") else "🎉 全部完成")
    out = ["""<!doctype html><meta charset=utf-8>
<title>VulnLab · 学习模式（题解）</title><style>
body{background:#090A0B;color:#e7e8ea;font:14px/1.75 ui-monospace,Consolas,monospace;padding:40px;max-width:980px;margin:auto}
h1{color:#f59e0b;font-size:22px}h2{color:#38bdf8;font-size:17px;margin-top:24px}
a{color:#38bdf8}code{background:#16171B;padding:1px 6px;border-radius:4px}
li{margin:6px 0}.tag{display:inline-block;background:#16171B;border:1px solid #2a2c33;border-radius:6px;padding:0 6px;font-size:12px;color:#9aa4b2}
.warn{color:#fbbf24}blockquote{border-left:3px solid #f59e0b;margin:10px 0;padding:4px 12px;color:#cbd5e1}</style>
<h1>📖 VulnLab · 学习模式（题解 / 学校模式）</h1>
<blockquote class="warn">⚠️ 剧透警告：这里是给「卡住了想学思路」的同学准备的分步题解，点进去会直接看到答案。
建议先按首页提示自己试 15 分钟，实在不会再来看；想练习就去 <a href="/">新手村地图</a>，想看机器可读关卡表去 <a href="/challenges">/challenges</a>。</blockquote>
<p>共 <b>%d</b> 份题解：每份含「知识点 → 分步思路 → 可复制命令 → 答案 → 常见坑」。也可离线运行 <code>python scripts/web/lab/vuln_lab.py --guide</code>。</p>
<p>当前学习进度：已完成 <b>%d</b> / %d 关（%.1f%%）。%s ｜ <a href="/progress">进度板</a> ｜ <a href="/api/next">/api/next 推荐 JSON</a></p>""" % (len(CHALLENGES), pl["count"], pl["total"], pl["percent"], next_line)]
    for cat in groups:
        out.append("<h2>%s</h2><ul>" % html.escape(cat))
        for cid, title, ccat, diff, path, story, hint in CHALLENGES:
            if ccat != cat:
                continue
            mark = "✅" if cid in done_set else "⬜"
            stage = ' <span class="tag">两阶段</span>' if cid in STAGE2 else ""
            out.append('<li>%s <span class="tag">%s</span>%s <a href="/guide/%s">%s</a> <code>%s</code></li>'
                       % (mark, html.escape(diff), stage, urllib.parse.quote(cid), html.escape(title), html.escape(path)))
        out.append("</ul>")
    return "".join(out)


def render_guide(gid):
    c = CHALLENGES_BY_ID[gid]
    g = GUIDES[gid]
    steps = "".join("<li>%s</li>" % html.escape(s) for s in g["steps"])
    cmds = "".join("<pre>%s</pre>" % html.escape(x) for x in g["commands"])
    ans = "".join("<li><code>%s</code></li>" % html.escape(a) for a in g["answers"])
    stage_txt = ""
    if gid in STAGE2:
        stage_txt = '<p class="warn">阶段 2（Boss 彩蛋）提示：%s</p>' % html.escape(STAGE2[gid])
    return page("📖 题解 · %s" % html.escape(c[1]),
                html.escape("%s ｜ 难度：%s ｜ 分类：%s ｜ 入口：%s" % (c[5], c[3], c[2], c[4])),
                ('<p><b>知识点：</b>%s</p>' % html.escape(g["knowledge"])) +
                ('<p><b>分步思路：</b></p><ol>%s</ol>' % steps) +
                ('<p><b>验证命令 / 载荷：</b></p>%s' % cmds) +
                ('<p><b>答案：</b></p><ul>%s</ul>' % ans) + stage_txt +
                ('<p><b>常见坑：</b>%s</p>' % html.escape(g["pitfalls"])) +
                '<p><a href="/guide">← 返回学习模式目录</a> ｜ <a href="/">← 回新手村地图</a> ｜ <a href="/challenges">关卡表 JSON</a></p>')


REAL_CTF_PICKS = [
    ("CyLab Security Academy · picoCTF 题库", "CMU 出品，500+ 历年 picoCTF 与原创题，覆盖 Web / Crypto / Reverse / Pwn / Forensics", "https://www.cylabacademy.org/learners.html", "全方向"),
    ("OverTheWire · Bandit", "零基础 Linux / Shell 闯关，SSH 直接连，适合刚接触命令行", "https://overthewire.org/wargames/bandit/", "基础"),
    ("PortSwigger Web Security Academy", "Burp Suite 官方免费 Web 安全实验室，SQLi / XSS / SSRF / 上传全主题", "https://portswigger.net/web-security", "Web"),
    ("CTFHub · 技能树", "分模块刷题路线，Web / 信息泄露 / 文件上传 / SQL 注入等循序渐进", "https://www.ctfhub.com/", "Web"),
    ("攻防世界 · XCTF", "新手区 + 历年赛事真题，题型覆盖全方向", "https://adworld.xctf.org.cn/?lang=zh", "综合"),
    ("NSSCTF 题库", "比赛复现、校赛真题与 Writeup 社区", "https://www.nssctf.cn/", "综合"),
    ("BUUCTF", "历年 CTF 真题聚合平台（原 BUUOJ）", "https://buuoj.cn/", "综合"),
]


def render_index():
    groups = []
    for c in CHALLENGES:
        if c[2] not in groups:
            groups.append(c[2])
    total = len(CHALLENGES)
    cat_opts = "".join('<option value="%s">%s</option>' % (html.escape(c), html.escape(c)) for c in groups)
    cards = []
    for cid, title, ccat, diff, path, story, hint in CHALLENGES:
        href = path if path.startswith("/") else "/vuln/get"
        stage_badge = ' <span class="tag stage">两阶段</span>' if cid in STAGE2 else ""
        diff_cls = {"入门": "easy", "简单": "simple", "进阶": "hard"}.get(diff, "simple")
        cards.append(
            '<article class="ch-card" data-id="%s" data-cat="%s" data-diff="%s" data-status="todo">'
            '<div class="card-top"><span class="tag diff-%s">%s</span>%s'
            '<span class="done-badge">已完成</span></div>'
            '<h3><a href="%s">%s</a></h3>'
            '<code class="path">%s</code>'
            '<p class="story">%s</p>'
            '<p class="hint">提示：%s</p>'
            '</article>'
            % (html.escape(cid), html.escape(ccat), diff_cls, diff_cls, html.escape(diff), stage_badge,
               html.escape(href), html.escape(title), html.escape(path), html.escape(story), html.escape(hint))
        )
    sections = []
    card_idx = 0
    for cat in groups:
        n = sum(1 for c in CHALLENGES if c[2] == cat)
        inner = "".join(cards[card_idx:card_idx + n])
        card_idx += n
        sections.append(
            '<section class="cat-section" data-cat="%s">'
            '<div class="sec-head"><h2>%s</h2><span class="sec-count">%d 关</span></div>'
            '<p class="region">%s</p><div class="card-grid">%s</div></section>'
            % (html.escape(cat), html.escape(cat), n, html.escape(REGION_STORY.get(cat, "")), inner)
        )
    picks = "".join(
        '<a class="pick-card" href="%s" target="_blank" rel="noopener noreferrer">'
        '<span class="tag pick-tag">%s</span><strong>%s</strong><span class="pick-desc">%s</span>'
        '<span class="pick-go">打开官方题库 ↗</span></a>'
        % (url, html.escape(tag), html.escape(name), html.escape(desc))
        for name, desc, url, tag in REAL_CTF_PICKS
    )
    body = """<!doctype html>
<html lang="zh-CN">
<meta charset=utf-8>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VulnLab · CTF 新手村靶场</title>
<style>
:root{--bg:#070b14;--panel:#0f1626;--panel2:#141d30;--border:#243149;--text:#e7ecf5;--muted:#93a1b8;--accent:#7c9cff;--accent2:#a78bfa;--ok:#34d399;--warn:#fbbf24;--danger:#f87171;--mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(1100px 500px at 50% -180px,rgba(124,156,255,.22),transparent 65%),var(--bg);color:var(--text);font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,"Noto Sans SC",sans-serif}
a{color:#9db8ff;text-decoration:none}a:hover{text-decoration:underline}
code{font-family:var(--mono);background:#0b1220;border:1px solid var(--border);padding:1px 6px;border-radius:6px;color:#c8d7ff;font-size:12px}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 56px}
.hero{background:linear-gradient(180deg,rgba(20,29,48,.92),rgba(15,22,38,.92));border:1px solid var(--border);border-radius:18px;padding:22px 24px 20px;margin-bottom:16px;box-shadow:0 18px 60px rgba(0,0,0,.28)}
.hero-top{display:flex;align-items:center;gap:8px;margin-bottom:8px}
.brand-dot{width:10px;height:10px;border-radius:50%;background:var(--accent);box-shadow:0 0 14px var(--accent)}
.brand-name{font-family:var(--mono);font-weight:700;letter-spacing:.08em;color:#c7d6ff;font-size:12px;text-transform:uppercase}
.pill{font-size:11px;color:var(--muted);border:1px solid var(--border);background:rgba(7,11,20,.35);border-radius:999px;padding:1px 8px}
h1{margin:0 0 6px;font-size:25px;letter-spacing:-.02em;color:#f3f6ff}
.lead{margin:0 0 10px;color:#c6d1e6}
.lead b{color:#fff}
blockquote{margin:10px 0 16px;padding:10px 14px;border-left:3px solid var(--accent2);background:rgba(167,139,250,.08);border-radius:0 10px 10px 0;color:#cbd5e1;font-size:13px}
.stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-bottom:10px}
.stat{background:var(--panel2);border:1px solid var(--border);border-radius:12px;padding:9px 12px;display:flex;flex-direction:column}
.stat-num{font:700 19px/1.2 var(--mono);color:#fff}
.stat-label{font-size:11px;color:var(--muted);margin-top:2px}
.progress{height:8px;background:#0b1220;border:1px solid var(--border);border-radius:999px;overflow:hidden}
.progress span{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--accent),var(--ok));transition:width .35s ease}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:10px 12px;margin-bottom:18px;position:sticky;top:10px;z-index:5;backdrop-filter:blur(10px)}
.toolbar input,.toolbar select{background:#0b1220;color:var(--text);border:1px solid var(--border);border-radius:9px;padding:7px 10px;font:inherit;outline:none}
.toolbar input{flex:1 1 220px;min-width:160px}
.toolbar input:focus,.toolbar select:focus{border-color:var(--accent);box-shadow:0 0 0 2px rgba(124,156,255,.15)}
.toolbar .visible-count{margin-left:auto;color:var(--muted);font-size:12px;font-family:var(--mono)}
.cat-section{margin:22px 0 26px}
.sec-head{display:flex;align-items:baseline;gap:10px}
.sec-head h2{margin:0;font-size:18px;color:#e9efff}
.sec-count{font:12px var(--mono);color:var(--muted)}
.region{color:var(--warn);font-size:13px;margin:2px 0 10px}
.card-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(265px,1fr));gap:10px}
.ch-card{background:var(--panel);border:1px solid var(--border);border-radius:13px;padding:12px 13px 11px;display:flex;flex-direction:column;min-height:168px;transition:border-color .15s,transform .15s,background .15s}
.ch-card:hover{border-color:#3b5680;background:#111a2c;transform:translateY(-1px)}
.ch-card[data-status="done"]{border-color:rgba(52,211,153,.5);background:linear-gradient(180deg,rgba(52,211,153,.07),var(--panel))}
.card-top{display:flex;gap:6px;align-items:center;margin-bottom:6px;flex-wrap:wrap}
.tag{display:inline-block;background:#0b1220;border:1px solid var(--border);border-radius:6px;padding:1px 7px;font-size:11px;color:#a9b8cf;font-family:var(--mono)}
.tag.diff-easy{color:#86efac;border-color:rgba(52,211,153,.3)}
.tag.diff-simple{color:#93c5fd;border-color:rgba(96,165,250,.3)}
.tag.diff-hard{color:#fcd34d;border-color:rgba(251,191,36,.3)}
.tag.stage{border-color:#8B5CF6;color:#c4b5fd}
.done-badge{display:none;margin-left:auto;font-size:11px;color:var(--ok);font-weight:600}
.ch-card[data-status="done"] .done-badge{display:inline}
.ch-card h3{margin:0 0 5px;font-size:15px;line-height:1.4}
.ch-card h3 a{color:#eaf1ff}
.ch-card .path{align-self:flex-start;margin-bottom:7px}
.story{color:#cbd5e1;font-size:12.5px;margin:0 0 6px;flex:1}
.hint{color:var(--muted);font-size:11.5px;margin:0}
.real{margin-top:34px;padding-top:20px;border-top:1px solid var(--border)}
.real h2{margin:0 0 4px;font-size:19px}
.muted{color:var(--muted);font-size:12.5px;margin:0 0 12px}
.real-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:10px}
.pick-card{display:flex;flex-direction:column;gap:5px;background:var(--panel);border:1px solid var(--border);border-radius:13px;padding:12px 13px;color:var(--text)}
.pick-card:hover{border-color:var(--accent);text-decoration:none}
.pick-tag{align-self:flex-start;color:#c7d6ff}.pick-card strong{font-size:14px}
.pick-desc{color:var(--muted);font-size:12px;line-height:1.55;flex:1}
.pick-go{color:#9db8ff;font-size:12px;font-weight:600}
footer{margin-top:28px;padding-top:14px;border-top:1px solid var(--border);color:var(--muted);font-size:12.5px;line-height:1.9}
.hidden{display:none !important}
@media(max-width:640px){.wrap{padding:16px 12px 40px}.hero{padding:16px}.stats{grid-template-columns:1fr 1fr}h1{font-size:21px}.toolbar{position:static}}
</style>
<body>
<div class="wrap">
<header class="hero">
  <div class="hero-top"><span class="brand-dot"></span><span class="brand-name">VulnLab</span><span class="pill">本地靶场 v1.1</span></div>
  <h1>VulnLab · CTF 新手村靶场</h1>
  <p class="lead">共 <b>__TOTAL__</b> 个关卡 · 54 份题解 · 6 大方向 · 只在本机跑</p>
  <blockquote>欢迎来到新手村！村长把秘密塞进了村口那台老服务器，还雇了一群爱吐槽的 NPC 看门：酒馆老板把菜单拼进了 SQL，公告牌只会复读，网管 ping 人连引号都不加……<br>每个关卡都埋了统一格式的 flag（flag 大括号格式，页面提示里不会直接给答案）。旧 14 关全部是「两阶段」：阶段 1 拿明面 flag，阶段 2 找 Boss 彩蛋。别对外开放；机器可读关卡表见 <a href="/challenges">/challenges</a>。</blockquote>
  <div class="stats">
    <div class="stat"><span class="stat-num" id="done-count">0</span><span class="stat-label">已完成 / __TOTAL__ 关</span></div>
    <div class="stat"><span class="stat-num" id="done-pct">0%</span><span class="stat-label">学习进度</span></div>
    <div class="stat"><span class="stat-num">__TOTAL__</span><span class="stat-label">本地关卡</span></div>
  </div>
  <div class="progress"><span id="done-fill"></span></div>
</header>
<section class="toolbar" aria-label="关卡筛选">
  <input id="q" type="search" placeholder="搜索关卡标题 / 路径 / 故事 / 提示…" aria-label="搜索关卡">
  <select id="cat" aria-label="分类"><option value="all">全部分类</option>__CAT_OPTS__</select>
  <select id="diff" aria-label="难度"><option value="all">全部难度</option><option value="easy">入门</option><option value="simple">简单</option><option value="hard">进阶</option></select>
  <select id="status" aria-label="状态"><option value="all">全部状态</option><option value="todo">未完成</option><option value="done">已完成</option></select>
  <span class="visible-count" id="visible-count">显示 __TOTAL__ / __TOTAL__ 关</span>
</section>
<main id="challenge-list">
__SECTIONS__
</main>
<section class="real">
  <h2>🎯 CTF 真题精选</h2>
  <p class="muted">本地练完手，再去官方题库做历年真题与公开赛题；这里只提供官方入口，不搬运题面/附件，请在各平台注册并遵守规则。</p>
  <div class="real-grid">__PICKS__</div>
</section>
<footer>
  建议顺序：入门（信息泄露 / 编码 / Reverse / Misc / Crypto / Pwn）→ 简单（逻辑与权限）→ 进阶（SQL 注入 / XXE 两阶段彩蛋）。
  <br>📖 卡住了想看分步思路？<a href="/guide">进入学习模式（题解，含剧透）</a> ｜ <a href="/progress">进度板</a> ｜ <a href="/mistakes">错题本</a> ｜ <a href="/challenges">关卡表 JSON</a>
  <br>命令行可运行 <code>python scripts/web/lab/vuln_lab.py --guide</code>。
</footer>
</div>
<script src="/lab.js" defer></script>
</body>
</html>"""
    return (body.replace("__TOTAL__", str(total))
                .replace("__CAT_OPTS__", cat_opts)
                .replace("__SECTIONS__", "".join(sections))
                .replace("__PICKS__", picks))


LAB_JS = """(function () {
  function $(id) { return document.getElementById(id); }
  function applyFilters() {
    var q = ($('q').value || '').trim().toLowerCase();
    var cat = $('cat').value;
    var diff = $('diff').value;
    var status = $('status').value;
    var cards = document.querySelectorAll('.ch-card');
    var visible = 0;
    cards.forEach(function (card) {
      var match = true;
      if (cat !== 'all' && card.dataset.cat !== cat) match = false;
      if (diff !== 'all' && card.dataset.diff !== diff) match = false;
      if (status !== 'all' && card.dataset.status !== status) match = false;
      if (q && card.textContent.toLowerCase().indexOf(q) === -1) match = false;
      card.classList.toggle('hidden', !match);
      if (match) visible++;
    });
    document.querySelectorAll('.cat-section').forEach(function (sec) {
      var any = sec.querySelector('.ch-card:not(.hidden)');
      sec.classList.toggle('hidden', !any);
    });
    $('visible-count').textContent = '显示 ' + visible + ' / ' + cards.length + ' 关';
  }
  async function loadProgress() {
    try {
      var res = await fetch('/api/progress');
      var data = await res.json();
      var done = new Set(data.done || []);
      document.querySelectorAll('.ch-card').forEach(function (card) {
        card.dataset.status = done.has(card.dataset.id) ? 'done' : 'todo';
      });
      var count = done.size, total = data.total || document.querySelectorAll('.ch-card').length;
      var pct = total ? Math.round(count * 1000 / total) / 10 : 0;
      $('done-count').textContent = count;
      $('done-pct').textContent = pct + '%';
      $('done-fill').style.width = pct + '%';
      applyFilters();
    } catch (e) { /* 进度接口不可用时保持静态列表 */ }
  }
  document.addEventListener('DOMContentLoaded', function () {
    ['q', 'cat', 'diff', 'status'].forEach(function (id) {
      $(id).addEventListener('input', applyFilters);
      $(id).addEventListener('change', applyFilters);
    });
    loadProgress();
  });
})();
"""

# 入门关卡的编码文本（运行时计算好，页面直接嵌入；源码中不出现编码关 flag 明文）
B64_FLAG = 'ZmxhZ3tiYXNlNjRfaXNfZWFzeX0='
ROT_FLAG = 'synt{ebg13_vf_rnfl}'
URL_FLAG = 'flag%7Burl_encode_is_easy%7D'
HEX_FLAG = '666c61677b6865785f656e636f64655f69735f656173797d'

PAGE_STYLE = "font:14px/1.75 ui-monospace,Consolas,monospace;background:#090A0B;color:#e7e8ea;padding:28px;max-width:900px;margin:auto"


def page(title, story, body, tip=""):
    """统一的新手村页面壳：有趣标题 + 小剧场吐槽 story + 功能体 body + 可选直白 tip。"""
    tip_html = ('<p style="color:#6b7280;font-size:12px">%s</p>' % tip) if tip else ""
    return ('<html><body style="%s"><h3>%s</h3><p style="color:#9aa4b2">%s</p>%s%s</body></html>'
            % (PAGE_STYLE, title, story, body, tip_html))


class H(BaseHTTPRequestHandler):
    server_version = "VulnLab/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[lab] %s %s\n" % (self.command, self.path.split("?")[0]))

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra_headers=None):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Lab", "vuln")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        # 头和体必须一次性写出：部分安全软件的网络过滤驱动（火绒 WFP 等）会丢弃
        # 同一条连接上的第 2 次写入，分两次写（end_headers() 再 write(body)）
        # 会导致客户端只收到响应头、收不到响应体。
        self._headers_buffer.append(b"\r\n")
        self._headers_buffer.append(b)
        self.flush_headers()

    def _send_redirect(self, location):
        """302 跳转（同样一次 write，避免被网络过滤驱动丢掉 body）。"""
        b = b"continue"
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Connection", "close")
        self._headers_buffer.append(b"\r\n")
        self._headers_buffer.append(b)
        self.flush_headers()

    def _q(self):
        return urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)

    # ---------- 其余漏洞靶位的模拟（不真执行命令、不真读盘） ----------
    def _cmd_sim(self, v):
        low = v.lower()
        if "sleep 5" in low or ("ping" in low and "-n 6" in low):
            time.sleep(5)
        out = []
        if "echo w7xk" in low:
            out.append("W7XK")
        if "id" in v and (";" in v or "|" in v or "$(" in v or "`" in v):
            out.append("uid=33(www-data) gid=33(www-data) groups=33(www-data)")
        # 第 30 轮（v1.1.0）阶段 2：cat /flag 读老板的保险箱
        if "cat /flag" in low or "cat flag" in low:
            out.append("flag{s2_cmd_cat_flag}")
        if not out:
            return "<pre>ping: %s: Name or service not known</pre><p>网管：别乱试啊，我这儿可是生产环境（并不是）。</p>" % v[:60]
        return "<pre>%s</pre><p>网管：诶诶诶，你这是在 ping 什么奇怪的东西？</p>" % NL.join(out)

    def _path_sim(self, f):
        s = urllib.parse.unquote(f)
        if "win.ini" in s.lower():
            return "[fonts]" + NL + "[extensions]" + NL + "[mci extensions]" + NL + "<!-- 门卫大爷：Windows 的 ini 也敢看？ -->"
        if "php://filter" in s:
            return "cm9vdDp4OjA6MDpyb290Oi9yb290Oi9iaW4vYmFzaA=="
        # 第 30 轮（v1.1.0）阶段 2：根目录 /flag（必须先有穿越迹象，再指向含 flag 的文件）
        if "flag" in s.lower() and (".." in s or s.startswith("/") or s.lower().startswith("file:")):
            return "flag{s2_path_root_flag}" + NL + "<!-- 门卫大爷：机房根目录藏了块蛋糕，你咋知道的路？ -->"
        if ".." in s or s.startswith("/") or s.lower().startswith("file:"):
            return ("root:x:0:0:root:/root:/bin/bash" + NL +
                    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin" + NL +
                    "<!-- 门卫大爷：../../ 走得挺熟练啊，下次记得别踩草坪 -->")
        return "readme: 这是正常文件内容" + NL + "<!-- 门卫大爷：只给你看说明书，别乱翻柜子 -->"

    def _ssrf_sim(self, u):
        s = urllib.parse.unquote(u).lower()
        if "169.254.169.254" in s:
            # 第 30 轮（v1.1.0）阶段 2：user-data / IAM 凭证
            if "user-data" in s or "security-credentials" in s or "iam" in s:
                return "user-data:" + NL + "flag{s2_ssrf_iam_creds}" + NL + "<!-- 云管家：IAM 凭证也敢往外递？ -->"
            return ("ami-id" + NL + "instance-id" + NL + "i-0a1b2c3d4e" + NL +
                    "<!-- 云管家：元数据就到这儿了……真的吗？再翻翻 user-data？ -->")
        if s.startswith("file:"):
            return "root:x:0:0:root:/root:/bin/bash" + NL + "<!-- 服务器：你让我取 file://，我就取了 -->"
        if "6379" in s or "redis" in s:
            return "# Server" + NL + "redis_version:6.2.6" + NL + "role:master" + NL
        if "127.0.0.1" in s or "localhost" in s or "2130706433" in s:
            return "<html><title>Internal Dashboard</title><body>welcome<p>内部告示：这里只对内网开放（但服务器替你来了）。</p></body></html>"
        return "fetch failed: " + s[:60] + "（服务器摊手：这地址我也不认识）"

    def _ssti_sim(self, v):
        # 第 30 轮（v1.1.0）阶段 2：{{flag}} 直接读出全局变量
        if re.search(r"\{\{\s*flag\s*\}\}|\$\{\s*flag\s*\}|#\{\s*flag\s*\}", v):
            return re.sub(r"(\{\{\s*flag\s*\}\}|\$\{\s*flag\s*\}|#\{\s*flag\s*\})", "flag{s2_ssti_global_flag}", v, count=1)
        m = re.search(r"\{\{\s*7\*7\s*\}\}|\$\{\s*7\*7\s*\}|#\{\s*7\*7\s*\}|<%=\s*7\*7\s*%>|@\(\s*7\*7\s*\)|\*\{\s*7\*7\s*\}", v)
        if m:
            return v.replace(m.group(0), "49")
        return v

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self._headers_buffer.append(b"\r\n")
        self.flush_headers()

    # ---------- GET ----------
    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        qs = self._q()
        v = qs.get("id", ["1"])[0]

        if p == "/":
            return self._send(200, render_index())
        if p == "/lab.js":
            return self._send(200, LAB_JS, "application/javascript; charset=utf-8")

        # 联合查询回显
        if p == "/vuln/get":
            if handles_sleep(v):
                return self._send(200, "<h1>slow</h1><!-- 酒馆老板打了个哈欠：这单怎么做得这么慢？ -->")
            rep = extract_report(v)
            if rep:
                return self._send(200, "<h1>error</h1><pre>%s</pre><!-- 老板：报错别慌，报错里往往藏着答案。 -->" % rep)
            # ORDER BY 模拟：列数越界按 MySQL 的样子报错，用来做二分定列
            mo = re.search(r"order\s+by\s+(\d+)", v, re.I)
            if mo:
                n = int(mo.group(1))
                if n > 3:
                    return self._send(200, "<h1>error</h1><pre>%s</pre><!-- 老板：菜单就 3 列，你点第 4 列是想让我倒闭吗？ -->"
                                      % (MYSQL_ERR % ("Unknown column '%d' in 'order clause'" % n)))
                html = "<h1>user</h1><table border=1>"
                for r in q("SELECT id,username,password FROM users"):
                    html += "<tr>" + "".join("<td>%s</td>" % c for c in r) + "</tr>"
                return self._send(200, html + "</table><p>酒馆老板：3 列菜单，童叟无欺（账本？账本另算）。</p>")

            # UNION 模拟：把 union select 后面的列表达式真跑一遍，回显到表格里
            mu = re.search(r"union\s+select\s+(.+?)(?:--|#|/\*|$)", v, re.I | re.S)
            if mu:
                part = mu.group(1)
                cols2, depth, buf = [], 0, ""
                for ch in part:
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                    if ch == "," and depth == 0:
                        cols2.append(buf.strip())
                        buf = ""
                    else:
                        buf += ch
                if buf.strip():
                    cols2.append(buf.strip())
                if len(cols2) != 3:
                    return self._send(200, "<h1>error</h1><pre>%s</pre><!-- 老板：UNION 两边列数要对齐，不然账本对不上。 -->"
                                      % (MYSQL_ERR % "The used SELECT statements have a different number of columns"))
                expr = ", ".join(cols2)
                expr = (expr.replace("database()", "'wardrobe'")
                            .replace("user()", "'lab@localhost'")
                            .replace("version()", "'5.7.44-lab'"))
                try:
                    rows = q("SELECT " + expr)
                except Exception:
                    rows = [tuple((c[:40] if isinstance(c, str) else c) for c in cols2)]
                html = "<h1>user</h1><table border=1>"
                for r in rows:
                    html += "<tr>" + "".join("<td>%s</td>" % c for c in r) + "</tr>"
                return self._send(200, html + "</table><p>酒馆老板：你点的「隐藏菜单」到了，趁热吃。</p>")

            sql = "SELECT id,username,password FROM users WHERE id=%s" % v
            try:
                rows = q(sql)
            except Exception as e:
                return self._send(200, "<h1>error</h1><pre>%s</pre><!-- 老板：你把我家 SQL 语法吓哭了。 -->" % (MYSQL_ERR % str(e)[:60]))
            html = "<h1>user</h1><table border=1>"
            for r in rows:
                html += "<tr>" + "".join("<td>%s</td>" % c for c in r) + "</tr>"
            return self._send(200, html + "</table><p>酒馆老板：这是 %s 号客人的点单，账本我可没给你看哦。</p>" % str(v)[:16])

        # 报错注入
        if p == "/vuln/err":
            if handles_sleep(v):
                return self._send(200, "slow <!-- 店小二：后厨卡住了，可能是有人让它 sleep 了 -->")
            rep = extract_report(v)
            if rep:
                return self._send(200, "<pre>%s</pre><p>店小二：老板又骂数据库了，不过骂声里好像夹了点东西……</p>" % rep)
            try:
                q("SELECT id,username FROM users WHERE id=%s" % v)
                return self._send(200, "<p>ok</p><p>店小二：一切正常，什么都没发生（才怪）。</p>")
            except Exception as e:
                return self._send(200, "<pre>%s</pre><p>店小二：你一句 SQL 把老板的茶壶都吓掉了。</p>" % (MYSQL_ERR % str(e)[:60]))

        # 布尔盲注：只回 OK / FAIL，不给别的信息（注释里是没有 OK/FAIL 字样的吐槽，避免干扰判据）
        if p == "/vuln/bool":
            if handles_sleep(v):
                return self._send(200, "OK <!-- 布尔村保安：行，放行（顺便打了个盹） -->")
            sql = "SELECT id FROM users WHERE id=%s" % v
            try:
                rows = q(sql)
                return self._send(200, "OK <!-- 布尔村保安：行，放行 -->" if rows else "FAIL <!-- 布尔村保安：不行，退回去 -->")
            except Exception:
                return self._send(200, "FAIL <!-- 布尔村保安：你语法没写对，退回去 -->")

        # 时间盲注
        if p == "/vuln/time":
            # 先把 sleep(...) 换成 1，让条件真的跑一次；条件成立才延迟。
            # 这是时间盲注的关键：延迟必须与条件真假绑定，否则真假都慢，判据失效。
            m = re.search(r"(?:sleep|pg_sleep|benchmark)\s*\(\s*[\d.]+", v, re.I)
            secs = 0.0
            if m:
                num = re.findall(r"[\d.]+", m.group(0))
                secs = float(num[-1]) if num else 0.0
            v2 = re.sub(r"(?:sleep|pg_sleep|benchmark)\s*\([^)]*\)", "1", v, flags=re.I)
            v3 = re.sub(r"(--|#|/\*).*$", "", v2, flags=re.S)
            if "'" in v3:
                v3 = v3.replace("'", "", 1)
            v3 = (v3.replace("database()", "'wardrobe'")
                    .replace("user()", "'lab@localhost'")
                    .replace("version()", "'5.7.44-lab'"))
            rows = None
            try:
                rows = bool(q("SELECT id FROM users WHERE id=%s" % v3))
            except Exception:
                rows = None
            if rows is None:
                if re.search(r"1\s*=\s*1", v2):
                    rows = True
                elif re.search(r"1\s*=\s*2", v2):
                    rows = False
                else:
                    try:
                        rows = bool(q("SELECT id FROM users WHERE id=%s" % v2))
                    except Exception:
                        rows = False
            body = "OK <!-- 时间村保安：行（刚睡醒） -->" if rows else "FAIL <!-- 时间村保安：不行（秒回，没睡着） -->"
            if secs and rows:
                time.sleep(min(secs, 10))
                return self._send(200, body.replace("行（刚睡醒）", "行，刚打了个哈欠 (slept)"))
            return self._send(200, body)

        # ---------- 第 45 轮（v1.11.0）：靶场新篇试点 /challenge/<id> 与附件下载 ----------
        if p.startswith("/challenge/"):
            cid = urllib.parse.unquote(p[len("/challenge/"):]).strip("/")
            if cid in _ARENA.ARENA_BY_ID:
                ch = _ARENA.ARENA_BY_ID[cid]
                return self._send(200, page("🧩 新篇 · %s" % ch[1], html_mod.escape(ch[5]),
                                            _ARENA.render_body(cid), tip=html_mod.escape(ch[6])))
            return self._send(404, page("没有这个新篇关卡", "地图上暂时找不到这块新大陆。",
                                        '<p>没有这个关卡 id：%s。回 <a href="/">新手村地图</a> 看看吧。</p>' % html_mod.escape(cid[:40])))
        if p.startswith("/lab/file/"):
            rest = p[len("/lab/file/"):]
            if "/" in rest:
                cid_raw, fn_raw = rest.split("/", 1)
                data, mime = _ARENA.find_attachment(urllib.parse.unquote(cid_raw), urllib.parse.unquote(fn_raw))
                if data is not None:
                    fn = urllib.parse.unquote(fn_raw)
                    return self._send(200, data, mime or "application/octet-stream",
                                      extra_headers={"Content-Disposition": 'attachment; filename="%s"' % fn.replace('"', "")})
            return self._send(404, "attachment not found", "text/plain; charset=utf-8")

        # ---------- 第 29 轮（v1.0.0）：新手村 easy 关卡（20 个）；第 30 轮补齐有趣文案 ----------
        if p == "/challenges":
            chal = []
            for cid, title, cat, diff, path, story, hint in CHALLENGES:
                item = {"id": cid, "title": title, "category": cat, "difficulty": diff,
                        "path": path, "story": story, "hint": hint, "stages": 2 if cid in STAGE2 else 1,
                        "guide": "/guide/%s" % cid}
                if cid in STAGE2:
                    item["stage2_hint"] = STAGE2[cid]
                chal.append(item)
            return self._send(200, json.dumps({"lab": "VulnLab", "version": "1.1", "count": len(CHALLENGES),
                "challenges": chal}, ensure_ascii=False), "application/json; charset=utf-8")
        # ---------- 第 32 轮（v1.3.0）：进度同步（靶场端学习进度板） ----------
        if p == "/api/progress":
            return self._send(200, json.dumps(_progress_payload(), ensure_ascii=False), "application/json; charset=utf-8")
        if p == "/api/next":
            return self._send(200, json.dumps(_next_payload(), ensure_ascii=False), "application/json; charset=utf-8")
        if p == "/progress":
            return self._send(200, render_progress())
        if p == "/api/mistakes":
            return self._send(200, json.dumps(_mistakes_payload(), ensure_ascii=False), "application/json; charset=utf-8")
        if p == "/mistakes":
            return self._send(200, render_mistakes())
        # ---------- 第 31 轮（v1.2.0）：学习模式（题解 / 学校模式） ----------
        if p == "/guide":
            return self._send(200, render_guide_index())
        if p.startswith("/guide/"):
            gid = urllib.parse.unquote(p[len("/guide/"):]).strip("/")
            if gid in CHALLENGES_BY_ID and gid in GUIDES:
                if qs.get("format", ["html"])[0] == "json":
                    return self._send(200, json.dumps(guide_json(gid), ensure_ascii=False), "application/json; charset=utf-8")
                _record_guide_view(gid)   # 第 39 轮（v1.9.0）：只看 HTML 题解页才记；5 分钟冷却；?format=json 不计
                return self._send(200, render_guide(gid))
            return self._send(404, page("题解不存在", "你翻遍了学习模式的抽屉，没找到这份题解。",
                                        '<p>没有这个关卡 id：%s。回 <a href="/guide">学习模式目录</a> 看看吧。</p>' % html_mod.escape(gid[:40])))
        if p == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /easy/hidden-admin\n# 村长：写在这儿应该没人会看吧？\n", "text/plain; charset=utf-8")
        if p == "/easy/hidden-admin":
            return self._send(200, page("后台入口（偷偷进来的吧）",
                "村长的黑板写着「游客止步」，你偏偏顺着 Disallow 摸到了后门——门卫正在打盹。",
                "<h3>后台入口</h3><p>flag{robots_txt_is_easy}</p><p>村长：这届游客怎么都这么听话看 robots.txt？</p>"))
        if p == "/easy/headers":
            return self._send(200, page("这一页真的什么都没有吗",
                "页面正文干干净净，只有响应头里有人用铅笔写了张小纸条——别只盯着屏幕，抬头看看信封。",
                "<p>这一页什么都没写……真的吗？</p><p>（吐槽：内容为空不代表心里没话，去看看响应头。）</p>"),
                extra_headers={"X-Flag": "flag{look_at_headers}"})
        if p == "/easy/cookie":
            ck = self.headers.get("Cookie") or ""
            if "admin=1" in ck:
                return self._send(200, page("欢迎管理员（饼干真香）",
                    "你把浏览器里的小饼干改成了 admin=1，网站立刻给你端上了管理员专用茶点。",
                    "<h3>欢迎管理员</h3><p>flag{cookie_admin_1}</p><p>系统：下次记得把饼干放冰箱。</p>"))
            return self._send(200, page("普通用户的下午茶",
                "网站判断你是不是管理员的标准，居然只是你浏览器里那块叫 cookie 的小饼干。",
                "<p>普通用户页面：只有 admin=1 才能看到秘密。</p><p>系统：你的饼干上写着 admin=0，凑合吃吧。</p>",
                "改 Cookie：带上 Cookie: admin=1 再请求一次。"), extra_headers={"Set-Cookie": "admin=0; Path=/"})
        if p == "/easy/comment":
            return self._send(200, page("公告（设计师的悄悄话）",
                "设计师把心事写进了 HTML 注释，以为没人会右键查看源代码。",
                "<h3>公告</h3><p>右键查看源代码，看看有没有藏东西。</p><!-- flag{html_comment_hidden} --><p>设计师：注释是只写给知己看的。</p>"))
        if p == "/easy/source":
            if qs.get("source", ["0"])[0] == "1":
                return self._send(200, page("源码泄露（管理员忘了关灯）",
                    "你随手加了个 ?source=1，后台居然真的把源码端了出来——连注释都没删。",
                    "<pre>// 泄露的源码\n$flag = 'flag{source_leak}'; // 哈哈\n// 程序员：注释先留着，回头删（然后忘了）\n</pre>"))
            return self._send(200, page("仅管理员可见源码？",
                "页面说「只有管理员能看源码」，但它的权限检查只认一个好骗的 URL 参数。",
                "<p>只有管理员能看源码……试试 ?source=1 ？</p>"))
        if p == "/easy/base64":
            return self._send(200, page("一串看起来很眼熟的乱码",
                "页面贴了张纸条：ZmxhZ3ti...，末尾的等号像极了它在说「我只是被 base64 了一下」。",
                "<h3>Base64 解密</h3><p>" + B64_FLAG + "</p><p>提示：base64 解码后就是 flag。</p><p>乱码君：别看我，我只是换了件衣服。</p>"))
        if p == "/easy/rot13":
            return self._send(200, page("字母集体挪了 13 个座位",
                "古早的加密仪式：所有字母往后挪 13 位，s 变成 f，y 变成 l……",
                "<h3>ROT13</h3><p>" + ROT_FLAG + "</p><p>提示：ROT13（每个字母往后移 13 位）。</p><p>字母们：挪完座位我们就不认识自己了。</p>"))
        if p == "/easy/urlencode":
            return self._send(200, page("百分号开会",
                "一串 %66%6c... 挤在页面角落，每个百分号后面都跟着两个十六进制数字。",
                "<h3>URL 编码</h3><code>" + URL_FLAG + "</code><p>提示：URL 解码 / percent-decode。</p><p>% 君：我们开会呢，别数了。</p>"))
        if p == "/easy/hex":
            return self._send(200, page("十六进制小抄",
                "每两个字符是一组，66 是 f、6c 是 l……看起来很像 flag 的出生证明。",
                "<h3>Hex 编码</h3><code>" + HEX_FLAG + "</code><p>提示：每两个十六进制字符转成一个字节。</p><p>十六进制君：我们只是数字，不是天书。</p>"))
        if p == "/easy/weakpass":
            pw = qs.get("pass", [""])[0]
            if pw in ("123456", "admin123"):
                return self._send(200, page("登录成功（老板的密码真稳）",
                    "IT 部门说管理员密码「绝对猜不到」，便利贴上却粘着另一半：123456。",
                    "<p>登录成功！</p><p>flag{weak_password_admin}</p><p>管理员：这叫最高级别的安全意识（并不是）。</p>"))
            return self._send(200, page("管理员登录（猜猜密码）",
                "IT 部门贴了张便利贴：「管理员密码已改成超强密码，绝对猜不到！」便利贴上还粘着另一半：123456。",
                "<h3>登录</h3><form>用户名 admin <input name=pass placeholder=密码> <button>登录</button></form><p>提示：admin 的密码很弱，试试 /easy/weakpass?pass=123456。</p>"))
        if p == "/easy/idor":
            uid = qs.get("uid", ["1"])[0]
            if uid == "0":
                return self._send(200, page("用户 0 的档案（老板本人）",
                    "系统只检查「你登录了没」，不检查「这个工号是不是你的」，于是 uid 数字成了万能钥匙。",
                    "<h3>用户 0 的资料</h3><p>role: admin</p><p>flag{idor_uid_0}</p><p>老板：你怎么翻到 0 号去的？</p>"))
            return self._send(200, page("用户 " + uid[:20] + " 的档案",
                "系统只检查「你登录了没」，不检查「这个工号是不是你的」，于是 uid 数字成了万能钥匙。",
                "<h3>用户 " + uid[:20] + " 的资料</h3><p>role: user</p><p>提示：没有用户 0 吗？改 uid 试试。</p><p>系统：这位可是普通打工人。</p>"))
        if p == "/easy/waf":
            q_ = qs.get("q", [""])[0]
            if "flag" in q_:
                return self._send(200, page("WAF 拦截（保安很敬业）",
                    "WAF 保安拿着小本本：「只拦小写 flag！」",
                    "<p>WAF 拦截：不允许出现 flag 这个词！</p><p>保安：小样，换个写法我看看？</p>"))
            if "FLAG" in q_:
                return self._send(200, page("绕过成功（保安愣住了）",
                    "你当着他的面把输入敲成了大写，保安翻了翻小本本，没找到这一条。",
                    "<p>绕过成功！</p><p>flag{case_bypass_waf}</p><p>保安：这不算，我小本本上只写了小写……</p>"))
            return self._send(200, page("WAF 测试",
                "WAF 保安拿着小本本：「只拦小写 flag！」你打算怎么绕过他？",
                "<h3>WAF 测试</h3><p>输入里不能有 flag 这个小写词……试试大小写？</p>"))
        if p == "/easy/backup.txt":
            return self._send(200, "# 备份配置\n# 程序员留言：备份完就忘删，嘿嘿\nbackup_time=2026-12-18\nflag{backup_file_leak}\n", "text/plain; charset=utf-8")
        if p == "/easy/params":
            if (self.headers.get("X-Forwarded-For") or "") == "127.0.0.1":
                return self._send(200, page("本地管理员验证通过（纸糊的身份）",
                    "服务器只看请求头里别人随手写的一行 X-Forwarded-For，你写了 127.0.0.1，它就信了。",
                    "<p>本地管理员验证通过</p><p>flag{header_spoof_local}</p><p>服务器：既然你说是本机，那就是吧。</p>"))
            return self._send(200, page("仅本地管理员可见",
                "服务器判断「你是不是本机」时不看门牌，只看请求头里的 X-Forwarded-For。",
                "<h3>仅本地管理员可见</h3><p>提示：服务器只根据 X-Forwarded-For 判断来源。</p>"))
        if p == "/easy/js":
            return self._send(200, page("前端页面（秘密在脚本里）",
                "后端把秘密交给了前端，前端又把它写进了谁都能打开的 .js 文件里。",
                "<h3>前端页面</h3><p>秘密都在脚本里。</p><script src=\"/easy/app.js\"></script><p>前端：我只是个无辜的搬运工。</p>"))
        if p == "/easy/app.js":
            return self._send(200, "// 前端脚本\n// 前端：我真的不该把秘密写死在这儿的\nconst appName = 'VulnLab';\nconst secret = 'flag{js_file_leak}';\n", "application/javascript; charset=utf-8")
        if p == "/easy/ua":
            if "CTFbot" in (self.headers.get("User-Agent") or ""):
                return self._send(200, page("欢迎 CTFbot！（VIP 通道）",
                    "门口挂着牌子：「非 CTFbot 不得入内。」牌子没有脚，你的请求头却可以随便改。",
                    "<p>欢迎 CTFbot！</p><p>flag{user_agent_check}</p><p>门卫：早说是自家机器人嘛。</p>"))
            return self._send(200, page("UA 检查",
                "门口挂着牌子：「非 CTFbot 不得入内。」牌子没有脚，你的请求头却可以随便改。",
                "<h3>UA 检查</h3><p>只有 CTFbot 能进来。</p>"))
        if p == "/easy/method":
            return self._send(200, page("请用 POST 请求这个地址（别走正门）",
                "GET 在门口喊了半天被拒，换件马甲（POST）就从后门进去了。",
                "<h3>请用 POST 请求这个地址</h3><p>GET 表示：我也想进去，可是门卫不让。</p>"))
        if p == "/easy/redirect":
            return self._send_redirect("/easy/final-flag")
        if p == "/easy/final-flag":
            return self._send(200, page("终点站（302 的下一站）",
                "页面说「请走这边」，然后把 302 的 Location 指向了另一条街——你跟过来就对了。",
                "<h3>终点站</h3><p>flag{follow_redirect}</p><p>302：我就知道你会跟过来。</p>"))
        if p == "/easy/api/user":
            obj = {"user": "guest", "role": "user", "mood": "访客你好，这里只有公开资料；开发者的调试开关早关了。"}
            if qs.get("debug", ["0"])[0] == "1":
                obj["debug"] = True
                obj["flag"] = "flag{api_json_debug}"
                obj["mood"] = "调试模式：连底裤都给你看了（开玩笑的）。"
            return self._send(200, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")
        if p == "/easy/md5":
            if qs.get("pass", [""])[0] == "password":
                return self._send(200, page("破解成功（又是 password）",
                    "数据库里只存了密码的 MD5：5f4dcc...。它没说密码是什么，但它的明文常年霸占弱口令排行榜第一名。",
                    "<p>破解成功！</p><p>flag{md5_is_password}</p><p>MD5：我都说了我不是加密，是哈希……</p>"))
            return self._send(200, page("MD5 小挑战（弱口令排行榜）",
                "数据库里只存了密码的 MD5：5f4dcc...。它没说密码是什么，但它的明文常年霸占弱口令排行榜第一名。",
                "<h3>MD5 小挑战</h3><p>密码的 MD5: <code>5f4dcc3b5aa765d61d8327deb882cf99</code></p><p>提示：加 ?pass=明文 试试，想想最常见的弱密码。</p>"))

        # ---------- 以下八个是"其他注入类"老靶位（第 30 轮全部升级有趣文案 + 两阶段） ----------
        if p == "/vuln/xss":
            q_ = qs.get("q", [""])[0]
            body = "<h3>搜索结果</h3><p>公告牌把你写的话原封不动贴了出来，连标点都不改。</p><div id=out>" + q_ + "</div>"
            if "document.cookie" in q_:
                body += "<!-- 管理员路过公告牌，Cookie 被你的脚本叼走了：flag{s2_xss_cookie_heist} -->"
            body += "<p>公告牌：我只负责复读，出事别找我。</p>"
            return self._send(200, page("会说话的公告牌（反射型 XSS）",
                "村口公告牌会把你的留言一字不改地贴出来，连 <script> 也照单全收。", body))

        if p == "/vuln/cmd":
            host = qs.get("host", ["127.0.0.1"])[0]
            return self._send(200, self._cmd_sim(host))

        if p == "/vuln/path":
            f = qs.get("file", ["readme.txt"])[0]
            return self._send(200, self._path_sim(f))

        if p == "/vuln/ssrf":
            u = qs.get("url", ["http://example.com/"])[0]
            return self._send(200, self._ssrf_sim(u))

        if p == "/vuln/ssti":
            name = qs.get("name", ["guest"])[0]
            body = "<h3>Hello " + self._ssti_sim(name) + "</h3><p>模板魔法师：你写什么，我就念什么。</p>"
            return self._send(200, page("模板里住了个魔法师（SSTI）",
                "欢迎语模板居然听得懂 {{ }} 里的算术——你写 7*7，它就真给你端出 49。", body))

        if p == "/vuln/crlf":
            nxt = qs.get("next", ["/"])[0]
            low = nxt.lower()
            if "%0d" in low or "%0a" in low or "\r" in nxt or "\n" in nxt:
                b = b"continue"
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("X-Injected", "W7XK")
                if "x-boss" in urllib.parse.unquote(nxt).lower():
                    self.send_header("X-Stage2", "flag{s2_crlf_boss_header}")
                self.send_header("Content-Length", str(len(b)))
                self.send_header("Connection", "close")
                self._headers_buffer.append(b"\r\n")   # 同 _send：头和体一次性写出
                self._headers_buffer.append(b)
                self.flush_headers()
                return
            return self._send(200, page("跳转链接（别乱塞回车换行）",
                "跳转链接被直接塞进了 HTTP 响应头——如果你会「回车+换行」，就能在响应头里夹带私货。",
                "<a href=\"" + nxt + "\">continue</a><p>跳转员：这链接看着挺老实的吧？</p>"))

        # rc2 规划：HDR 注入（LDAP / XPath 登录绕过）模拟端点
        if p == "/vuln/ldap":
            user = qs.get("user", ["guest"])[0]
            pwd = qs.get("pass", [""])[0]
            bypass = ("*" in user or ")(" in user or "|" in user or
                      (user == "admin" and pwd == "admin123"))
            if bypass:
                return self._send(200, page("LDAP 登录（过滤器注入）",
                    "过滤器里混进了通配符，保安把所有人都当成管理员放进来了。",
                    "<p>登录成功：欢迎管理员</p><p>flag{" + "s2_hdr_ldap_bypass}</p>"))
            return self._send(200, page("LDAP 登录（过滤器注入）",
                "登录页把用户名直接拼进 LDAP 过滤器——试试通配符或闭合括号。",
                "<p>登录失败：游客无权访问。</p>"))

        if p == "/vuln/xpath":
            user = qs.get("user", ["guest"])[0]
            low = user.lower().replace(" ", "")
            bypass = ("'or'1'='1" in low or "|//" in low or "or1=1" in low)
            if bypass:
                return self._send(200, page("XPath 登录（永真条件）",
                    "XPath 查询被永真条件撑开了，第一条管理员记录直接吐了出来。",
                    "<p>登录成功：欢迎管理员</p><p>uid=0(admin)</p><p>flag{" + "s2_hdr_xpath_bypass}</p>"))
            return self._send(200, page("XPath 登录（永真条件）",
                "登录页把用户名直接拼进 XPath——想想怎么让条件恒为真。",
                "<p>登录失败：未找到匹配用户。</p>"))

        # NoSQL 模拟（第 30 轮：$regex 触发阶段 2 隐藏抽屉）
        if p == "/vuln/nosql":
            user = qs.get("user", ["admin"])[0]
            passwd = qs.get("pass", [""])[0]
            ok = False
            if "$ne" in user or "$gt" in user or "$regex" in user or "$ne" in passwd or "$regex" in passwd:
                ok = True
            elif "[" in user and "]" in user:
                ok = True
            elif user == "admin" and passwd == "admin123":
                ok = True
            resp = {"login": ok, "user": user[:80],
                    "msg": "保安：你这是什么操作符？！（放行）" if ok else "保安：少来这套，用户名密码拿来。"}
            if ok and ("$regex" in user or "$regex" in passwd):
                resp["drawer"] = "flag{s2_nosql_regex_drawer}"
            return self._send(200, json.dumps(resp, ensure_ascii=False), "application/json; charset=utf-8")

        # beta2：上传后的文件访问（.php 可触发命令）
        if p.startswith("/uploads/"):
            name = urllib.parse.unquote(p[len("/uploads/"):])
            content = UPLOAD_STORE.get(name)
            if content is None:
                return self._send(404, "not found", "text/plain; charset=utf-8")
            if name.lower().endswith(".php") and qs.get("cmd"):
                cmd = urllib.parse.unquote(qs.get("cmd", [""])[0])
                low = cmd.lower()
                if "flag" in low:
                    out = "flag{" + "s2_upload_webshell}" + "\n"
                elif "id" in low:
                    out = "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
                else:
                    out = "OK\n"
                return self._send(200, out + "<!-- 上传的 webshell：system($_GET[cmd]) 模拟执行 -->")
            return self._send(200, content, "text/plain; charset=utf-8")

        # beta2：无字母数字 RCE（WAF 拦 ASCII 字母/数字；~ 位运算编码可绕过）
        if p == "/vuln/noalnum":
            raw_q = urllib.parse.urlparse(self.path).query
            code = urllib.parse.parse_qs(raw_q, encoding="latin-1", keep_blank_values=True).get("code", [""])[0]
            if re.search(r"[A-Za-z0-9]", code):
                return self._send(200, page("无字母数字 RCE",
                    "保安把字母和数字全没收了，只留下符号。",
                    "<p>WAF：检测到字母/数字，已拦截。提示：试试 PHP 的 ~ 位运算。</p>"))
            decoded = []
            for m in re.finditer(r"~['\"]([^'\"]*)['\"]", code):
                lit = m.group(1).encode("latin-1", "replace")
                decoded.append("".join(chr((~b) & 0xFF) for b in lit))
            joined = " ".join(decoded)
            low = joined.lower()
            if "phpinfo" in low:
                return self._send(200, page("无字母数字 RCE", "没有字母数字也能施法？",
                    "<pre>PHP Version 5.6.40-lab\nSystem: Linux lab 5.15 x86_64</pre><p>魔术师：位运算把字变回来了。</p>"))
            if any(k in low for k in ("/flag", "flag")) and any(f in low for f in ("system", "highlight_file", "show_source", "readfile")):
                return self._send(200, page("无字母数字 RCE", "没有字母数字也能施法？",
                    "<pre>" + "flag{" + "s2_noalnum_rce}" + "</pre><p>魔术师：连字母数字都没用，就把保险箱打开了。</p>"))
            return self._send(200, page("无字母数字 RCE", "没有字母数字也能施法？",
                "<p>OK：无字母数字表达式已执行（没有输出）。</p><p>解码出的字符串：%s</p>" % (joined[:200].replace("<", "&lt;") or "(空)")))

        return self._send(404, page("没这间屋子", "你推开了新手村的一扇门，里面只有蜘蛛网和一张纸条：404。", "<p>no such lab</p>"))

    # ---------- POST ----------
    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")

        # beta2：任意文件上传（不检查扩展名/内容，传完可从 /uploads/<name> 访问）
        if p == "/vuln/upload":
            m = re.search(r'filename="([^"]+)"', raw)
            if not m:
                return self._send(400, page("文件上传", "上传口：你连文件都没带？", "<p>缺少 multipart 的 filename 字段</p>"))
            fname = os.path.basename(m.group(1))
            idx = raw.find("\r\n\r\n")
            content = raw[idx + 4:] if idx >= 0 else ""
            content = re.sub(r"\r\n--[^\r\n]*--?\s*$", "", content)
            UPLOAD_STORE[fname] = content
            link = "/uploads/" + urllib.parse.quote(fname)
            return self._send(200, page("文件上传", "上传口：只看后缀，内容不管。",
                '<p>上传成功：<a href="%s">%s</a></p>' % (link, link)))
        if p == "/api/submit":
            try:
                obj = json.loads(raw or "{}")
            except Exception:
                return self._send(400, json.dumps({"ok": False, "status": "bad_json", "message": "请求体不是合法 JSON"}, ensure_ascii=False), "application/json; charset=utf-8")
            flag = str(obj.get("flag", "")).strip() if isinstance(obj, dict) else ""
            cid_in = str(obj.get("challenge_id", "")).strip() if isinstance(obj, dict) else ""
            if cid_in and cid_in not in CHALLENGES_BY_ID:
                return self._send(400, json.dumps({"ok": False, "status": "bad_challenge_id",
                    "message": "没有这个关卡 id：%s（请从 /challenges 或 GUI 下拉里选）" % cid_in[:40]},
                    ensure_ascii=False), "application/json; charset=utf-8")
            if not flag:
                return self._send(200, json.dumps({"ok": False, "status": "empty", "message": "flag 不能为空：把页面/题解里拿到的 flag 粘进来。"}, ensure_ascii=False), "application/json; charset=utf-8")
            info = FLAG_INDEX.get(flag)
            if info:
                with PROGRESS_LOCK:
                    PROGRESS_DONE.add(info["id"])
                    _save_progress_locked()
                return self._send(200, json.dumps({"ok": True, "status": "accepted", "flag": flag,
                    "challenge_id": info["id"], "title": info["title"], "category": info["category"],
                    "difficulty": info["difficulty"],
                    "message": "🎉 完成！这是「%s」的 flag，已计入学习记录并同步进度。" % info["title"],
                    "progress": _progress_payload()}, ensure_ascii=False), "application/json; charset=utf-8")
            # 第 39 轮（v1.9.0）：错误提交记错题本 —— 带 challenge_id 记到该关；不带则单列「未归因」
            if cid_in:
                _record_wrong(cid_in)
                extra_msg = "（已记入「%s」错题本：错题 +1）" % CHALLENGES_BY_ID[cid_in][1]
                rec = {"attributed": True, "challenge_id": cid_in}
            else:
                un = _record_unattributed()
                extra_msg = "（未选关卡，已记入未归因错题：累计 %d 次）" % un
                rec = {"attributed": False, "unattributed_wrong": un}
            return self._send(200, json.dumps({"ok": False, "status": "wrong",
                "challenge_id": cid_in,
                "mistake": rec,
                "message": "❌ 不是这个村的 flag：检查空格/大小写，或者还有阶段 2 彩蛋没拿？" + extra_msg},
                ensure_ascii=False), "application/json; charset=utf-8")
        if p in ("/api/mistakes/reset", "/mistakes/reset"):
            _reset_mistakes()
            if p == "/mistakes/reset":
                return self._send(200, render_mistakes())
            return self._send(200, json.dumps(_mistakes_payload(), ensure_ascii=False), "application/json; charset=utf-8")
        if p == "/api/progress":
            try:
                obj = json.loads(raw or "{}")
            except Exception:
                return self._send(400, json.dumps({"ok": False, "error": "请求体不是合法 JSON"}, ensure_ascii=False), "application/json; charset=utf-8")
            raw_done = obj.get("done") if isinstance(obj, dict) else None
            if not isinstance(raw_done, list):
                return self._send(400, json.dumps({'ok': False, 'error': '需要 {"done": [关卡id, ...]}'}, ensure_ascii=False), "application/json; charset=utf-8")
            clean, unknown = [], []
            for x in raw_done:
                s = str(x)
                (clean if s in CHALLENGES_BY_ID else unknown).append(s)
            with PROGRESS_LOCK:
                PROGRESS_DONE.clear()
                PROGRESS_DONE.update(set(clean))
                _save_progress_locked()
            if not clean:
                # 第 39 轮（v1.9.0）：清空进度同时清空错题本（与 GUI「清空提交记录」语义一致）
                _reset_mistakes()
            pl = _progress_payload()
            pl["unknown"] = sorted(set(unknown))
            pl["mistakes_reset"] = not clean
            return self._send(200, json.dumps(pl, ensure_ascii=False), "application/json; charset=utf-8")
        if p == "/easy/method":
            return self._send(200, page("POST 成功！（从后门进来了）",
                "GET 在门口喊了半天被拒，换件马甲（POST）就从后门进去了。",
                "<p>POST 成功！</p><p>flag{try_post_method}</p><p>GET：凭什么？就凭请求方法不同？</p>"))
        if p == "/vuln/xxe":
            if "<!ENTITY" in raw and "SYSTEM" in raw:
                m = re.search(r'SYSTEM\s+"([^"]+)"', raw)
                target = (m.group(1) if m else "").lower()
                if "/flag" in target and "passwd" not in target:
                    body = "<root><name>flag{s2_xxe_root_flag}</name><mood>贪吃蛇叼到了老板的保险箱</mood></root>"
                elif "win.ini" in target:
                    body = "<root><name>[fonts]" + NL + "[extensions]" + NL + "</name><mood>它连 Windows 的 ini 都吃</mood></root>"
                elif "php://filter" in target:
                    body = "<root><name>cm9vdDp4OjA6MDpyb290Oi9yb290Oi9iaW4vYmFzaA==</name><mood>filter 链也拦不住它</mood></root>"
                else:
                    body = "<root><name>root:x:0:0:root:/root:/bin/bash</name><mood>贪吃蛇：真香</mood></root>"
                return self._send(200, body, "application/xml")
            return self._send(200, "<root><name>hello</name><mood>解析器打了个哈欠：没带实体来？</mood></root>", "application/xml")
        if p == "/vuln/json":
            try:
                obj = json.loads(raw or "{}")
            except Exception:
                return self._send(400, '{"error":"bad json","mood":"JSON 都没写对，后厨表示看不懂"}', "application/json")
            user = str(obj.get("username", ""))
            if "$ne" in user or "$gt" in user or "$regex" in user:
                return self._send(200, json.dumps({"login": True, "msg": "nosql bypass"}, ensure_ascii=False), "application/json")
            sql = "SELECT id FROM users WHERE username='%s'" % user
            try:
                rows = q(sql)
                resp = {"login": bool(rows), "rows": len(rows), "mood": "后厨：JSON 也敢直接拼 SQL？"}
                if rows:
                    resp["row"] = str(rows[0][0])
                return self._send(200, json.dumps(resp, ensure_ascii=False), "application/json")
            except Exception as e:
                return self._send(200, json.dumps({"error": MYSQL_ERR % str(e)[:60]}, ensure_ascii=False), "application/json")

        # 表单注入（第 30 轮：加吐槽 + 保留原结构）
        form = urllib.parse.parse_qs(raw)
        v = form.get("id", ["1"])[0]
        if handles_sleep(v):
            return self._send(200, "slow <!-- 后厨：有人在表单里放了 sleep，锅都凉了 -->")
        rep = extract_report(v)
        if rep:
            return self._send(200, "<pre>%s</pre><p>后厨：又有人往表单里塞报错注入了。</p>" % rep)
        sql = "SELECT id,username,password FROM users WHERE id=%s" % v
        try:
            rows = q(sql)
            return self._send(200, "<pre>%s</pre><p>后厨：表单 id 也能点菜，服了。</p>" % "\n".join(str(r) for r in rows))
        except Exception as e:
            return self._send(200, "<pre>%s</pre><p>后厨：你这单 SQL 把灶台都写崩了。</p>" % (MYSQL_ERR % str(e)[:60]))

def main():
    ap = argparse.ArgumentParser(description="本地 Web 靶场 VulnLab · CTF 新手村（只在本机用）")
    ap.add_argument("--host", default="127.0.0.1", help="监听地址，默认只绑本机")
    ap.add_argument("--port", type=int, default=8899, help="端口，默认 8899")
    ap.add_argument("--list", action="store_true", help="列出全部关卡（标题/难度/路径/剧情/提示）后退出")
    ap.add_argument("--guide", nargs="?", const="__all__", default=None,
                    help="打印学习模式题解：--guide 打印全部；--guide <关卡id> 打印单关（如 --guide sqli_union）")
    ap.add_argument("--progress-file", default="lab_progress.json",
                    help="学习进度持久化 JSON（默认 lab_progress.json；重启后自动恢复）")
    ap.add_argument("--next", action="store_true", help="按当前进度文件推荐下一关（入门→简单→进阶）后退出")
    ap.add_argument("--mistakes-file", default="lab_mistakes.json",
                    help="错题本持久化 JSON（默认 lab_mistakes.json；重启不丢）")
    a = ap.parse_args()
    global PROGRESS_FILE, MISTAKES_FILE
    PROGRESS_FILE = a.progress_file
    MISTAKES_FILE = a.mistakes_file
    if a.next:
        _load_progress_file(PROGRESS_FILE)
        nx = _next_payload()
        print(nx["message"])
        if nx.get("next"):
            print("题解: http://127.0.0.1:8899%s ｜ 关卡表: /challenges ｜ 进度: %d/%d（%.1f%%）"
                  % (nx["next"]["guide"], nx["progress"]["count"], nx["progress"]["total"], nx["progress"]["percent"]))
        for i, s in enumerate(nx.get("suggestions", []), 1):
            print("  推荐%d: [%s] %s  %s" % (i, s["difficulty"], s["id"], s["title"]))
        return
    if a.guide:
        ids = [c[0] for c in CHALLENGES if c[0] in GUIDES] if a.guide == "__all__" else [a.guide]
        if a.guide != "__all__" and (a.guide not in GUIDES or a.guide not in CHALLENGES_BY_ID):
            print("[!] 没有这个关卡 id 的题解：%s（用 --list 看全部 id）" % a.guide, file=sys.stderr)
            sys.exit(2)
        for gid in ids:
            gj = guide_json(gid)
            print("## %s（%s · %s）" % (gj["title"], gid, gj["path"]))
            print("知识点：%s" % gj["knowledge"])
            print("分步思路：")
            for i, s in enumerate(gj["steps"], 1):
                print("  %d. %s" % (i, s))
            print("命令/载荷：")
            for cmd in gj["commands"]:
                print("  $ " + cmd)
            print("答案：")
            for ans in gj["answers"]:
                print("  - " + ans)
            print("常见坑：%s" % gj["pitfalls"])
            if gj.get("stage2_hint"):
                print("阶段 2 提示：%s" % gj["stage2_hint"])
            print()
        print("共 %d 份题解（学习模式 /guide）" % len(ids))
        return
    if a.list:
        for cid, title, cat, diff, path, story, hint in CHALLENGES:
            flag2 = " [两阶段]" if cid in STAGE2 else ""
            print("[%s][%s] %-18s %-24s %s%s" % (diff, cat, cid, path, title, flag2))
            print("    剧情：%s" % story)
            print("    提示：%s" % hint)
        print("共 %d 关（flag 统一为大括号格式；旧 14 关为两阶段，含 Boss 彩蛋）" % len(CHALLENGES))
        return
    loaded = _load_progress_file(PROGRESS_FILE)
    mloaded = _load_mistakes_file(MISTAKES_FILE)
    srv = ThreadingHTTPServer((a.host, a.port), H)
    print("[+] VulnLab v1.9（CTF 新手村靶场 + 错题本）已启动 http://%s:%d/  （共 %d 关：入门/简单/进阶，旧 14 关两阶段）" % (a.host, a.port, len(CHALLENGES)))
    print("    首页是故事化新手村地图并列出全部关卡与直白提示；机器可读关卡表: /challenges")
    print("    学习模式（分步题解/答案，含剧透警告）: /guide（单关 /guide/<id>，?format=json 可机读）")
    print('    Flag 提交: POST /api/submit {"flag":"..."}；进度同步/查看: /api/progress、/progress；下一关推荐: /api/next（CLI --next）')
    print("    学习进度持久化: %s（已恢复 %d 关；--progress-file 可改）" % (PROGRESS_FILE, loaded))
    print("    错题本: /mistakes、/api/mistakes（错题×1 + 看题解×1 同权；看题解 5 分钟冷却；持久化 %s 已恢复 %d 关；--mistakes-file 可改）" % (MISTAKES_FILE, mloaded))
    print('    错误提交归属: POST /api/submit {"flag":"...","challenge_id":"<关卡id>"}（不带 challenge_id 记「未归因」）')
    print("    旧注入靶位仍可用（全部两阶段 Boss 彩蛋）: /vuln/get /vuln/err /vuln/bool /vuln/time /vuln/post /vuln/json /vuln/nosql")
    print("                                              /vuln/xss /vuln/cmd /vuln/path /vuln/ssrf /vuln/ssti /vuln/crlf /vuln/xxe")
    print("    beta2 新增靶位: POST /vuln/upload + GET /uploads/<name> ｜ /vuln/noalnum?code=<无字母数字 PHP 表达式>")
    print("    rc1 后续新增靶位: /vuln/ldap?user=<LDAP 过滤器注入> ｜ /vuln/xpath?user=<XPath 永真绕过> ｜ /vuln/nosql、/vuln/crlf 同步纳入 Web 链")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] 收工")

if __name__ == "__main__":
    main()