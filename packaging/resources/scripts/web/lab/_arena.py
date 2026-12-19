#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""_arena.py — VulnLab 新篇（第 45/46 轮 v1.11.0/v1.13.0）：Reverse/Misc/Crypto/Pwn 共 20 关（内部模块，不计 manifest）。

纯 Python 标准库生成附件与页面，不依赖编译器 / 第三方库；flag 明文只在 _lab_guides.py，
本模块只负责剧情元数据、附件下发与 `/challenge/<id>` 页面主体。
"""
import base64
import hashlib
import html
import importlib.util
import io
import marshal
import struct
import urllib.parse
import wave
import zipfile
import zlib

CAT_REVERSE = "Reverse"
CAT_MISC = "Misc"
CAT_CRYPTO = "Crypto"
CAT_PWN = "Pwn"

ARENA_CHALLENGES = [
    ("rev_xor_gate", "异或门禁：门卫只认一把钥匙", CAT_REVERSE, "入门", "/challenge/rev_xor_gate",
     "村口门禁换成了新脚本：它把正确的 flag 每个字节都异或上同一把 0–255 的钥匙，再把结果写成 hex 存起来。门卫拍着胸脯说：「钥匙绝对猜不到！」——可你连 flag 的格式都知道。",
     "下载 gate.py，利用 flag 格式已知以字母 f 开头反推出单字节钥匙（或直接 0..255 枚举），把 DATA 里的 hex 异或回来就是答案。"),
    ("rev_pyc_whisper", "字节码里的悄悄话", CAT_REVERSE, "简单", "/challenge/rev_pyc_whisper",
     "老板把源码锁进抽屉，只留一份 checker.pyc 在茶水间嘀咕。别问它密码，它听不懂人话，但它的常量表会说话。",
     "下载 checker.pyc，用 rev_pyc_info / strings_scan 看常量，或 python -c 载入 marshal 找 base64 字符串，解码后就是 flag 大括号里的内容。"),
    ("rev_rc4_notebook", "旋转密码本", CAT_REVERSE, "进阶", "/challenge/rev_rc4_notebook",
     "前任密码管理员留下一本 notebook.py 和一段密文：算法全写在纸上，钥匙也懒得藏，只是绕了一圈又一圈。",
     "下载 notebook.py 和 cipher.txt；读懂 rc4() 的加密流程，用脚本里的 KEY 对 cipher.txt 的 hex 做同样流程（RC4 对称）即可解出 flag。"),
    ("rev_maze_key", "迷宫走到头才有钥匙", CAT_REVERSE, "进阶", "/challenge/rev_maze_key",
     "一张 7×7 的迷宫，起点 S 终点 E。脚本说只要方向序列能走到终点就吐 flag，撞墙就只回一句「撞墙了」。",
     "下载 maze.py，按 MAZE 画图找到 S→E 的路径（R 右 / D 下 / L 左 / U 上），把路径作为参数运行或输入，即可得到 flag。"),
    ("rev_base64_loop", "套娃的密码信", CAT_REVERSE, "入门", "/challenge/rev_base64_loop",
     "门口贴着一张密码信：先倒着念，再套一层 Base64。写信的人觉得这就是世界级加密。",
     "下载 layer.py 看 encode() 做了哪两步（倒序 + Base64），对 TARGET 反着做一遍：base64 解码 → 反转字符串 → 得到 flag 内容。"),
    ("misc_png_tail", "图片减肥失败", CAT_MISC, "入门", "/challenge/misc_png_tail",
     "一张平平无奇的 2×2 小图片，文件大小却比像素多出好几十字节。图片查看器说一切正常，但 IEND 后面好像粘了一张小纸条。",
     "下载 photo.png，用 misc_eof_scan 或直接看文件末尾（IEND 之后）即可找到隐藏字符串，按 flag 大括号包住小纸条内容提交。"),
    ("misc_zero_width", "看不见的留言", CAT_MISC, "简单", "/challenge/misc_zero_width",
     "村长在公告栏贴了一段正常通知，但每个字缝里都卡着几个「看不见的字符」。肉眼干干净净，脚本一跑全招了。",
     "下载 notice.txt，用 misc_whitespace_stego.py --file notice.txt --mode decode 解零宽字符（U+200B=0 / U+200C=1）。"),
    ("misc_brainfuck", "会念咒的符号", CAT_MISC, "简单", "/challenge/misc_brainfuck",
     "一串由 + - < > [ ] . , 组成的咒语，看起来像外星人打喷嚏。交给解释器，它会翻译成人话。",
     "下载 spell.bf，用 misc_brainfuck.py --file spell.bf 直接运行，输出内容就是 flag 大括号里的字符串。"),
    ("misc_morse_audio", "收音机里的摩斯", CAT_MISC, "简单", "/challenge/misc_morse_audio",
     "老收音机里只有滴滴答答：短音是点、长音是划，间隔是字母。把它当成一首只有两个音符的歌来听。",
     "下载 radio.wav，用 misc_morse_audio.py --file radio.wav 解码得到字母串；把它转成小写，按 flag 大括号包住小写结果提交。"),
    ("misc_zip_note", "压缩包里的备注", CAT_MISC, "入门", "/challenge/misc_zip_note",
     "解开压缩包只有一句「别只看文件，看看注释」。真正的秘密不在 readme.txt 里，而在 ZIP 的备注栏里。",
     "下载 secret.zip，用 Python 的 zipfile.ZipFile('secret.zip').comment.decode() 或 misc_zip_probe.py 查看压缩包注释。"),
    # ── 第 46 轮（v1.13.0）：Crypto 5 关 ─────────────────────────────────────
    ("crypto_caesar_tea", "凯撒茶摊的暗号", CAT_CRYPTO, "入门", "/challenge/crypto_caesar_tea",
     "村口茶摊老板把暗号每个字母都往后挪了同样的位子，还得意地说「这叫加密」。可挪 7 位的老把戏，连小学生都能挪回来。",
     "下载 cipher.txt，对字母暴力尝试 0–25 位移（ROT/凯撒），找到能读成 flag 大括号格式的那一行（提示：老板习惯挪 7 位）。"),
    ("crypto_xor_twin", "双胞胎钥匙", CAT_CRYPTO, "简单", "/challenge/crypto_xor_twin",
     "两段密文用同一把 4 字节钥匙异或出来，其中一段的明文是标准访问日志。双胞胎共用一把钥匙，最怕你拿已知明文去套。",
     "下载 known.txt 与 twin.txt：用 C1_HEX 与 known.txt 逐字节异或得到 4 字节钥匙，再用同一把循环钥匙解 C2_HEX 即得 flag。"),
    ("crypto_rsa_small_e", "小指数的坏习惯", CAT_CRYPTO, "简单", "/challenge/crypto_rsa_small_e",
     "加密指数只用了 3，明文又短得可怜，结果密文 c 还没撞上模数 n，等于直接把 m 的三次方摊在了桌上。",
     "下载 rsa.txt 读 n/e/c；e=3 且 m³ < n 时对 c 直接开三次方（整数立方根）再按大端转字节，就是 flag。"),
    ("crypto_hash_weakpass", "老茶壶的哈希", CAT_CRYPTO, "入门", "/challenge/crypto_hash_weakpass",
     "数据库里只留了一串 32 位 MD5：f25a2f...。老板说密码绝对猜不到——可它常年霸占弱口令排行榜前排。",
     "下载 hash.txt 拿 MD5 摘要，用 hash_crack.py 的内置弱口令字典（或 hash_id.py 先识别）爆破出明文，再按 flag 格式提交。"),
    ("crypto_rsa_shared_prime", "共用的那块素数", CAT_CRYPTO, "进阶", "/challenge/crypto_rsa_shared_prime",
     "两个 RSA 公钥模数 n1、n2 来自同一条素数流水线——它们悄悄共用了同一个 p。两条模数求个 gcd，保险柜就开了。",
     "下载 rsa_shared.txt 读 n1/n2/e/c；p=gcd(n1,n2)，q=n1//p，d=pow(e,-1,(p-1)*(q-1))，m=pow(c,d,n1) 转字节即得 flag。"),
    # ── 第 46 轮（v1.13.0）：Pwn 5 关（纯 Python 模拟判题，覆盖 栈溢出/Canary/格式化串/ROP/ret2libc） ──
    ("pwn_ret2win_mock", "第一个偏移", CAT_PWN, "入门", "/challenge/pwn_ret2win_mock",
     "模拟器里缓冲区只有 32 字节，后面还压着 8 字节保存的 rbp，再往后才是返回地址。隔壁藏着 win(0x401234)，算准偏移就能请它出来。",
     "下载 ret2win.py 看 BUF/SAVED_RBP/WIN 常量：offset = 32 + 8 = 40；运行 python ret2win.py --offset 40 --win 0x401234 得到 flag。"),
    ("pwn_canary_guard", "猜中那一位", CAT_PWN, "简单", "/challenge/pwn_canary_guard",
     "栈上的金丝雀站岗，但模拟器只告诉你「整个前缀对不对」。8 个字符逐位试，每位最多 62 次，金丝雀也会被问烦。",
     "下载 canary.py，用 import 载入它的 oracle(prefix)：从空串开始逐位枚举字母数字，若 oracle(prefix+c) 为真就保留；凑满 8 位后运行脚本打印 flag。"),
    ("pwn_fmt_whisper", "让 printf 开口", CAT_PWN, "简单", "/challenge/pwn_fmt_whisper",
     "模拟的 printf 把栈上的值一个个排好队：%1$p、%2$p……有一格正好是 flag。挨个点名，它总会招。",
     "下载 fmt.py，运行 python fmt.py --index N 逐个试 N=1..12，观察输出里十六进制对应的 ASCII/flag 大括号内容。"),
    ("pwn_rop_paper", "纸上的 ROP", CAT_PWN, "进阶", "/challenge/pwn_rop_paper",
     "纸面模拟器给出 gadget 表：pop rdi; ret、pop rsi; ret、system、binsh、ret。把 pop rdi → binsh → system 按顺序拼成链，程序就替你开 shell。",
     "下载 rop.py 看 GADGETS 地址表，运行 python rop.py --chain \"0x4011a3,0x402010,0x401050\"（对齐需要可插入 ret 0x40101a）。"),
    ("pwn_ret2libc_leak", "泄漏出来的 libc", CAT_PWN, "进阶", "/challenge/pwn_ret2libc_leak",
     "程序把 puts 的真实地址漏给了你，libc 偏移表也在附件里。减去 puts 偏移得到基址，再加 system / /bin/sh 偏移就是你的链。",
     "下载 ret2libc.py 读 PUTS_LEAK 与三个 libc 偏移：base=PUTS_LEAK-PUTS_OFF，system=base+SYSTEM_OFF，binsh=base+BINSH_OFF，传给脚本验证。"),
]

ARENA_BY_ID = {c[0]: c for c in ARENA_CHALLENGES}


def _xor(data, key):
    return bytes(b ^ key for b in data)


def _bf_print(text):
    # 单格输出：每次按与上一个字符的差值发 +/-，避免残留导致偏移
    out = []
    prev = 0
    for ch in text:
        code = ord(ch)
        delta = (code - prev) % 256
        if delta <= 128:
            out.append("+" * delta)
        else:
            out.append("-" * (256 - delta))
        out.append(".")
        prev = code
    return "".join(out)


def _minimal_png():
    """纯标准库生成一张 2×2 暖金色 PNG（无 Pillow 依赖）。"""
    w, h = 2, 2
    raw = b""
    for y in range(h):
        raw += b"\x00" + bytes([242, 179, 107, 255, 255, 218, 131, 255])
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def _morse_wav(text):
    """把 A-Z0-9 文本编码成 8kHz 16-bit 单声道 WAV（dot=80ms, dash=240ms, letter gap=240ms）。"""
    morse = {
        "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....",
        "I": "..", "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.",
        "Q": "--.-", "R": ".-.", "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
        "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
        "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    }
    rate = 8000
    dot_ms, dash_ms, gap_ms, letter_ms = 80, 240, 80, 240
    samples = []
    def tone(ms):
        n = rate * ms // 1000
        for i in range(n):
            # 700Hz 正弦，加淡入淡出避免爆音
            import math
            env = min(1.0, i / 80.0, (n - i) / 80.0)
            samples.append(int(12000 * env * math.sin(2 * math.pi * 700 * i / rate)))
    def silence(ms):
        samples.extend([0] * (rate * ms // 1000))
    silence(180)
    for idx, ch in enumerate(text.upper()):
        code = morse.get(ch)
        if not code:
            continue
        for j, sym in enumerate(code):
            tone(dash_ms if sym == "-" else dot_ms)
            if j < len(code) - 1:
                silence(gap_ms)
        if idx < len(text) - 1:
            silence(letter_ms)
    silence(180)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(rate)
        w.writeframes(struct.pack("<%dh" % len(samples), *samples))
    return buf.getvalue()


def _zero_width_text():
    token = "zero_w1dth_0k"
    bits = "".join(format(b, "08b") for b in token.encode("ascii"))
    zw = "".join("\u200b" if b == "0" else "\u200c" for b in bits)
    base = "公告：本周五晚八点新手村停水检修，请各位村民提前储备桶装水，互相转告。—— 村委会"
    # 每 4 个汉字后塞一段零宽比特，整体均匀分布
    out, k = [], 0
    for i, ch in enumerate(base):
        out.append(ch)
        if i % 4 == 3 and k < len(zw):
            take = min(16, len(zw) - k)
            out.append(zw[k:k + take]); k += take
    if k < len(zw):
        out.append(zw[k:])
    return "".join(out)


def _caesar_shift(text, k):
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + k) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + k) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _build_attachments():
    out = {}
    # 1) rev_xor_gate
    gate_src = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""门禁脚本：DATA = 正确 flag 每个字节异或同一把钥匙后的结果。"""
XOR_KEY = 0x5A
DATA = bytes.fromhex("%s")

def check(s: str) -> bool:
    return bytes(c ^ XOR_KEY for c in s.encode("utf-8")) == DATA

if __name__ == "__main__":
    s = input("key> ").strip()
    print("门开了！把刚才输入按 flag 格式提交。" if check(s) else "门卫摇头：不对。")
''' % _xor(b"flag{x0r_g4t3_ok}", 0x5A).hex()
    out["rev_xor_gate"] = [("gate.py", gate_src.encode("utf-8"), "text/x-python")]

    # 2) rev_pyc_whisper
    src = '''import base64
_TOKEN = base64.b64decode("cHljX3doMXNwM3Jfb2s=").decode()
def check(s):
    return s.strip() == _TOKEN
'''
    code = compile(src, "checker.py", "exec")
    header = importlib.util.MAGIC_NUMBER + b"\x00" * 12
    out["rev_pyc_whisper"] = [("checker.pyc", header + marshal.dumps(code), "application/octet-stream")]

    # 3) rev_rc4_notebook
    def rc4(key: bytes, data: bytes) -> bytes:
        S = list(range(256)); j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) & 255
            S[i], S[j] = S[j], S[i]
        i = j = 0; res = bytearray()
        for ch in data:
            i = (i + 1) & 255; j = (j + S[i]) & 255
            S[i], S[j] = S[j], S[i]
            res.append(ch ^ S[(S[i] + S[j]) & 255])
        return bytes(res)
    key = b"amber"
    cipher = rc4(key, b"flag{rc4_n0teb00k}")
    notebook = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""旋转密码本：RC4 加密小练习。KEY 就在下面，密文在 cipher.txt。"""
KEY = b"amber"
CIPHER_HEX = "%s"

def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i %% len(key)]) & 255
        S[i], S[j] = S[j], S[i]
    i = j = 0; res = bytearray()
    for ch in data:
        i = (i + 1) & 255; j = (j + S[i]) & 255
        S[i], S[j] = S[j], S[i]
        res.append(ch ^ S[(S[i] + S[j]) & 255])
    return bytes(res)

if __name__ == "__main__":
    data = bytes.fromhex(CIPHER_HEX)
    print("cipher bytes:", len(data))
    # RC4 是对称的：把同一段钥匙再作用一次就能解密
    print(rc4(KEY, data).decode("utf-8", "replace"))
''' % cipher.hex()
    out["rev_rc4_notebook"] = [("notebook.py", notebook.encode("utf-8"), "text/x-python"),
                               ("cipher.txt", cipher.hex().encode("utf-8"), "text/plain")]

    # 4) rev_maze_key
    maze = "#######\n#S....#\n#.###.#\n#.#...#\n#.#.#.#\n#...#E#\n#######\n"
    solution = "RRRRDDDD"
    secret = bytes(ord(b) ^ ord(solution[i % len(solution)]) for i, b in enumerate("flag{m4z3_p4th_0k}"))
    maze_py = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""迷宫脚本：给出从 S 到 E 的方向序列（U/D/L/R），走通就打印答案。"""
import sys
MAZE = %r
SECRET = bytes.fromhex("%s")

def walk(path: str):
    grid = [list(row) for row in MAZE.strip("\\n").split("\\n")]
    sr = sc = er = ec = -1
    for r, row in enumerate(grid):
        for c, ch in enumerate(row):
            if ch == "S": sr, sc = r, c
            elif ch == "E": er, ec = r, c
    r, c = sr, sc
    moves = {"U": (-1, 0), "D": (1, 0), "L": (0, -1), "R": (0, 1)}
    for step in path.upper():
        if step not in moves:
            return False
        dr, dc = moves[step]
        nr, nc = r + dr, c + dc
        if not (0 <= nr < len(grid) and 0 <= nc < len(grid[0])) or grid[nr][nc] == "#":
            return False
        r, c = nr, nc
    return (r, c) == (er, ec)

if __name__ == "__main__":
    p = sys.argv[1] if len(sys.argv) > 1 else input("path> ").strip()
    if not p or not walk(p):
        print("撞墙了，换个方向。")
        sys.exit(1)
    out = bytes(b ^ ord(p[i %% len(p)]) for i, b in enumerate(SECRET))
    print(out.decode("utf-8"))
''' % (maze, secret.hex())
    out["rev_maze_key"] = [("maze.py", maze_py.encode("utf-8"), "text/x-python")]

    # 5) rev_base64_loop
    token = "l4y3r_by_l4y3r"
    target = base64.b64encode(token[::-1].encode()).decode()
    layer = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""套娃密码信：先倒序，再 Base64。"""
import base64
TARGET = "%s"

def encode(s: str) -> str:
    return base64.b64encode(s[::-1].encode("utf-8")).decode("ascii")

if __name__ == "__main__":
    s = input("key> ").strip()
    print("对了！把输入内容按 flag{...} 提交。" if encode(s) == TARGET else "不对，再想想顺序。")
''' % target
    out["rev_base64_loop"] = [("layer.py", layer.encode("utf-8"), "text/x-python")]

    # 6) misc_png_tail
    png = _minimal_png() + b"\n<!-- tail note: png_t4il_s3cr3t -->\n"
    out["misc_png_tail"] = [("photo.png", png, "image/png")]

    # 7) misc_zero_width
    out["misc_zero_width"] = [("notice.txt", _zero_width_text().encode("utf-8"), "text/plain; charset=utf-8")]

    # 8) misc_brainfuck
    out["misc_brainfuck"] = [("spell.bf", _bf_print("brainfuck_0k").encode("utf-8"), "text/plain")]

    # 9) misc_morse_audio
    out["misc_morse_audio"] = [("radio.wav", _morse_wav("MORSE0K"), "audio/wav")]

    # 10) misc_zip_note
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("readme.txt")
        z.writestr(info, "解压成功！但这里只有一句话：别只看文件，看看压缩包的注释。\n")
        z.comment = b"zip_c0mm3nt_0k"
    out["misc_zip_note"] = [("secret.zip", buf.getvalue(), "application/zip")]
    _build_extra_attachments(out)
    return out


def _build_extra_attachments(out):
    """第 46 轮（v1.13.0）：Crypto 5 关 + Pwn 5 关附件（Pwn 为纯 Python 模拟判题；flag 在附件里只以 base64/密文出现）。"""
    # 11) crypto_caesar_tea
    cipher = _caesar_shift("flag{c43s4r_t34_t1m3}", 7)
    out["crypto_caesar_tea"] = [("cipher.txt", (cipher + "\n").encode("utf-8"), "text/plain; charset=utf-8")]

    # 12) crypto_xor_twin
    xk = b"K3y!"
    known = b"GET /index.html HTTP/1.1\r\nHost: ctf\r\n\r\n"
    c1 = bytes(b ^ k for b, k in zip(known, (xk * (len(known) // len(xk) + 1))[:len(known)]))
    flag_b = b"flag{x0r_tw1n_k3y_0k}"
    c2 = bytes(b ^ k for b, k in zip(flag_b, (xk * (len(flag_b) // len(xk) + 1))[:len(flag_b)]))
    twin_txt = "KEY_LEN = 4\nC1_HEX = %s\nC2_HEX = %s\n" % (c1.hex(), c2.hex())
    out["crypto_xor_twin"] = [("known.txt", known, "text/plain"),
                              ("twin.txt", twin_txt.encode("utf-8"), "text/plain; charset=utf-8")]

    # 13) crypto_rsa_small_e
    rsa_small = """n = 64781137915774190389216319932937802789245677246623085361311859672954655928507741452152765954713028515472574619783214234061540994187751772867022144200241773515421118966147333936965529306812745296656361272717513671143646674963199919255214631547842874541925164842354471302021791402631224717680511179138137207329
e = 3
c = 199928678441554145139034481414872155580227468709931983477000516669426106177998710043748215854106477907245341497550046223523328894482325758613093
"""
    out["crypto_rsa_small_e"] = [("rsa.txt", rsa_small.encode("utf-8"), "text/plain; charset=utf-8")]

    # 14) crypto_hash_weakpass
    out["crypto_hash_weakpass"] = [("hash.txt", b"f25a2fc72690b780b2a14e140ef6a9e0  (MD5)\n", "text/plain")]

    # 15) crypto_rsa_shared_prime
    rsa_shared = """n1 = 100257706253204444756288213052498942226069871048529954318211050640404534393020644089272121240700987751578091201673103811281258970411968233047485695481086108210936342847857934748543046581636810743134850142139811206785941345903748766067055447258554921917097642783526479974428472826390466213607222787254771800813
n2 = 80694743954975092685287816165302431591481452165437101017524344107904472467315083297081956313703967207136547595252996634531172231442226825451602047989321750758632173313944113675622100298562288309986439826875627498041220656690827848342903799057420365409309795688262362740765702554905213409759441473375065903679
e = 65537
c = 39802436914286774730561722287471996267411254283791543278017895733115905003741717853242864975801415716306466992091885192764015640921287600412500265288962434234641034643142974948045600059692587851432326841993118179137497539983166593806260789079023297669058855641500369603101347482715557859443496569443069698192
"""
    out["crypto_rsa_shared_prime"] = [("rsa_shared.txt", rsa_shared.encode("utf-8"), "text/plain; charset=utf-8")]

    # 16) pwn_ret2win_mock
    b64 = base64.b64encode(b"flag{r3t2w1n_0ffs3t_0k}").decode()
    ret2win_src = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模拟栈帧：buf[32] + saved rbp[8] + 返回地址；请给出覆盖到返回地址的 offset 与 win 地址。"""
import argparse
import base64
BUF = 32
SAVED_RBP = 8
WIN = 0x401234
_REVEAL = "__B64__"

def main():
    ap = argparse.ArgumentParser(description="模拟 ret2win 判题")
    ap.add_argument("--offset", type=int, required=True)
    ap.add_argument("--win", required=True)
    a = ap.parse_args()
    try:
        win_addr = int(a.win, 0)
    except ValueError:
        win_addr = -1
    if a.offset == BUF + SAVED_RBP and win_addr == WIN:
        print(base64.b64decode(_REVEAL).decode())
    else:
        print("payload 被拒绝：offset=%s win=%s（想想 buf + saved rbp 一共多少字节）" % (a.offset, a.win))
        raise SystemExit(1)

if __name__ == "__main__":
    main()
'''.replace("__B64__", b64)
    out["pwn_ret2win_mock"] = [("ret2win.py", ret2win_src.encode("utf-8"), "text/x-python")]

    # 17) pwn_canary_guard
    canary = "S3cr3tC4"
    prefix_hashes = [hashlib.sha256(canary[:i].encode()).hexdigest() for i in range(len(canary) + 1)]
    b64 = base64.b64encode(b"flag{c4n4ry_byt3_by_byt3}").decode()
    canary_src = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Canary 前缀预言机：oracle(prefix) 为 True 表示该前缀与栈上金丝雀完全一致的前 len(prefix) 位。"""
import base64
import hashlib
import sys

CANARY_LEN = __CLEN__
PREFIX_HASHES = __HASHES__
_REVEAL = "__B64__"

def oracle(prefix: str) -> bool:
    if not isinstance(prefix, str) or not (1 <= len(prefix) <= CANARY_LEN):
        return False
    return hashlib.sha256(prefix.encode("utf-8")).hexdigest() == PREFIX_HASHES[len(prefix)]

if __name__ == "__main__":
    guess = sys.argv[1] if len(sys.argv) > 1 else input("canary> ").strip()
    if len(guess) == CANARY_LEN and oracle(guess):
        print(base64.b64decode(_REVEAL).decode())
    else:
        print("canary 不匹配（前缀错在哪一位？）")
        raise SystemExit(1)
'''.replace("__CLEN__", str(len(canary))).replace("__HASHES__", repr(prefix_hashes)).replace("__B64__", b64)
    out["pwn_canary_guard"] = [("canary.py", canary_src.encode("utf-8"), "text/x-python")]

    # 18) pwn_fmt_whisper
    b64 = base64.b64encode(b"flag{f0rm4t_str1ng_0ffs3t}").decode()
    fmt_src = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模拟 printf 栈槽：--index N 读取第 N 个 %p 指向的内容（N 从 1 开始）。"""
import argparse
import base64

_SECRET = base64.b64decode("__B64__").decode()
STACK = {
    1: "0x7ffd3a2b1c80", 2: "0x0000000000401234", 3: "0x7ffd3a2b1d08",
    4: "0x0000000000000000", 5: "0x00007f3b2c084420", 6: "0x00000000004011a3",
    7: _SECRET, 8: "0x00007ffd3a2b1d20", 9: "0x0000000000000001",
    10: "0x0000000000401050", 11: "0x0000000000402010", 12: "0x0000000000000000",
}

def main():
    ap = argparse.ArgumentParser(description="模拟格式化字符串读栈")
    ap.add_argument("--index", type=int, required=True)
    a = ap.parse_args()
    val = STACK.get(a.index)
    if val is None:
        print("%d: 0x0（越界）" % a.index)
    elif val.startswith("flag{"):
        hx = int.from_bytes(val.encode(), "big")
        print("%d: 0x%x  <-- ASCII: %s" % (a.index, hx, val))
    else:
        print("%d: %s" % (a.index, val))

if __name__ == "__main__":
    main()
'''.replace("__B64__", b64)
    out["pwn_fmt_whisper"] = [("fmt.py", fmt_src.encode("utf-8"), "text/x-python")]

    # 19) pwn_rop_paper
    b64 = base64.b64encode(b"flag{r0p_ch41n_plann3r}").decode()
    rop_src = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模拟 ROP 判题：给出按返回地址顺序排列的 gadget 链（逗号分隔）。"""
import argparse
import base64

GADGETS = {
    "pop_rdi": 0x4011a3,
    "pop_rsi": 0x4011a5,
    "system": 0x401050,
    "binsh": 0x402010,
    "ret": 0x40101a,
}
ACCEPTED = [
    [GADGETS["pop_rdi"], GADGETS["binsh"], GADGETS["system"]],
    [GADGETS["pop_rdi"], GADGETS["binsh"], GADGETS["ret"], GADGETS["system"]],
]
_REVEAL = "__B64__"

def hex_list(xs):
    return "[" + ", ".join(hex(x) for x in xs) + "]"

def main():
    ap = argparse.ArgumentParser(description="模拟 ROP 链验证")
    ap.add_argument("--chain", required=True, help="逗号分隔的地址，如 0x4011a3,0x402010,0x401050")
    a = ap.parse_args()
    try:
        chain = [int(x.strip(), 0) for x in a.chain.split(",") if x.strip()]
    except ValueError:
        chain = []
    if chain in ACCEPTED:
        print(base64.b64decode(_REVEAL).decode())
    else:
        print("ROP 链没跑通，链=" + hex_list(chain))
        raise SystemExit(1)

if __name__ == "__main__":
    main()
'''.replace("__B64__", b64)
    out["pwn_rop_paper"] = [("rop.py", rop_src.encode("utf-8"), "text/x-python")]

    # 20) pwn_ret2libc_leak
    b64 = base64.b64encode(b"flag{r3t2l1bc_l34k_0k}").decode()
    ret2libc_src = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模拟 ret2libc：给出 puts 泄漏地址与 libc 符号偏移，请算 system 与 /bin/sh 的真实地址。"""
import argparse
import base64

PUTS_LEAK = 0x7f3b2c084420
PUTS_OFF = 0x84420
SYSTEM_OFF = 0x52290
BINSH_OFF = 0x1b75aa
_REVEAL = "__B64__"

def main():
    ap = argparse.ArgumentParser(description="模拟 ret2libc 地址计算判题")
    ap.add_argument("--system", required=True)
    ap.add_argument("--binsh", required=True)
    a = ap.parse_args()
    try:
        base = PUTS_LEAK - PUTS_OFF
        want_system = base + SYSTEM_OFF
        want_binsh = base + BINSH_OFF
        got_system = int(a.system, 0)
        got_binsh = int(a.binsh, 0)
    except ValueError:
        print("地址格式不对，用 0x 开头的十六进制。")
        raise SystemExit(1)
    if got_system == want_system and got_binsh == want_binsh:
        print(base64.b64decode(_REVEAL).decode())
    else:
        print("地址不对：base=0x%x，再算算 system/binsh 偏移。" % base)
        raise SystemExit(1)

if __name__ == "__main__":
    main()
'''.replace("__B64__", b64)
    out["pwn_ret2libc_leak"] = [("ret2libc.py", ret2libc_src.encode("utf-8"), "text/x-python")]


ATTACHMENTS = _build_attachments()


def find_attachment(cid: str, name: str):
    for fn, data, mime in ATTACHMENTS.get(cid, []):
        if fn == name:
            return data, mime
    return None, None


def render_body(cid: str) -> str:
    c = ARENA_BY_ID[cid]
    files = "".join(
        '<li><a href="/lab/file/%s/%s">⬇ %s</a> <span class="hint">（%d 字节）</span></li>'
        % (urllib.parse.quote(cid), urllib.parse.quote(fn), html.escape(fn), len(data))
        for fn, data, _mime in ATTACHMENTS.get(cid, [])
    )
    return ('''<h3>📎 附件下载</h3><ul>%s</ul>
<h3>🚩 提交 flag</h3>
<p><input id="flag" placeholder="flag{...}" size="42" autocomplete="off">
<button id="sub">提交</button></p>
<pre id="out"></pre>
<p class="hint">提交后会自动计入进度 / 错题本；卡住了可以看 <a href="/guide/%s">这关的分步题解</a> ｜ <a href="/">回新手村地图</a></p>
<script>
document.getElementById('sub').onclick = async () => {
  const flag = document.getElementById('flag').value.trim();
  const r = await fetch('/api/submit', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({flag: flag, challenge_id: '%s'})});
  const j = await r.json();
  document.getElementById('out').textContent = j.message || JSON.stringify(j);
};
</script>''' % (files, urllib.parse.quote(cid), cid))