#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""_arena.py — VulnLab 新篇试点（第 45 轮 v1.11.0）：Reverse 5 关 + Misc 5 关（内部模块，不计 manifest）。

纯 Python 标准库生成附件与页面，不依赖编译器 / 第三方库；flag 明文只在 _lab_guides.py，
本模块只负责剧情元数据、附件下发与 `/challenge/<id>` 页面主体。
"""
import base64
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
    return out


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