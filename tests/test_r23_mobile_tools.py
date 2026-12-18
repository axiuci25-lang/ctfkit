#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r23_mobile_tools.py — 第 23 轮 mobile 扩到 16（4 子类×4）新增 8 个脚本的行为测试：
mob_so_strings / mob_dex_classes / mob_pack_signatures / mob_apk_sign_scheme / mob_logcat_triage / mob_prefs_xml / mob_ipa_bundle / mob_deep_links。"""
import io
import json
import os
import plistlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOB = os.path.join(ROOT, "scripts", "mobile")
TMP = tempfile.mkdtemp(prefix="ctfkit-r23-mob-")

MANIFEST_LINKS = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.links">
  <application>
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="ctf.example.com" android:pathPrefix="/open"/>
      </intent-filter>
    </activity>
    <activity android:name=".DeepActivity">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="ctfapp" android:host="open" android:path="/flag"/>
      </intent-filter>
    </activity>
    <activity android:name=".HiddenActivity" android:exported="false">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="ctfapp" android:host="secret" android:path="/x"/>
      </intent-filter>
    </activity>
    <service android:name=".Svc"><intent-filter><action android:name="x.y"/></intent-filter></service>
  </application>
</manifest>"""


def make_dex(strings):
    n = len(strings)
    ids, blob, off = b"", b"", 0x70 + 4 * n
    for s in strings:
        b = s.encode("utf-8")
        ids += struct.pack("<I", off)
        item = bytes([len(b)]) + b + b"\x00"
        blob += item
        off += len(item)
    hdr = bytearray(0x70)
    hdr[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", hdr, 56, n, 0x70)
    return bytes(hdr) + ids + blob


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(MOB, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def tmp(name):
    return os.path.join(TMP, name)


def test_mob_so_strings():
    blob = (b"\x7fELF" + b"\x00" * 20 + b"Java_com_example_Native_check\x00"
            + b"frida-agent-64.so\x00https://native.ctf.example.com/api\x00"
            + b"AES/ECB/PKCS5Padding\x00libjiagu.so\x00ro.debuggable\x00flag{so_string}\x00")
    p = tmp("libnative.so")
    open(p, "wb").write(blob)
    j = run_json("mob_so_strings.py", "--file", p)
    assert j["ok"] and j["so_count"] == 1, j
    assert j["jni_functions"] == ["Java_com_example_Native_check"], j["jni_functions"]
    assert j["hits"]["anti_hook"] >= 1 and j["hits"]["crypto"] >= 1 and j["hits"]["pack"] >= 1 and j["hits"]["debug"] >= 1, j["hits"]
    assert j["flags"] == ["flag{so_string}"] and j["urls"] == ["https://native.ctf.example.com/api"], j
    # APK 模式：扫 lib/*.so
    apk = tmp("so_app.apk")
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"<manifest/>")
        z.writestr("lib/arm64-v8a/libnative.so", blob)
        z.writestr("lib/armeabi-v7a/libother.so", b"\x7fELF" + b"xposed_bridge\x00")
    ja = run_json("mob_so_strings.py", "--file", apk)
    assert ja["so_count"] == 2 and ja["hits"].get("anti_hook", 0) >= 2, ja
    # 没有 so 的 zip → 2
    nozip = tmp("no_so.zip")
    with zipfile.ZipFile(nozip, "w") as z:
        z.writestr("a.txt", b"x")
    assert run("mob_so_strings.py", "--file", nozip)[0] == 2
    assert run("mob_so_strings.py", "--file", tmp("missing.so"))[0] == 2


def test_mob_dex_classes():
    dex = make_dex(["Lcom/example/LoginActivity;", "Landroid/telephony/TelephonyManager;", "Lcom/example/Util;",
                    "Ldalvik/system/DexClassLoader;", "Ljava/lang/String;", "flag{not_a_class}", "hello"])
    p = tmp("classes.dex")
    open(p, "wb").write(dex)
    j = run_json("mob_dex_classes.py", "--file", p)
    assert j["ok"] and j["dex_count"] == 1 and j["class_count"] == 5, j
    assert j["package_count"] == 4, j["top_packages"]
    top = {x["pkg"]: x["count"] for x in j["top_packages"]}
    assert top.get("com.example") == 2 and top.get("android.telephony") == 1 and top.get("dalvik.system") == 1, top
    assert j["sensitive_refs"].get("telephony") == ["Landroid/telephony/TelephonyManager;"], j["sensitive_refs"]
    assert j["sensitive_refs"].get("dynamic_loader") == ["Ldalvik/system/DexClassLoader;"], j["sensitive_refs"]
    jg = run_json("mob_dex_classes.py", "--file", p, "--grep", "EXAMPLE")
    assert set(jg["classes"]) == {"Lcom/example/LoginActivity;", "Lcom/example/Util;"}, jg["classes"]
    # APK 模式（只读根 classes*.dex）
    apk = tmp("cls_app.apk")
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", dex)
        z.writestr("assets/fake.dex", b"not a dex")
    ja = run_json("mob_dex_classes.py", "--file", apk)
    assert ja["class_count"] == 5, ja
    bad = tmp("bad.dex")
    open(bad, "wb").write(b"nope")
    assert run("mob_dex_classes.py", "--file", bad)[0] == 2
    assert run("mob_dex_classes.py", "--file", tmp("missing.dex"))[0] == 2


def test_mob_pack_signatures():
    apk = tmp("packed.apk")
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", b"dex\n035\x00 ... com.qihoo.util.StubApp ... frida ...")
        z.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF\x00libjiagu")
        z.writestr("assets/x.bin", b"libSecShell libshellx ro.debuggable")
    j = run_json("mob_pack_signatures.py", "--file", apk)
    assert j["ok"] and j["source"] == "apk", j
    assert set(j["verdict"]["pack"]) >= {"360加固", "梆梆加固", "腾讯乐固"}, j["verdict"]
    assert "Frida" in j["verdict"]["anti_hook"], j["verdict"]
    assert "调试检测串" in j["verdict"]["debug_strings"], j["verdict"]
    assert j["hits"]["360加固"]["count"] >= 2, j["hits"]["360加固"]
    # 目录模式：干净文件 → 无命中
    d = tmp("clean_dir")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "a.txt"), "wb").write(b"nothing interesting here")
    jc = run_json("mob_pack_signatures.py", "--dir", d)
    assert jc["hits"] == {} and jc["verdict"]["pack"] == [] and jc["file_count"] == 1, jc
    # 目录模式：xposed 检测
    d2 = tmp("xposed_dir")
    os.makedirs(d2, exist_ok=True)
    open(os.path.join(d2, "b.smali"), "wb").write(b"const-string v0, \"de.robv.android.xposed.XposedBridge\"")
    jd = run_json("mob_pack_signatures.py", "--dir", d2)
    assert "Xposed" in jd["verdict"]["anti_hook"], jd
    assert run("mob_pack_signatures.py")[0] == 2
    assert run("mob_pack_signatures.py", "--file", tmp("missing.apk"))[0] == 2


def test_mob_apk_sign_scheme():
    magic = b"APK Sig Block 42"

    def make_block(pairs):
        body = b""
        for pid, val in pairs:
            body += struct.pack("<Q", 4 + len(val)) + struct.pack("<I", pid) + val
        size = 8 + 16 + len(body)
        return struct.pack("<Q", size) + body + struct.pack("<Q", size) + magic

    base = tmp("signed_base.zip")
    with zipfile.ZipFile(base, "w") as z:
        z.writestr("AndroidManifest.xml", b"<manifest/>")
        z.writestr("META-INF/CERT.RSA", b"fake cert")
        z.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
    raw = open(base, "rb").read()
    block = make_block([(0x7109871A, b"\x01" * 16), (0xF05368C0, b"\x02" * 24), (0x504B4453, b"\x03" * 8)])
    p = tmp("v1v2v3.apk")
    open(p, "wb").write(raw + block)
    j = run_json("mob_apk_sign_scheme.py", "--file", p)
    assert j["ok"] and j["v1"] is True and j["v2"] is True and j["v3"] is True and j["v3_1"] is False and j["source_stamp"] is True, j
    assert j["schemes"] == ["v1", "v2", "v3"], j["schemes"]
    assert j["sig_block"]["block_size"] == len(block), (j["sig_block"], len(block))
    names = {p_["name"] for p_ in j["sig_block"]["pairs"]}
    assert names == {"v2", "v3", "source_stamp_old"}, names
    assert j["findings"] == [], j["findings"]
    # 仅 v1（无签名块）：有 finding
    j1 = run_json("mob_apk_sign_scheme.py", "--file", base)
    assert j1["v1"] is True and j1["v2"] is False and j1["schemes"] == ["v1"] and len(j1["findings"]) == 2, j1
    # 未签名 zip
    p0 = tmp("unsigned.apk")
    with zipfile.ZipFile(p0, "w") as z:
        z.writestr("AndroidManifest.xml", b"<manifest/>")
    j0 = run_json("mob_apk_sign_scheme.py", "--file", p0)
    assert j0["schemes"] == [] and j0["sig_block"] is None and len(j0["findings"]) == 1, j0
    assert run("mob_apk_sign_scheme.py", "--file", tmp("v1v2v3.apk.txt") if False else os.path.join(ROOT, "README.md"))[0] == 2
    assert run("mob_apk_sign_scheme.py", "--file", tmp("missing.apk"))[0] == 2


def test_mob_logcat_triage():
    p = tmp("logcat.txt")
    open(p, "w", encoding="utf-8").write(
        "12-17 10:00:01.001 I/ActivityManager: Start proc com.example.ctf for activity\n"
        "12-17 10:00:02.000 D/OkHttp: --> GET https://api.ctf.example.com/login\n"
        "12-17 10:00:03.100 E/AndroidRuntime: FATAL EXCEPTION: main\n"
        "12-17 10:00:04.000 D/Auth: Authorization: Bearer secret-token-123\n"
        "12-17 10:00:05.000 W/System: connect 10.0.0.5:8080 failed\n"
        "12-17 10:00:06.000 I/Flag: flag{logcat_flag}\n"
        "12-17 10:00:07.000 D/Other: com.example.ctf launched com.other.app\n")
    j = run_json("mob_logcat_triage.py", "--file", p)
    assert j["ok"] and j["lines"] == 7, j
    assert j["flags"] == ["flag{logcat_flag}"] and "https://api.ctf.example.com/login" in j["urls"] and "10.0.0.5" in j["ips"], j
    assert j["counts"]["exception"] >= 1 and j["counts"]["credential"] >= 1 and j["counts"]["activity"] >= 1, j["counts"]
    pk = {x["name"]: x["count"] for x in j["packages"]}
    assert pk.get("com.example.ctf", 0) >= 2, pk
    assert any(h["kind"] == "credential" and "Bearer" in h["text"] for h in j["hits"]), j["hits"]
    assert run("mob_logcat_triage.py", "--file", tmp("missing.log"))[0] == 2


def test_mob_prefs_xml():
    p = tmp("cfg.xml")
    open(p, "w", encoding="utf-8").write(
        '<?xml version="1.0" encoding="utf-8" standalone="yes" ?>\n'
        '<map>\n'
        '  <string name="token">abc123def</string>\n'
        '  <string name="username">alice</string>\n'
        '  <boolean name="logged_in" value="true" />\n'
        '  <int name="count" value="3" />\n'
        '  <string name="note">flag{prefs_flag}</string>\n'
        '  <set name="tags"><string>a</string><string>b</string></set>\n'
        '  <string name="password">hunter2</string>\n'
        '</map>')
    j = run_json("mob_prefs_xml.py", "--file", p)
    assert j["ok"] and j["entry_count"] == 7, j
    by = {e["name"]: e for e in j["entries"]}
    assert by["token"]["type"] == "string" and by["token"]["value"] == "abc123def", by["token"]
    assert by["logged_in"]["value"] == "true" and by["count"]["value"] == "3", by
    assert by["tags"]["value"] == ["a", "b"], by["tags"]
    sens = {e["name"] for e in j["sensitive"]}
    assert {"token", "password"} <= sens and "username" not in sens and "note" not in sens, sens
    assert j["flags_hint"] == ["flag{prefs_flag}"], j["flags_hint"]
    bad = tmp("bad.xml")
    open(bad, "w", encoding="utf-8").write("<notmap/>")
    assert run("mob_prefs_xml.py", "--file", bad)[0] == 2
    broken = tmp("broken.xml")
    open(broken, "w", encoding="utf-8").write("<map>")
    assert run("mob_prefs_xml.py", "--file", broken)[0] == 2
    assert run("mob_prefs_xml.py", "--file", tmp("missing.xml"))[0] == 2


def test_mob_ipa_bundle():
    pl = {"CFBundleIdentifier": "com.example.bundle", "CFBundleExecutable": "CtfApp"}
    ipa = tmp("bundle.ipa")
    with zipfile.ZipFile(ipa, "w") as z:
        z.writestr("Payload/CtfApp.app/Info.plist", plistlib.dumps(pl))
        z.writestr("Payload/CtfApp.app/CtfApp", b"\xcf\xfa\xed\xfe" + b"\x00" * 400)
        z.writestr("Payload/CtfApp.app/Frameworks/Foo.framework/Foo", b"\xcf\xfa\xed\xfe" + b"\x00" * 10)
        z.writestr("Payload/CtfApp.app/PlugIns/Widget.appex/Widget", b"\xcf\xfa\xed\xfe" + b"\x00" * 10)
        z.writestr("Payload/CtfApp.app/libswiftCore.dylib", b"\xcf\xfa\xed\xfe")
        z.writestr("Payload/CtfApp.app/embedded.mobileprovision", b"<?xml version='1.0'?><dict><key>get-task-allow</key><true/><key>ProvisionedDevices</key><array/><key>ExpirationDate</key></dict>")
    j = run_json("mob_ipa_bundle.py", "--file", ipa)
    assert j["ok"] and j["app"] == "CtfApp.app", j
    assert j["executable"] == {"name": "CtfApp", "size": 404, "macho": "macho64"}, j["executable"]
    assert j["frameworks"] == ["Foo.framework"] and j["plugins"] == ["Widget.appex"] and j["dylibs"] == ["libswiftCore.dylib"], j
    assert j["mobileprovision"]["found"] is True and j["mobileprovision"]["get_task_allow"] is True and j["mobileprovision"]["has_devices"] is True, j["mobileprovision"]
    assert any("get-task-allow" in f for f in j["findings"]) and any("App Extension" in f for f in j["findings"]), j["findings"]
    # fat 二进制 + 无描述文件
    ipa2 = tmp("fat.ipa")
    with zipfile.ZipFile(ipa2, "w") as z:
        z.writestr("Payload/App2.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "App2"}))
        z.writestr("Payload/App2.app/App2", b"\xca\xfe\xba\xbe" + b"\x00" * 20)
    j2 = run_json("mob_ipa_bundle.py", "--file", ipa2)
    assert j2["executable"]["macho"] == "fat" and j2["mobileprovision"]["found"] is False, j2
    assert any("fat" in f for f in j2["findings"]) and any("mobileprovision" in f for f in j2["findings"]), j2["findings"]
    bad = tmp("not_ipa.zip")
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("a.txt", b"x")
    assert run("mob_ipa_bundle.py", "--file", bad)[0] == 2
    assert run("mob_ipa_bundle.py", "--file", tmp("missing.ipa"))[0] == 2


def test_mob_deep_links():
    p = tmp("AndroidManifest.xml")
    open(p, "w", encoding="utf-8").write(MANIFEST_LINKS)
    j = run_json("mob_deep_links.py", "--file", p)
    assert j["ok"] and j["deeplink_count"] == 3, j
    dls = {d["activity"]: d for d in j["deeplinks"]}
    assert dls[".MainActivity"]["url"] == "https://ctf.example.com/open" and dls[".MainActivity"]["exported"] is True, dls[".MainActivity"]
    assert dls[".DeepActivity"]["url"] == "ctfapp://open/flag" and dls[".DeepActivity"]["exported"] is True, dls[".DeepActivity"]
    assert dls[".HiddenActivity"]["exported"] is False and dls[".HiddenActivity"]["url"] == "ctfapp://secret/x", dls[".HiddenActivity"]
    assert j["schemes"] == ["https", "ctfapp"] and j["custom_schemes"] == ["ctfapp"], j
    assert j["app_links"] == ["https://ctf.example.com/open"], j["app_links"]
    assert any("ctfapp://open/flag" in f for f in j["findings"]), j["findings"]
    assert any(".HiddenActivity" in f and "exported=false" in f for f in j["findings"]), j["findings"]
    assert any("App Links" in f for f in j["findings"]), j["findings"]
    # 二进制 AXML → 提示用明文
    b = tmp("bin_manifest.xml")
    open(b, "wb").write(b"\x03\x00\x08\x00" + b"\x00" * 8)
    assert run("mob_deep_links.py", "--file", b)[0] == 2
    bad = tmp("bad_manifest.xml")
    open(bad, "w", encoding="utf-8").write("<manifest>")
    assert run("mob_deep_links.py", "--file", bad)[0] == 2
    assert run("mob_deep_links.py", "--file", tmp("missing.xml"))[0] == 2


def test_r23_mobile_help():
    for s in ("mob_so_strings", "mob_dex_classes", "mob_pack_signatures", "mob_apk_sign_scheme",
              "mob_logcat_triage", "mob_prefs_xml", "mob_ipa_bundle", "mob_deep_links"):
        code, out, err = run("%s.py" % s, "--help", with_json=False)
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, err[:200])


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn(); passed += 1; print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())