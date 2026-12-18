#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r22_mobile_tools.py — 第 22 轮新方向 Mobile 首批 8 个脚本的行为测试：
mob_manifest_scan / mob_apk_parts / mob_dex_strings / mob_cert_scan / mob_smali_find / mob_frida_hooks / mob_ipa_plist / mob_backup_ab。"""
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
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOB = os.path.join(ROOT, "scripts", "mobile")
TMP = tempfile.mkdtemp(prefix="ctfkit-r22-mob-")

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.ctf">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE"/>
  <application android:name=".App" android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="false"/>
    <receiver android:name=".BootReceiver" android:exported="true"/>
    <provider android:name=".DataProvider" android:exported="true" android:permission="com.example.ctf.PERM"/>
  </application>
</manifest>"""

CERT_BLOB = b"\x30\x82\x01\x00" + b"\x06\x03\x55\x04\x03\x0c\x0dAndroid Debug" + b"\x06\x03\x55\x04\x03\x0c\x0egreat.ctf.site" + b"flag{cert_hint}"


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


def make_apk():
    dex = make_dex(["flag{dex_string}", "https://ctf.example.com/api", "10.0.0.7"])
    p = os.path.join(TMP, "app.apk")
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("AndroidManifest.xml", MANIFEST)
        z.writestr("classes.dex", dex)
        z.writestr("classes2.dex", dex)
        z.writestr("lib/arm64-v8a/libfoo.so", b"\x7fELF" + b"\x00" * 60)
        z.writestr("assets/secret.dex", b"dex\n035\x00" + b"\x00" * 20)
        z.writestr("assets/data.txt", b"A" * 1500)
        z.writestr("META-INF/CERT.RSA", CERT_BLOB)
        z.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
        z.writestr("res/layout/activity_main.xml", b"<x/>")
        z.writestr("resources.arsc", b"arsc")
    return p, dex


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(MOB, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def test_mob_manifest_scan():
    xmlp = os.path.join(TMP, "AndroidManifest.xml")
    with open(xmlp, "w", encoding="utf-8") as f:
        f.write(MANIFEST)
    apkp, _ = make_apk()
    for src in (xmlp, apkp):
        j = run_json("mob_manifest_scan.py", "--file", src)
        assert j["ok"] and j["package"] == "com.example.ctf" and j["format"] == "xml", j
        assert j["permissions"] == ["android.permission.INTERNET", "android.permission.READ_EXTERNAL_STORAGE"], j["permissions"]
        assert j["flags"]["debuggable"] is True and j["flags"]["allow_backup"] is True and j["flags"]["cleartext"] is True, j["flags"]
        assert j["flags"]["main_activity"] == ".MainActivity" and j["flags"]["min_sdk"] == "24", j["flags"]
        ex = {(c["type"], c["name"]): c["permission"] for c in j["exported_components"]}
        assert ex == {("activity", ".MainActivity"): "", ("receiver", ".BootReceiver"): "", ("provider", ".DataProvider"): "com.example.ctf.PERM"}, ex
        assert len(j["findings"]) == 5, j["findings"]
        assert not any("DataProvider" in f for f in j["findings"]), j["findings"]
    # 二进制 AXML 启发式
    axml = os.path.join(TMP, "binary_manifest.xml")
    with open(axml, "wb") as f:
        f.write(b"\x03\x00\x08\x00" + b"\x00" * 4 + b"com.example.axml\x00android.permission.CAMERA\x00flag{axml_hidden}\x00")
    jb = run_json("mob_manifest_scan.py", "--file", axml)
    assert jb["format"].startswith("binary-axml") and jb["package"] == "com.example.axml", jb
    assert jb["permissions"] == ["android.permission.CAMERA"] and "flag{axml_hidden}" in jb["flags_hint"], jb
    assert run("mob_manifest_scan.py", "--file", os.path.join(TMP, "nope.apk"))[0] == 2
    assert run("mob_manifest_scan.py", "--file", CERT_BLOB.decode("latin-1") if False else TMP)[0] == 2


def test_mob_apk_parts():
    apkp, _ = make_apk()
    j = run_json("mob_apk_parts.py", "--file", apkp, "--big", "1000")
    assert j["dex"] == ["classes.dex", "classes2.dex"], j["dex"]
    assert j["native_libs"] == [{"path": "lib/arm64-v8a/libfoo.so", "abi": "arm64-v8a"}], j["native_libs"]
    sus = {a["path"]: a["reason"] for a in j["assets_suspicious"]}
    assert sus.get("assets/secret.dex") == "可疑扩展名" and sus.get("assets/data.txt") == "大文件", sus
    assert "META-INF/CERT.RSA" in j["signature_files"] and "META-INF/MANIFEST.MF" in j["signature_files"], j["signature_files"]
    jg = run_json("mob_apk_parts.py", "--file", apkp, "--grep", "dex")
    names = [e["name"] for e in jg["entries"]]
    assert "classes.dex" in names and "assets/secret.dex" in names and "META-INF/CERT.RSA" not in names, names
    assert run("mob_apk_parts.py", "--file", os.path.join(TMP, "AndroidManifest.xml"))[0] == 2
    assert run("mob_apk_parts.py", "--file", os.path.join(TMP, "missing.apk"))[0] == 2


def test_mob_dex_strings():
    apkp, dex = make_apk()
    dexp = os.path.join(TMP, "classes.dex")
    with open(dexp, "wb") as f:
        f.write(dex)
    j = run_json("mob_dex_strings.py", "--file", dexp)
    assert j["ok"] and j["dex_count"] == 1 and j["versions"] == ["035"], j
    assert j["flags"] == ["flag{dex_string}"] and j["urls"] == ["https://ctf.example.com/api"] and j["ips"] == ["10.0.0.7"], j
    assert j["unique_count"] == 3 and j["string_count"] == 3, j
    jg = run_json("mob_dex_strings.py", "--file", apkp, "--grep", "FLAG")
    assert jg["dex_count"] == 2 and jg["string_count"] == 6 and jg["strings"] == ["flag{dex_string}"], jg
    jm = run_json("mob_dex_strings.py", "--file", apkp, "--max", "1")
    assert len(jm["strings"]) == 1, jm
    bad = os.path.join(TMP, "bad.dex")
    with open(bad, "wb") as f:
        f.write(b"not a dex")
    assert run("mob_dex_strings.py", "--file", bad)[0] == 2
    assert run("mob_dex_strings.py", "--file", os.path.join(TMP, "nope.dex"))[0] == 2


def test_mob_cert_scan():
    apkp, _ = make_apk()
    j = run_json("mob_cert_scan.py", "--file", apkp)
    assert j["ok"] and j["count"] == 1, j
    c = j["certs"][0]
    assert c["file"] == "META-INF/CERT.RSA" and c["debug_cert"] is True, c
    assert c["subject_cn"] == ["Android Debug", "great.ctf.site"], c["subject_cn"]
    assert c["flag_hints"] == ["flag{cert_hint}"] and len(c["sha256"]) == 64, c
    # 单文件 DER 直接给
    derp = os.path.join(TMP, "cert.der")
    with open(derp, "wb") as f:
        f.write(CERT_BLOB)
    j2 = run_json("mob_cert_scan.py", "--file", derp)
    assert j2["certs"][0]["debug_cert"] is True and j2["certs"][0]["sha256"] == c["sha256"], j2
    # 没有签名块的 zip → 报错
    plain = os.path.join(TMP, "plain.zip")
    with zipfile.ZipFile(plain, "w") as z:
        z.writestr("a.txt", b"x")
    assert run("mob_cert_scan.py", "--file", plain)[0] == 2
    assert run("mob_cert_scan.py", "--file", os.path.join(TMP, "nope.apk"))[0] == 2


def test_mob_smali_find():
    d = os.path.join(TMP, "smali_src")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "LoginActivity.smali"), "w", encoding="utf-8") as f:
        f.write(""".class public Lcom/example/LoginActivity;
.method private check()V
    const-string v0, "flag{smali_hardcoded}"
    const-string v1, "https://api.ctf.example.com/login"
    const-string v2, "0123456789abcdef0123456789abcdef"
    invoke-virtual {v0}, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;
    invoke-virtual {v0, v1}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V
    invoke-virtual {v0}, Ljavax/crypto/Cipher;->doFinal([B)[B
    invoke-static {}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    invoke-static {}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
.end method
""")
    with open(os.path.join(d, "Util.smali"), "w", encoding="utf-8") as f:
        f.write(""".class public Lcom/example/Util;
.method public id()V
    invoke-virtual {v0}, Ldalvik/system/DexClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    invoke-virtual {v0}, Landroid/telephony/TelephonyManager;->getSubscriberId()Ljava/lang/String;
    invoke-static {}, Landroid/os/Environment;->getExternalStorageDirectory()Ljava/io/File;
.end method
""")
    j = run_json("mob_smali_find.py", "--dir", d)
    assert j["ok"] and j["files"] == 2, j
    kinds = {h["kind"] for h in j["hits"]}
    assert {"device_id", "webview_risk", "crypto", "exec", "log", "dynamic_load", "storage"} <= kinds, kinds
    assert j["counts"]["device_id"] == 2 and j["counts"]["log"] == 1, j["counts"]
    assert j["flags"] == ["flag{smali_hardcoded}"] and j["urls"] == ["https://api.ctf.example.com/login"], j
    assert "0123456789abcdef0123456789abcdef" in j["hex_constants"], j["hex_constants"]
    # 单文件模式
    jf = run_json("mob_smali_find.py", "--file", os.path.join(d, "Util.smali"))
    assert jf["files"] == 1 and jf["counts"].get("dynamic_load") == 1, jf
    assert run("mob_smali_find.py")[0] == 2
    assert run("mob_smali_find.py", "--dir", os.path.join(TMP, "nodir"))[0] == 2


def test_mob_frida_hooks():
    j = run_json("mob_frida_hooks.py", "--target", "android", "--category", "ssl")
    assert j["ok"] and j["count"] == 2 and all("Java.perform" in h["script"] for h in j["hooks"]), j
    assert any("checkServerTrusted" in h["script"] for h in j["hooks"]) and any("CertificatePinner" in h["script"] for h in j["hooks"]), j
    jc = run_json("mob_frida_hooks.py", "--target", "android", "--category", "crypto")
    assert jc["count"] == 2 and any("Cipher.doFinal" in h["script"] or "doFinal" in h["script"] for h in jc["hooks"]), jc
    jr = run_json("mob_frida_hooks.py", "--target", "android", "--category", "root")
    assert jr["count"] == 1 and "File.exists" in jr["hooks"][0]["script"], jr
    ji = run_json("mob_frida_hooks.py", "--target", "ios")
    assert ji["count"] == 2 and any("SSL_CTX_set_custom_verify" in h["script"] for h in ji["hooks"]), ji
    jios_crypto = run_json("mob_frida_hooks.py", "--target", "ios", "--category", "crypto")
    assert jios_crypto["count"] == 0 and jios_crypto["hooks"] == [], jios_crypto
    # 非 json 文本输出包含标题
    code, out, err = run("mob_frida_hooks.py", "--target", "android", "--category", "ssl", with_json=False)
    assert code == 0 and "[Frida Hooks]" in out and "checkServerTrusted" in out, (code, out[:200])
    assert run("mob_frida_hooks.py", "--target", "windows")[0] == 2


def test_mob_ipa_plist():
    pl = {"CFBundleIdentifier": "com.example.ios", "CFBundleName": "CtfApp", "CFBundleDisplayName": "CTF App",
          "CFBundleShortVersionString": "1.2.3", "CFBundleVersion": "45", "CFBundleExecutable": "CtfApp",
          "MinimumOSVersion": "14.0", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
          "CFBundleURLTypes": [{"CFBundleURLSchemes": ["ctfapp", "ctf-app"]}],
          "NSCameraUsageDescription": "camera for ctf", "Note": "flag{ipa_plist}"}
    ipa = os.path.join(TMP, "app.ipa")
    with zipfile.ZipFile(ipa, "w") as z:
        z.writestr("Payload/CtfApp.app/Info.plist", plistlib.dumps(pl))
        z.writestr("Payload/CtfApp.app/CtfApp", b"\xcf\xfa\xed\xfe")
    j = run_json("mob_ipa_plist.py", "--file", ipa)
    assert j["ok"] and j["source"] == "Payload/CtfApp.app/Info.plist", j
    assert j["bundle_id"] == "com.example.ios" and j["short_version"] == "1.2.3" and j["build"] == "45" and j["executable"] == "CtfApp" and j["min_os"] == "14.0", j
    assert j["ats_allow_arbitrary_loads"] is True and j["url_schemes"] == ["ctfapp", "ctf-app"], j
    assert j["usage_descriptions"] == {"NSCameraUsageDescription": "camera for ctf"}, j
    assert j["flags_hint"] == ["flag{ipa_plist}"] and any("ATS" in f for f in j["findings"]), j
    # 直接文件 + binary plist
    bp = os.path.join(TMP, "Info.bplist")
    with open(bp, "wb") as f:
        f.write(plistlib.dumps(pl, fmt=plistlib.FMT_BINARY))
    jb2 = run_json("mob_ipa_plist.py", "--file", bp)
    assert jb2["bundle_id"] == "com.example.ios" and jb2["ats_allow_arbitrary_loads"] is True, jb2
    # 没有 Info.plist 的 zip
    badzip = os.path.join(TMP, "bad.ipa")
    with zipfile.ZipFile(badzip, "w") as z:
        z.writestr("Payload/x.app/other.txt", b"1")
    assert run("mob_ipa_plist.py", "--file", badzip)[0] == 2
    assert run("mob_ipa_plist.py", "--file", os.path.join(TMP, "nope.ipa"))[0] == 2


def make_ab(compressed=True, encrypted=b"none"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in [("apps/com.example.ctf/f/flag.txt", b"flag{ab_backup}"),
                           ("apps/com.example.ctf/f/shared_prefs/cfg.xml", b"<map><string name='k'>v</string></map>"),
                           ("apps/com.example.ctf/_manifest", b"manifest")]:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    tar = buf.getvalue()
    body = zlib.compress(tar) if compressed else tar
    return b"ANDROID BACKUP\n5\n" + (b"1\n" if compressed else b"0\n") + encrypted + b"\n" + body


def test_mob_backup_ab():
    p = os.path.join(TMP, "backup.ab")
    with open(p, "wb") as f:
        f.write(make_ab(True))
    j = run_json("mob_backup_ab.py", "--file", p)
    assert j["ok"] and j["version"] == 5 and j["compressed"] is True and j["encrypted"] == "none", j
    assert j["packages"] == ["com.example.ctf"] and j["entry_count"] == 3, j
    sus = " ".join(s["name"] for s in j["suspicious"])
    assert "flag.txt" in sus and "shared_prefs/cfg.xml" in sus, sus
    # 未压缩 + 不同版本
    p2 = os.path.join(TMP, "backup_plain.ab")
    with open(p2, "wb") as f:
        f.write(make_ab(False))
    j2 = run_json("mob_backup_ab.py", "--file", p2)
    assert j2["version"] == 5 and j2["compressed"] is False and j2["entry_count"] == 3, j2
    # grep 过滤
    jg = run_json("mob_backup_ab.py", "--file", p, "--grep", "flag")
    assert [e["name"] for e in jg["entries"]] == ["apps/com.example.ctf/f/flag.txt"], jg["entries"]
    # 加密备份 → 拒绝
    pe = os.path.join(TMP, "enc.ab")
    with open(pe, "wb") as f:
        f.write(make_ab(True, b"AES-256"))
    assert run("mob_backup_ab.py", "--file", pe)[0] == 2
    # 不是 .ab
    badp = os.path.join(TMP, "not.ab")
    with open(badp, "wb") as f:
        f.write(b"hello world\n1\n0\nnone\nxx")
    assert run("mob_backup_ab.py", "--file", badp)[0] == 2
    assert run("mob_backup_ab.py", "--file", os.path.join(TMP, "nope.ab"))[0] == 2


def test_r22_mobile_help():
    for s in ("mob_manifest_scan", "mob_apk_parts", "mob_dex_strings", "mob_cert_scan",
              "mob_smali_find", "mob_frida_hooks", "mob_ipa_plist", "mob_backup_ab"):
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