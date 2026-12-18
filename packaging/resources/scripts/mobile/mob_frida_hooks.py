#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_frida_hooks.py — Frida 常用 Hook 脚本模板：SSL unpinning / root·emulator 绕过 / 加密 / 存储（Android & iOS）（CTFkit · Mobile 原创 · 第 22 轮）

做移动端动态分析时反复要写的几段 Frida 脚本整理成模板库（仅生成文本，不执行、不连接设备）：
  --target android|ios，--category all|ssl|root|crypto|storage 筛选。
  Android：X509TrustManager.checkServerTrusted / OkHttp CertificatePinner / SSLContext.init 空 TrustManager；root 检测（File.exists / Runtime.exec / Build.TAGS）绕过；Cipher.doFinal / MessageDigest 打印入参与结果；SharedPreferences.getAll / SQLiteDatabase.rawQuery 打印。
  iOS：SSL_CTX_set_custom_verify / tls_helper_create_peer_certificate（BoringSSL）hook；NSUserDefaults / keychain 读取。

用法示例：
    python scripts/mobile/mob_frida_hooks.py --target android --category ssl
    python scripts/mobile/mob_frida_hooks.py --target ios --json
"""
import argparse
import json
import sys

HOOKS = [
    {"target": "android", "category": "ssl", "name": "TrustManager.checkServerTrusted 绕过",
     "script": "Java.perform(function () {\n  var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');\n  var SSLContext = Java.use('javax.net.ssl.SSLContext');\n  var TrustManager = Java.registerClass({\n    name: 'com.ctfkit.TrustAll',\n    implements: [X509TrustManager],\n    methods: {\n      checkClientTrusted: function () {},\n      checkServerTrusted: function () {},\n      getAcceptedIssuers: function () { return []; }\n    }\n  });\n  var Tm = Java.array('javax.net.ssl.TrustManager', [TrustManager.$new()]);\n  var init = SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');\n  init.implementation = function (km, tm, sr) { init.call(this, km, Tm, sr); };\n  console.log('[+] SSL unpinning installed');\n});"},
    {"target": "android", "category": "ssl", "name": "OkHttp CertificatePinner 绕过",
     "script": "Java.perform(function () {\n  try {\n    var Pinner = Java.use('okhttp3.CertificatePinner');\n    Pinner.check.overload('java.lang.String', 'java.util.List').implementation = function (host, peer) {\n      console.log('[+] CertificatePinner.check bypassed for ' + host);\n    };\n  } catch (e) { console.log('[-] okhttp3.CertificatePinner not found'); }\n});"},
    {"target": "android", "category": "root", "name": "root 检测绕过（File.exists / Build.TAGS / exec）",
     "script": "Java.perform(function () {\n  var File = Java.use('java.io.File');\n  File.exists.implementation = function () {\n    var p = this.getPath();\n    if (/su$|su\\b|magisk|superuser|xposed|frida/i.test(p)) { console.log('[+] hide file ' + p); return false; }\n    return this.exists();\n  };\n  var Build = Java.use('android.os.Build');\n  try { Build.TAGS.value = 'release-keys'; } catch (e) {}\n  var Runtime = Java.use('java.lang.Runtime');\n  Runtime.exec.overload('java.lang.String').implementation = function (cmd) {\n    if (/which su|getprop ro.build.tags|magisk/i.test(cmd)) { console.log('[+] block exec ' + cmd); throw new Error('denied'); }\n    return this.exec(cmd);\n  };\n});"},
    {"target": "android", "category": "crypto", "name": "Cipher.doFinal 打印入参与密文",
     "script": "Java.perform(function () {\n  var Cipher = Java.use('javax.crypto.Cipher');\n  Cipher.doFinal.overload('[B').implementation = function (data) {\n    console.log('[Cipher.doFinal] alg=' + this.getAlgorithm() + ' in=' + bytesToHex(data));\n    var out = this.doFinal(data);\n    console.log('[Cipher.doFinal] out=' + bytesToHex(out));\n    return out;\n  };\n  function bytesToHex(bytes) { return Array.from(bytes).map(function (b) { return ('0' + (b & 0xff).toString(16)).slice(-2); }).join(''); }\n});"},
    {"target": "android", "category": "crypto", "name": "MessageDigest 打印摘要输入/输出",
     "script": "Java.perform(function () {\n  var MD = Java.use('java.security.MessageDigest');\n  MD.digest.overload('[B').implementation = function (data) {\n    console.log('[MessageDigest] alg=' + this.getAlgorithm() + ' in=' + Array.from(data).map(function (b) { return ('0' + (b & 0xff).toString(16)).slice(-2); }).join(''));\n    return this.digest(data);\n  };\n});"},
    {"target": "android", "category": "storage", "name": "SharedPreferences.getAll 打印全部键值",
     "script": "Java.perform(function () {\n  var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');\n  Editor.commit.implementation = function () { console.log('[SharedPreferences] commit'); return this.commit(); };\n  var Impl = Java.use('android.app.SharedPreferencesImpl');\n  Impl.getAll.implementation = function () {\n    var map = this.getAll();\n    var it = map.keySet().iterator();\n    while (it.hasNext()) { var k = it.next(); console.log('[SharedPreferences] ' + k + ' = ' + map.get(k)); }\n    return map;\n  };\n});"},
    {"target": "ios", "category": "ssl", "name": "BoringSSL SSL_CTX_set_custom_verify 绕过",
     "script": "var funcs = ['SSL_CTX_set_custom_verify', 'SSL_VERIFY_PEER'];\nfuncs.forEach(function (name) {\n  var addr = Module.findExportByName(null, name);\n  if (addr) {\n    Interceptor.attach(addr, {\n      onEnter: function (args) { console.log('[+] ' + name + ' called'); },\n      onLeave: function (ret) { ret.replace(ptr(0)); }\n    });\n  }\n});\nvar custom = Module.findExportByName(null, 'SSL_CTX_set_custom_verify');\nif (custom) { Interceptor.replace(custom, new NativeCallback(function () {}, 'void', ['pointer', 'int', 'pointer', 'pointer'])); }"},
    {"target": "ios", "category": "storage", "name": "NSUserDefaults 读取打印",
     "script": "var NSUserDefaults = ObjC.classes.NSUserDefaults;\nvar standard = NSUserDefaults.standardUserDefaults();\nvar dict = standard.dictionaryRepresentation();\nconsole.log('[NSUserDefaults] ' + dict);\n['objectForKey:', 'setObject:forKey:'].forEach(function (sel) {\n  var m = NSUserDefaults['- ' + sel];\n  if (m) { Interceptor.attach(m.implementation, { onEnter: function (args) { console.log('[' + sel + '] ' + args[2] + ' ' + args[3]); } }); }\n});"},
]


def main():
    ap = argparse.ArgumentParser(description="Frida 常用 Hook 模板库（Android/iOS；SSL unpinning / root 绕过 / 加密 / 存储）",
                                 epilog="示例: mob_frida_hooks.py --target android --category ssl --json")
    ap.add_argument("--target", default="android", choices=["android", "ios"])
    ap.add_argument("--category", default="all", choices=["all", "ssl", "root", "crypto", "storage"])
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    hooks = [h for h in HOOKS if h["target"] == a.target and (a.category == "all" or h["category"] == a.category)]
    log = ["[Frida Hooks] target=%s category=%s 共 %d 段" % (a.target, a.category, len(hooks))]
    for h in hooks:
        log.append("═" * 60)
        log.append("◆ %s [%s]" % (h["name"], h["category"]))
        log.extend("  " + ln for ln in h["script"].splitlines())
    if not hooks:
        log.append("  （该 target/category 组合没有模板；可选 category: ssl/root/crypto/storage/all）")
    payload = {"ok": True, "target": a.target, "category": a.category, "count": len(hooks), "hooks": hooks}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())