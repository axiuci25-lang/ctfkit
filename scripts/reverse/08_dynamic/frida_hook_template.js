// frida_hook_template.js
// Frida 挂钩模板:让运行中的程序自己把"关键值"吐出来。
//
// 先装 Frida:  pip install frida-tools
// 运行方式(任选其一):
//     frida -l frida_hook_template.js -f 目标.exe --no-pause
//     frida -l frida_hook_template.js 目标进程名
//     frida -l frida_hook_template.js -p PID
//
// 下面每一块都可以独立启用/注释掉。

'use strict';

// ============================================================
// 1. 基础信息:先看清自己在哪个进程里
// ============================================================
console.log('[*] 附加成功,进程 = ' + Process.arch + ' / ' + Process.platform);

// 列出所有已加载模块(相当于调试器的"模块窗口")
function listModules(filter) {
    const mods = Process.enumerateModules();
    console.log('[*] 模块数 = ' + mods.length);
    for (const m of mods) {
        if (filter && m.name.toLowerCase().indexOf(filter.toLowerCase()) < 0) continue;
        console.log('    ' + m.name + '  base=' + m.base + '  size=' + m.size);
    }
}
listModules(null);

// 按名字取模块基址,后面算地址要用
function baseOf(name) {
    const m = Process.findModuleByName(name);
    return m ? m.base : null;
}
console.log('[*] 主模块基址 = ' + baseOf(Process.enumerateModules()[0].name));


// ============================================================
// 2. Hook 导出函数:字符串比较是最高价值的挂点
//    程序判断"密码对不对"几乎一定走 strcmp / memcmp / lstrcmpA
// ============================================================
function hookByName(modName, funcName, onEnter, onLeave) {
    const mod = Process.findModuleByName(modName);
    if (!mod) { console.log('[!] 找不到模块 ' + modName); return null; }
    const addr = mod.findExportByName(funcName);
    if (!addr) { console.log('[!] 模块里没有导出 ' + funcName); return null; }
    console.log('[+] Hook ' + modName + '!' + funcName + ' @ ' + addr);
    return Interceptor.attach(addr, { onEnter: onEnter, onLeave: onLeave });
}

// --- strcmp(const char* a, const char* b) ---
hookByName('msvcrt.dll', 'strcmp', function (args) {
    try {
        const a = args[0].readUtf8String();
        const b = args[1].readUtf8String();
        console.log('[strcmp] ' + JSON.stringify(a) + '  vs  ' + JSON.stringify(b));
    } catch (e) { }
});

// --- memcmp(void* a, void* b, size_t n) ---
hookByName('msvcrt.dll', 'memcmp', function (args) {
    const n = args[2].toInt32();
    if (n <= 0 || n > 256) return;
    try {
        const a = args[0].readByteArray(n);
        const b = args[1].readByteArray(n);
        console.log('[memcmp len=' + n + '] A=' + bufToHex(a) + '  B=' + bufToHex(b));
    } catch (e) { }
});

// --- MessageBoxA:弹窗之前一定刚判断完,栈上往往就是答案 ---
hookByName('user32.dll', 'MessageBoxA', function (args) {
    try {
        const text = args[1].readUtf8String();
        const cap = args[2].readUtf8String();
        console.log('[MessageBox] 标题=' + JSON.stringify(cap) + ' 内容=' + JSON.stringify(text));
    } catch (e) { }
});


// ============================================================
// 3. Hook 任意地址(没有符号也能挂)
//    先算出"模块基址 + 相对偏移",再 attach
// ============================================================
function hookAddr(base, offset, tag) {
    const target = base.add(offset);
    console.log('[+] Hook 地址 ' + tag + ' @ ' + target);
    Interceptor.attach(target, {
        onEnter: function (args) {
            console.log('[' + tag + '] enter, rcx=' + this.context.rcx +
                ' rdx=' + this.context.rdx + ' r8=' + this.context.r8);
            // 想看第一个参数指向的字符串:
            // try { console.log('  arg0 str = ' + args[0].readUtf8String()); } catch(e) {}
        },
        onLeave: function (retval) {
            console.log('[' + tag + '] leave, 返回值 = ' + retval);
        }
    });
}
// 用法示例(偏移要自己从反汇编里取):
// hookAddr(baseOf('目标.exe'), 0x1234, 'check_func');


// ============================================================
// 4. 反反调试:让 IsDebuggerPresent 永远返回 0
// ============================================================
(function killAntidebug() {
    ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent'].forEach(function (fn) {
        const addr = Module.findExportByName('kernel32.dll', fn);
        if (!addr) return;
        Interceptor.replace(addr, new NativeCallback(function () {
            console.log('[反反调试] 拦截了 ' + fn);
            return 0;
        }, 'int', []));
    });
})();


// ============================================================
// 5. 内存搜索:找特征字节(比如已解密的 flag 字符串)
// ============================================================
function scanMemory(pattern, onHit) {
    // pattern 用 Frida 的格式:"66 6c 61 67 7b" = "flag{"
    Process.enumerateRanges('r--').forEach(function (range) {
        try {
            Memory.scanSync(range.base, range.size, pattern).forEach(function (hit) {
                onHit(hit.address, range);
            });
        } catch (e) { }
    });
}
// 用法示例:
// scanMemory('66 6c 61 67 7b', function (addr) {
//     console.log('[命中] ' + addr + ' -> ' + addr.readUtf8String(64));
// });


// ============================================================
// 6. 把一块内存 dump 出来存成文件(对付"解密后才出现的代码")
// ============================================================
function dumpToFile(address, size, fileName) {
    const data = address.readByteArray(size);
    const f = new File(fileName, 'wb');
    f.write(data);
    f.flush();
    f.close();
    console.log('[dump] 已写出 ' + fileName + ' (' + size + ' 字节)');
}
// 用法示例:
// dumpToFile(baseOf('目标.exe').add(0x1000), 0x10000, 'dump_text.bin');


// ============================================================
// 工具函数
// ============================================================
function bufToHex(buf) {
    if (!buf) return '';
    const u8 = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < u8.length; i++) {
        s += ('0' + u8[i].toString(16)).slice(-2);
    }
    return s;
}

console.log('[*] 模板加载完成。把不需要的块注释掉再跑,输出会更干净。');
