/*
 * DEXFORGE / 03 360 加固专项
 * 360 (libjiagu / StubApp) 会在 native 层把 DEX 解密进匿名内存并交给 ART。
 * 本脚本：1) 关掉常见调试检测 2) 监听类加载器 3) 多轮内存扫描。
 */
'use strict';

var TAG = '[dexforge/360]';
var sent = {};
var count = 0;

function log(m) { send({ type: 'log', msg: TAG + ' ' + m }); }

function mapsText() {
    var t = '';
    try {
        var Scanner = Java.use('java.util.Scanner');
        var F = Java.use('java.io.File');
        var sc = Scanner.$new(F.$new('/proc/self/maps'));
        sc.useDelimiter('\\A');
        if (sc.hasNext()) t = sc.next();
        sc.close();
    } catch (e) {}
    return t;
}

function grab(p, remain, src) {
    try {
        if (remain < 112) return;
        var h = new Uint8Array(Memory.readByteArray(p, 112));
        if (h[0] !== 100 || h[1] !== 101 || h[2] !== 120 || h[3] !== 10) return;
        var ver = (h[4] - 48) * 100 + (h[5] - 48) * 10 + (h[6] - 48);
        if (ver < 35 || ver > 41) return;
        var dv = new DataView(h.buffer);
        var size = dv.getUint32(32, true);
        var endian = dv.getUint32(40, true);
        var classes = dv.getUint32(96, true);
        if (endian !== 0x12345678 || size < 112 || size > remain || classes <= 0) return;
        var key = p.toString() + ':' + size;
        if (sent[key] || count > 96) return;
        sent[key] = true;
        send({ type: 'dex', name: 'qihoo_' + p.toString(16) + '.dex', source: src,
               size: size, classes: classes, version: ver }, Memory.readByteArray(p, size));
        count++;
        log('DEX ' + size + 'B / ' + classes + ' 类 ← ' + src);
    } catch (e) {}
}

function scan(round) {
    var lines = mapsText().split('\n');
    var total = 0;
    for (var i = 0; i < lines.length; i++) {
        var parts = lines[i].trim().split(/\s+/);
        if (parts.length < 5) continue;
        var d = parts[0].indexOf('-');
        if (d <= 0) continue;
        var start = parseInt(parts[0].substring(0, d), 16);
        var end = parseInt(parts[0].substring(d + 1), 16);
        var size = end - start;
        if (size < 4096 || size > 96 * 1024 * 1024) continue;
        var perms = parts[1] || '';
        var path = parts.slice(5).join(' ');
        var low = path.toLowerCase();
        if (perms.charAt(0) !== 'r') continue;
        if (low.indexOf('dex') < 0 && low.indexOf('dalvik') < 0 && low.indexOf('memfd') < 0
            && !(perms.indexOf('rw') === 0 && (path === '' || path.indexOf('[anon:') === 0))) continue;
        if (total > 600 * 1024 * 1024) break;
        total += size;
        try {
            var ms = Memory.scanSync(ptr(start), size, '64 65 78 0a');
            for (var j = 0; j < ms.length; j++) {
                grab(ms[j].address, end - parseInt(ms[j].address.toString(), 16), path || '[anon]');
            }
        } catch (e) {}
    }
    log('第 ' + round + ' 轮扫描完成 · 累计 ' + count);
}

Java.perform(function () {
    log('agent 已加载');

    try {
        var Debug = Java.use('android.os.Debug');
        Debug.isDebuggerConnected.implementation = function () { return false; };
        try { Debug.waitingForDebugger.implementation = function () { return false; }; } catch (e) {}
    } catch (e) {}

    Java.enumerateClassLoaders({
        onMatch: function (loader) {
            try {
                var factory = Java.ClassFactory.get(loader);
                factory.use('com.stub.StubApp');
                log('发现 com.stub.StubApp @ ' + loader);
            } catch (e) {}
        },
        onComplete: function () { log('类加载器枚举完成'); }
    });

    function hookLoader(name) {
        try {
            var C = Java.use(name);
            var init = C.$init;
            log('已挂 ' + name);
        } catch (e) {}
    }
    hookLoader('dalvik.system.DexClassLoader');
    hookLoader('dalvik.system.InMemoryDexClassLoader');

    try {
        var DCL = Java.use('dalvik.system.DexClassLoader');
        DCL.$init.overload('java.lang.String', 'java.lang.String', 'java.lang.String',
                'java.lang.ClassLoader').implementation = function (a, b, c, d) {
            var r = this.$init(a, b, c, d);
            setTimeout(function () { Java.perform(function () { scan('loader'); }); }, 600);
            return r;
        };
    } catch (e) {}

    setTimeout(function () { Java.perform(function () { scan(1); }); }, 2500);
    setTimeout(function () { Java.perform(function () { scan(2); }); }, 7000);
    setTimeout(function () { Java.perform(function () { scan(3); }); }, 13000);
});
