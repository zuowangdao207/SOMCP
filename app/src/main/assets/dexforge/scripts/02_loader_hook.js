/*
 * DEXFORGE / 02 class-loader hook
 * Hook 所有常见 DEX 加载入口，在加载瞬间扫描该进程的 DEX 内存段，
 * 抓住壳刚解密、尚未被擦除的明文 DEX。
 */
'use strict';

var TAG = '[dexforge]';
var pending = false;
var sentKeys = {};
var sentCount = 0;

function log(msg) { send({ type: 'log', msg: TAG + ' ' + msg }); }

function readMaps() {
    var text = '';
    try {
        var Scanner = Java.use('java.util.Scanner');
        var JFile = Java.use('java.io.File');
        var sc = Scanner.$new(JFile.$new('/proc/self/maps'));
        sc.useDelimiter('\\A');
        if (sc.hasNext()) text = sc.next();
        sc.close();
    } catch (e) { log('maps 读取失败 ' + e); }
    return text;
}

function tryDex(p, remain, source) {
    try {
        if (remain < 112) return;
        var head = Memory.readByteArray(p, 112);
        var b = new Uint8Array(head);
        if (b[0] !== 0x64 || b[1] !== 0x65 || b[2] !== 0x78 || b[3] !== 0x0a) return;
        var ver = (b[4] - 48) * 100 + (b[5] - 48) * 10 + (b[6] - 48);
        if (ver < 35 || ver > 41 || b[7] !== 0) return;
        var dv = new DataView(head);
        var fileSize = dv.getUint32(32, true);
        var endian = dv.getUint32(40, true);
        var mapOff = dv.getUint32(52, true);
        var classDefs = dv.getUint32(96, true);
        if (endian !== 0x12345678 || fileSize < 112 || fileSize > remain) return;
        if (mapOff <= 0 || mapOff >= fileSize || classDefs <= 0) return;

        var key = p.toString() + ':' + fileSize;
        if (sentKeys[key] || sentCount > 96) return;
        sentKeys[key] = true;
        send({ type: 'dex', name: 'loader_' + p.toString(16) + '.dex', source: source,
               size: fileSize, classes: classDefs, version: ver },
             Memory.readByteArray(p, fileSize));
        sentCount++;
        log('抓取 ' + fileSize + 'B / ' + classDefs + ' 类 ← ' + source);
    } catch (e) {}
}

function dumpNow(reason) {
    var maps = readMaps();
    var lines = maps.split('\n');
    for (var i = 0; i < lines.length; i++) {
        var parts = lines[i].trim().split(/\s+/);
        if (parts.length < 5) continue;
        var dash = parts[0].indexOf('-');
        if (dash <= 0) continue;
        var start = parseInt(parts[0].substring(0, dash), 16);
        var end = parseInt(parts[0].substring(dash + 1), 16);
        var size = end - start;
        if (size < 4096 || size > 96 * 1024 * 1024) continue;
        var perms = parts[1] || '';
        var path = parts.slice(5).join(' ');
        var lower = path.toLowerCase();
        if (perms.charAt(0) !== 'r') continue;
        var candidate = lower.indexOf('dex') >= 0 || lower.indexOf('dalvik') >= 0
            || lower.indexOf('memfd') >= 0 || lower.indexOf('.odex') >= 0
            || lower.indexOf('.vdex') >= 0
            || (perms.indexOf('rw') === 0 && (path === '' || path.indexOf('[anon:') === 0));
        if (!candidate) continue;
        try {
            var ms = Memory.scanSync(ptr(start), size, '64 65 78 0a');
            for (var j = 0; j < ms.length; j++) {
                var abs = parseInt(ms[j].address.toString(), 16);
                tryDex(ms[j].address, end - abs, path || '[anon]');
            }
        } catch (e) {}
    }
    log('加载器触发扫描 (' + reason + ') · 累计 ' + sentCount + ' DEX');
}

function schedule(reason) {
    if (pending) return;
    pending = true;
    setTimeout(function () {
        pending = false;
        Java.perform(function () { dumpNow(reason); });
    }, 450);
}

Java.perform(function () {
    log('loader hook 已安装');

    try {
        var IMCL = Java.use('dalvik.system.InMemoryDexClassLoader');
        var impl = function (bufs, parent) {
            var r = this.$init(bufs, parent);
            log('InMemoryDexClassLoader · ' + (bufs.length || 1) + ' buffer');
            schedule('InMemoryDexClassLoader');
            return r;
        };
        IMCL.$init.overload('[Ljava.nio.ByteBuffer;', 'java.lang.ClassLoader').implementation = impl;
        try { IMCL.$init.overload('java.nio.ByteBuffer', 'java.lang.ClassLoader').implementation =
            function (buf, parent) { var r = this.$init(buf, parent); schedule('InMemoryDexClassLoader'); return r; };
        } catch (e) {}
    } catch (e) { log('IMCL 不可用'); }

    try {
        var DCL = Java.use('dalvik.system.DexClassLoader');
        DCL.$init.overload('java.lang.String', 'java.lang.String', 'java.lang.String',
                'java.lang.ClassLoader').implementation = function (dexPath, opt, lib, parent) {
            var r = this.$init(dexPath, opt, lib, parent);
            log('DexClassLoader · ' + dexPath);
            schedule('DexClassLoader');
            return r;
        };
    } catch (e) { log('DCL 不可用'); }

    try {
        var DexFile = Java.use('dalvik.system.DexFile');
        DexFile.loadDex.overload('java.lang.String', 'java.lang.String', 'int').implementation =
            function (src, out, flags) {
                log('DexFile.loadDex · ' + src);
                schedule('DexFile.loadDex');
                return this.loadDex(src, out, flags);
            };
    } catch (e) {}

    setTimeout(function () { Java.perform(function () { dumpNow('startup'); }); }, 1500);
    setTimeout(function () { Java.perform(function () { dumpNow('startup+4s'); }); }, 4000);
});
