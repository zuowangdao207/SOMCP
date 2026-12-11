/*
 * DEXFORGE / 01 universal memory dex dump
 * 在目标进程内扫描 /proc/self/maps，抓取 DEX / Dalvik 内存段里的明文 DEX，
 * 通过 send() 回传给宿主机（dexforge_host.py 负责修复与落盘）。
 *
 * 用法（Termux / PC）：
 *   frida -U -f <pkg> -l 01_universal_dexdump.js
 * 或配合宿主脚本：
 *   python3 dexforge_host.py -f <pkg> -l 01_universal_dexdump.js
 */
'use strict';

var TAG = '[dexforge]';
var sentKeys = {};
var sentCount = 0;
var MAX_TOTAL = 640 * 1024 * 1024;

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
    } catch (e) {
        log('读取 maps 失败: ' + e);
    }
    return text;
}

function isCandidate(perms, path, size) {
    if (!perms || perms.charAt(0) !== 'r') return false;
    if (size < 4096 || size > 96 * 1024 * 1024) return false;
    var lower = path.toLowerCase();
    if (lower.indexOf('.apk') >= 0 || lower.indexOf('.zip') >= 0 || lower.indexOf('.jar') >= 0) return false;
    if (lower.indexOf('dex') >= 0 || lower.indexOf('dalvik') >= 0 || lower.indexOf('memfd') >= 0
        || lower.indexOf('.odex') >= 0 || lower.indexOf('.vdex') >= 0 || lower.indexOf('.oat') >= 0) {
        return true;
    }
    if (perms.indexOf('rw') === 0 && (path === '' || path.indexOf('[anon:') === 0)) return true;
    return false;
}

function tryDex(ptrAddr, size, source) {
    try {
        if (size < 112 || size > 96 * 1024 * 1024) return false;
        var head = Memory.readByteArray(ptrAddr, 112);
        var b = new Uint8Array(head);
        if (!(b[0] === 0x64 && b[1] === 0x65 && b[2] === 0x78 && b[3] === 0x0a)) return false;
        var ver = (b[4] - 0x30) * 100 + (b[5] - 0x30) * 10 + (b[6] - 0x30);
        if (ver < 35 || ver > 41 || b[7] !== 0) return false;
        var dv = new DataView(head);
        var fileSize = dv.getUint32(32, true);
        var headerSize = dv.getUint32(36, true);
        var endian = dv.getUint32(40, true);
        var mapOff = dv.getUint32(52, true);
        var classDefs = dv.getUint32(96, true);
        if (endian !== 0x12345678 || headerSize < 112) return false;
        if (fileSize < 112 || fileSize > size || fileSize > 96 * 1024 * 1024) return false;
        if (mapOff <= 0 || mapOff >= fileSize) return false;
        if (classDefs <= 0 || classDefs > 2000000) return false;

        var key = ptrAddr.toString() + ':' + fileSize + ':' + classDefs;
        if (sentKeys[key]) return true;
        sentKeys[key] = true;
        if (sentCount >= 96) return true;

        var data = Memory.readByteArray(ptrAddr, fileSize);
        send({
            type: 'dex',
            name: 'dex_' + ptrAddr.toString(16) + '.dex',
            source: source,
            size: fileSize,
            classes: classDefs,
            version: ver
        }, data);
        sentCount++;
        log('DEX ' + fileSize + ' bytes · ' + classDefs + ' classes · ' + source);
        return true;
    } catch (e) {
        return false;
    }
}

function dumpDex(reason) {
    var maps = readMaps();
    if (!maps) return;
    var lines = maps.split('\n');
    var scanned = 0;
    var found = 0;
    for (var i = 0; i < lines.length; i++) {
        var parts = lines[i].trim().split(/\s+/);
        if (parts.length < 5) continue;
        var dash = parts[0].indexOf('-');
        if (dash <= 0) continue;
        var start = parseInt(parts[0].substring(0, dash), 16);
        var end = parseInt(parts[0].substring(dash + 1), 16);
        var size = end - start;
        var path = parts.slice(5).join(' ');
        if (!isCandidate(parts[1], path, size)) continue;
        if (scanned + size > MAX_TOTAL) break;
        scanned += size;
        try {
            var matches = Memory.scanSync(ptr(start), size, '64 65 78 0a');
            for (var j = 0; j < matches.length; j++) {
                var abs = parseInt(matches[j].address.toString(), 16);
                var remain = end - abs;
                if (tryDex(matches[j].address, remain, path || '[anon]')) found++;
            }
        } catch (e) {
            // unreadable page, keep going
        }
    }
    log('扫描完成 (' + reason + ') · ' + (scanned / 1048576).toFixed(1) + 'MB · '
        + sentCount + ' 个 DEX 已回传');
}

function scheduleDump(reason, delay) {
    setTimeout(function () {
        Java.perform(function () { dumpDex(reason); });
    }, delay);
}

Java.perform(function () {
    log('agent 已加载 · pid ' + Process.id);
    dumpDex('initial');
    scheduleDump('after-loader', 2500);

    try {
        var DCL = Java.use('dalvik.system.DexClassLoader');
        DCL.$init.overload('java.lang.String', 'java.lang.String', 'java.lang.String',
                'java.lang.ClassLoader').implementation = function (a, b, c, d) {
            var r = this.$init(a, b, c, d);
            log('DexClassLoader: ' + a);
            scheduleDump('DexClassLoader', 800);
            return r;
        };
    } catch (e) { log('DexClassLoader hook 跳过'); }

    try {
        var IMCL = Java.use('dalvik.system.InMemoryDexClassLoader');
        IMCL.$init.overload('[Ljava.nio.ByteBuffer;', 'java.lang.ClassLoader').implementation =
            function (bufs, parent) {
                var r = this.$init(bufs, parent);
                log('InMemoryDexClassLoader: ' + bufs.length + ' buffer(s)');
                scheduleDump('InMemoryDexClassLoader', 500);
                return r;
            };
    } catch (e) { log('InMemoryDexClassLoader hook 跳过'); }
});
