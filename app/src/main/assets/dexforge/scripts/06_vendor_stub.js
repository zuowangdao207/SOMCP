/*
 * DEXFORGE / 06 enterprise stub watcher
 * 监听各官方企业加固的 Stub / Wrapper 类加载。壳一旦开始接管 Application，
 * 就在 1~3 秒内触发内存扫描，抓它刚解密出来的 DEX。
 *
 * 覆盖：360 / 爱加密 / 梆梆 / 乐固 / 百度 / 阿里聚安全 / 网易易盾 / Google PairIP
 */
'use strict';

var TAG = '[dexforge/stub]';
var hits = {};
var sent = {};
var count = 0;
var pending = false;

var STUBS = {
    'com.stub.StubApp': '360',
    'com.qihoo.util.StubApp': '360',
    'com.shell.SuperApplication': '爱加密',
    'com.shell.NativeApplication': '爱加密',
    'com.secneo.apkwrapper.ApplicationWrapper': '梆梆',
    'com.tencent.StubShell.TxAppEntry': '乐固',
    'com.baidu.protect.StubApplication': '百度',
    'com.ali.mobisecenhance.StubApplication': '阿里聚安全',
    'com.netease.nis.wrapper.MyApplication': '网易易盾',
    'com.pairip.VMRunner': 'PairIP'
};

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
        send({ type: 'dex', name: 'stub_' + p.toString(16) + '.dex', source: src,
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
        if (total > 560 * 1024 * 1024) break;
        total += size;
        try {
            var ms = Memory.scanSync(ptr(start), size, '64 65 78 0a');
            for (var j = 0; j < ms.length; j++) {
                grab(ms[j].address, end - parseInt(ms[j].address.toString(), 16), path || '[anon]');
            }
        } catch (e) {}
    }
    log('扫描 ' + round + ' 完成 · 累计 ' + count);
}

function schedule(reason) {
    if (pending) return;
    pending = true;
    setTimeout(function () {
        pending = false;
        Java.perform(function () { scan(reason); });
    }, 1200);
    setTimeout(function () {
        Java.perform(function () { scan(reason + '+3s'); });
    }, 3200);
}

Java.perform(function () {
    log('stub watcher 已安装');
    try {
        var Debug = Java.use('android.os.Debug');
        Debug.isDebuggerConnected.implementation = function () { return false; };
        Debug.waitingForDebugger.implementation = function () { return false; };
    } catch (e) {}

    function check(name) {
        if (!name || hits[name]) return;
        var vendor = STUBS[name];
        if (!vendor) return;
        hits[name] = true;
        log('命中 ' + vendor + ' Stub · ' + name);
        schedule(vendor);
    }

    try {
        var CL = Java.use('java.lang.ClassLoader');
        var one = CL.loadClass.overload('java.lang.String');
        one.implementation = function (name) {
            var r = one.call(this, name);
            check(name);
            return r;
        };
        var two = CL.loadClass.overload('java.lang.String', 'boolean');
        two.implementation = function (name, resolve) {
            var r = two.call(this, name, resolve);
            check(name);
            return r;
        };
        log('ClassLoader.loadClass 已监听');
    } catch (e) {
        log('loadClass hook 失败 ' + e);
    }

    setTimeout(function () { Java.perform(function () { scan('startup'); }); }, 2000);
    setTimeout(function () { Java.perform(function () { scan('startup+7s'); }); }, 7000);
    setTimeout(function () { Java.perform(function () { scan('startup+14s'); }); }, 14000);
});
