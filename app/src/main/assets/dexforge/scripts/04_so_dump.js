/*
 * DEXFORGE / 04 native SO dump
 * 把壳的 native 库（libjiagu / libshella / libsecexe / libexec ...）从内存重组，
 * 按 file offset 拼回完整 ELF，交给 IDA / Ghidra 分析。
 */
'use strict';

var TAG = '[dexforge/so]';
var done = {};
var totalOut = 0;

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

Java.perform(function () {
    var lines = mapsText().split('\n');
    var groups = {};

    for (var i = 0; i < lines.length; i++) {
        var p = lines[i].trim().split(/\s+/);
        if (p.length < 6) continue;
        var dash = p[0].indexOf('-');
        var path = p.slice(5).join(' ');
        if (dash <= 0 || !path) continue;
        var low = path.toLowerCase();
        if (low.indexOf('.so') < 0) continue;
        if (low.indexOf('/data/') < 0) continue;   // 只看应用私有库
        var start = parseInt(p[0].substring(0, dash), 16);
        var end = parseInt(p[0].substring(dash + 1), 16);
        var off = parseInt(p[2], 16);
        if (!groups[path]) groups[path] = { min: off, max: off + (end - start), regs: [] };
        var g = groups[path];
        g.min = Math.min(g.min, off);
        g.max = Math.max(g.max, off + (end - start));
        g.regs.push({ start: start, end: end, off: off });
    }

    Object.keys(groups).forEach(function (path) {
        if (done[path]) return;
        var g = groups[path];
        var size = g.max - g.min;
        if (size <= 0 || size > 96 * 1024 * 1024) return;
        if (totalOut + size > 480 * 1024 * 1024) return;
        try {
            var out = new Uint8Array(size);
            var got = 0;
            for (var i = 0; i < g.regs.length; i++) {
                var r = g.regs[i];
                var n = r.end - r.start;
                var off = r.off - g.min;
                if (off < 0 || off + n > size) continue;
                try {
                    var seg = new Uint8Array(Memory.readByteArray(ptr(r.start), n));
                    out.set(seg, off);
                    got++;
                } catch (e) {}
            }
            if (got === 0) return;
            var name = path.substring(path.lastIndexOf('/') + 1);
            send({ type: 'so', name: name, source: path, size: size }, out.buffer);
            done[path] = true;
            totalOut += size;
            log(name + ' · ' + (size / 1024) + ' KB · ' + got + ' 段');
        } catch (e) {
            log('dump 失败 ' + path + ': ' + e);
        }
    });

    log('完成 · ' + Object.keys(done).length + ' 个库 · ' + (totalOut / 1048576).toFixed(1) + 'MB');
});
