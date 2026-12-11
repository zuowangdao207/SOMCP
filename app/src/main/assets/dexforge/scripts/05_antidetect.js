/*
 * DEXFORGE / 05 anti-detection helper
 * 在 dump 期间压制常见的 ROOT / 调试 / 框架检测，降低壳主动杀进程的概率。
 * 只做 Java 层温和拦截，不修改目标逻辑。
 */
'use strict';

var TAG = '[dexforge/stealth]';

function log(m) { send({ type: 'log', msg: TAG + ' ' + m }); }

Java.perform(function () {
    try {
        var Debug = Java.use('android.os.Debug');
        Debug.isDebuggerConnected.implementation = function () { return false; };
        Debug.waitingForDebugger.implementation = function () { return false; };
        log('Debug 检测已屏蔽');
    } catch (e) { log('Debug hook 失败 ' + e); }

    var blocked = ['su', 'magisk', 'frida', 'xposed', 'supersu', 'busybox', 'riru', 'lsposed'];
    try {
        var File = Java.use('java.io.File');
        File.exists.implementation = function () {
            var path = String(this.getAbsolutePath()).toLowerCase();
            for (var i = 0; i < blocked.length; i++) {
                if (path.indexOf(blocked[i]) >= 0) return false;
            }
            return this.exists();
        };
        File.canRead.implementation = function () {
            var path = String(this.getAbsolutePath()).toLowerCase();
            for (var i = 0; i < blocked.length; i++) {
                if (path.indexOf(blocked[i]) >= 0) return false;
            }
            return this.canRead();
        };
        log('文件系统特征已屏蔽');
    } catch (e) { log('File hook 失败 ' + e); }

    try {
        var Runtime = Java.use('java.lang.Runtime');
        var realExec = Runtime.exec.overload('java.lang.String');
        realExec.implementation = function (cmd) {
            var low = String(cmd).toLowerCase();
            if (low.indexOf('su') === 0 || low.indexOf('/su') >= 0 || low.indexOf('frida') >= 0
                || low.indexOf('magisk') >= 0) {
                log('拦截命令: ' + cmd);
                // 返回一个空进程，避免壳因 null 崩溃
                return this.exec('sh -c "exit 0"');
            }
            return realExec.call(this, cmd);
        };
        log('Runtime.exec 已过滤');
    } catch (e) { log('Runtime hook 失败 ' + e); }

    log('反检测就绪');
});
