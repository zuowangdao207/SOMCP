package com.soreverse.mcp.dexforge;

/**
 * Signature database + vendor playbook for commercial / enterprise Android packers.
 * Every entry records: how it protects, how its DEX is restored, difficulty and the
 * pipeline DEXFORGE should use.
 */
public final class PackerDB {

    public static class Sig {
        public final String name;
        public final String vendor;
        public final String category;
        public final String[] files;
        public final String[] classes;
        public final String[] layers;
        public final String recovery;
        public final String difficulty;
        public final String script;
        public final String note;
        public final int extraWait;
        public final boolean preferDeep;

        Sig(String name, String vendor, String category,
            String[] files, String[] classes, String[] layers,
            String recovery, String difficulty, String script, String note,
            int extraWait, boolean preferDeep) {
            this.name = name;
            this.vendor = vendor;
            this.category = category;
            this.files = files;
            this.classes = classes;
            this.layers = layers;
            this.recovery = recovery;
            this.difficulty = difficulty;
            this.script = script;
            this.note = note;
            this.extraWait = extraWait;
            this.preferDeep = preferDeep;
        }
    }

    private PackerDB() {}

    public static final Sig[] SIGS = new Sig[] {
        new Sig(
            "360 加固", "Qihoo 360", "企业加固",
            new String[]{"libjiagu", "libprotectclass", "assets/libjiagu"},
            new String[]{"com/stub/stubapp", "com/qihoo/util/stubapp", "com/qihoo/util/"},
            new String[]{"DEX 加密", "SO 壳", "VMP", "反调试", "签名校验", "完整性校验"},
            "libjiagu 在 native 层解密，把 DEX 放进匿名内存（常见 [anon:dalvik-DEX data]），"
                    + "部分版本先落盘到私有目录再 mmap。解密是延迟触发的，启动后需要多等几秒。",
            "中", "03_packer_360.js",
            "多进程与延迟解密很常见，建议「智能一键」并保留二次扫描；VMP 方法体需要单独逆向。",
            4, true),

        new Sig(
            "爱加密", "Ijiami", "企业加固",
            new String[]{"libexec", "libijiami", "ijiami.dat", "ijiami.ajm"},
            new String[]{"com/shell/superapplication", "com/shell/nativeapplication", "s/h/e/l/l/s"},
            new String[]{"DEX 加密", "自定义 ClassLoader", "SO 壳", "反调试", "签名校验"},
            "壳把 DEX 解密到内存缓冲，再用自定义 ClassLoader 加载；Hook 加载器或直接镜像"
                    + "匿名段都能拿到明文 DEX。",
            "中", "02_loader_hook.js",
            "企业版会把解密分散到多个 so，务必扫描 :remote 子进程。",
            4, false),

        new Sig(
            "梆梆安全", "Bangcle / SecNeo", "企业加固",
            new String[]{"libsecexe", "libsecmain", "libsecshell", "libdexhelper", "bangcle"},
            new String[]{"com/bangcle/", "com/secneo/apkwrapper", "com/secneo/"},
            new String[]{"DEX 加密", "SO 壳", "反调试", "完整性校验", "签名校验"},
            "native 解密后自建 DexFile，DEX 常驻匿名内存；部分版本先写私有目录再 mmap，"
                    + "所以内存扫描与私有目录扫描要一起上。",
            "高", "02_loader_hook.js",
            "带反调试，dump 前建议先跑反检测脚本，或加大等待时间。",
            5, true),

        new Sig(
            "腾讯乐固", "Tencent Legu", "企业加固",
            new String[]{"libshella", "libshellx", "0oo00l111l1l", "tosprotection", "libshell-super"},
            new String[]{"com/tencent/stubshell", "com/tencent/stubshell/txappentry"},
            new String[]{"DEX 加密", "SO 壳", "反调试", "签名校验", "反注入"},
            "libshell 解密后交给 InMemoryDexClassLoader，DEX 落在 Dalvik 匿名段；"
                    + "Hook 加载器可以在加载瞬间截获。",
            "中", "02_loader_hook.js",
            "企业版可能把 DEX 拆成多段，按大小排序后逐个小dex都要保留。",
            4, false),

        new Sig(
            "腾讯御安全", "Tencent Yusafe", "企业加固",
            new String[]{"libyusafe", "assets/yusafe"},
            new String[]{"com/tencent/yusafe", "com/tencent/yupay"},
            new String[]{"DEX 加密", "SO 壳", "反调试"},
            "复用乐固的加载链路，DEX 在内存中还原。",
            "中", "02_loader_hook.js",
            "对启动速度敏感，等待时间可以略短。",
            3, false),

        new Sig(
            "百度加固", "Baidu Protect", "企业加固",
            new String[]{"libbaiduprotect", "baiduprotect"},
            new String[]{"com/baidu/protect", "com/baidu/protect/"},
            new String[]{"DEX 加密", "多 DEX 并行", "SO 壳", "反调试"},
            "native 把多个 DEX 同时解密到堆或匿名段，主 DEX 往往不是第一个，"
                    + "深度扫描能一次抓全。",
            "中", "02_loader_hook.js",
            "小 DEX 很多，别只保留最大的那个。",
            4, true),

        new Sig(
            "阿里聚安全", "Alibaba MobiSec", "企业加固",
            new String[]{"libmobisec", "mobisec.dat"},
            new String[]{"com/ali/mobisecenhance", "com/alibaba/mobisec"},
            new String[]{"DEX 加密", "SO 壳", "签名校验"},
            "libmobisec 解密并 mmap，匿名段扫描有效。",
            "中", "02_loader_hook.js",
            "企业版会校验签名，重打包场景要先过签名校验。",
            3, false),

        new Sig(
            "网易易盾", "NetEase Yidun", "企业加固",
            new String[]{"libnesec", "nesec.dat"},
            new String[]{"com/netease/nis/wrapper", "com/netease/nis/"},
            new String[]{"DEX 加密", "SO 壳", "反调试", "完整性校验"},
            "native 解密到内存缓冲，再由壳自己的加载器交给 ART。",
            "中", "02_loader_hook.js",
            "会检测调试与注入，Frida 模式下建议搭配反检测脚本。",
            3, false),

        new Sig(
            "娜迦", "Nagain", "企业加固",
            new String[]{"libchaosvmp", "libddog", "libfdog", "libnagaina"},
            new String[]{"com/chaos/", "com/nagain/"},
            new String[]{"DEX 加密", "VMP", "SO 壳", "反调试"},
            "DEX 加密 + 方法级 VMP：DEX 结构仍在内存里还原，但部分方法体是虚拟机字节码，"
                    + "需要先拿到完整 DEX 再做 VM 分析。",
            "高", "02_loader_hook.js",
            "深度优先；dump 后先确认 class_defs 完整，再处理 VMP。",
            5, true),

        new Sig(
            "几维安全", "KiwiSec", "企业加固",
            new String[]{"libkiwivm", "libkwscmm", "kiwi.dat"},
            new String[]{"com/kiwisec/", "com/kiwi/"},
            new String[]{"DEX 加密", "VMP", "SO 壳"},
            "VMP 保护关键方法，DEX 本体在运行时还原到内存。",
            "高", "02_loader_hook.js",
            "深度扫描优先，VMP 部分需要单独做 handler 分析。",
            5, true),

        new Sig(
            "顶象", "Dingxiang", "企业加固",
            new String[]{"libdxprotect", "dingxiang"},
            new String[]{"com/dingxiang/", "com/dx/mobile"},
            new String[]{"DEX 加密", "VMP", "反调试", "环境检测"},
            "native 壳 + 运行时校验，解密后的 DEX 在匿名可写段；建议先反检测再冻结进程。",
            "高", "02_loader_hook.js",
            "环境检测较多，优先用反检测脚本保活。",
            4, true),

        new Sig(
            "通付盾", "Payegis", "企业加固",
            new String[]{"libegis", "payegis"},
            new String[]{"com/payegis/", "com/egis/"},
            new String[]{"DEX 加密", "SO 壳", "反调试"},
            "解密后的 DEX 常驻匿名可写段，内存镜像可取。",
            "高", "02_loader_hook.js",
            "冷启动解密较慢，等待时间加长。",
            4, true),

        new Sig(
            "Google Play 保护 (PairIP)", "Google", "系统保护",
            new String[]{"libpairipcore", "pairip"},
            new String[]{"com/pairip/vmrunner", "com/pairip/licensecheck", "com/pairip/"},
            new String[]{"DEX 虚拟化", "完整性校验", "许可校验"},
            "PairIP 把方法体虚拟化，运行时才还原；可以取出已解密的 DEX 结构，但部分方法体"
                    + "仍在 VM 中，需要进一步做 VM 分析。",
            "极高", "02_loader_hook.js",
            "先拿到 DEX 与 VM handler，再谈完整还原。",
            3, false),

        new Sig(
            "自研 / 瑞数类壳", "Custom", "自研加固",
            new String[]{"libprotect", "libappprotect", "libdexprotect", "libnativeprotect"},
            new String[]{"com/protect/", "com/security/"},
            new String[]{"自定义 ClassLoader", "内存加载", "混淆"},
            "自研壳通常自己写 ClassLoader + 内存缓冲，通用内存扫描兼容性最好。",
            "中", "01_universal_dexdump.js",
            "先用壳库里的「通用内存」链路，再按日志补 Hook。",
            3, false)
    };
}
