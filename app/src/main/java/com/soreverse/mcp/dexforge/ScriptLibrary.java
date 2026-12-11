package com.soreverse.mcp.dexforge;

/** Built-in Frida scripts shipped in assets/scripts. */
public final class ScriptLibrary {

    public static class Item {
        public final String asset;
        public final String title;
        public final String tag;
        public final String desc;

        Item(String asset, String title, String tag, String desc) {
            this.asset = asset;
            this.title = title;
            this.tag = tag;
            this.desc = desc;
        }
    }

    public static final Item[] ITEMS = new Item[]{
        new Item("01_universal_dexdump.js", "通用内存 DEX 转储", "通用",
                "在目标进程内扫描 /proc/self/maps，定位 DEX / Dalvik 映射并回传完整镜像，适配绝大多数壳。"),
        new Item("02_loader_hook.js", "类加载器 Hook", "通用",
                "Hook DexClassLoader、InMemoryDexClassLoader、DexFile 与 DexPathList，加载瞬间截取明文 DEX。"),
        new Item("03_packer_360.js", "360 加固专项", "360",
                "针对 StubApp / libjiagu 的加载链路，附加全内存兜底扫描，专门对付 360 企业加固。"),
        new Item("04_so_dump.js", "加固 SO 内存转储", "NATIVE",
                "把壳的 libjiagu / libshella / libsecexe 等 native 库从内存 dump 出来，交给 IDA 继续分析。"),
        new Item("05_antidetect.js", "反检测辅助", "稳定",
                "拦截常见的 ROOT / Frida / 调试器检测，避免 dump 过程中被壳主动杀进程。"),
        new Item("06_vendor_stub.js", "企业壳 Stub 监听", "企业",
                "监听 360 / 爱加密 / 梆梆 / 乐固 / 百度 / 阿里 / 网易 / PairIP 的 Stub 加载，"
                        + "壳一接管 Application 就触发内存扫描。")
    };

    /** Script chosen manually from the Scripts page (empty = auto by packer). */
    public static String forced = "";

    private ScriptLibrary() {}
}
