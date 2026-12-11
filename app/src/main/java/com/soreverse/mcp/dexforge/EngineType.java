package com.soreverse.mcp.dexforge;

/** All unpacking strategies exposed in the UI. */
public enum EngineType {

    AUTO("智能一键", "AUTO",
            "自动识别加固厂商，按内存 → 深度 → VDEX → APK 顺序组合，直到取出完整 DEX。",
            true, true),

    MAP("内存映射脱壳", "MAPPING",
            "冻结目标进程，遍历 DEX / Dalvik / memfd 映射段，镜像后雕刻并修复 DEX 头。",
            true, true),

    DEEP("深度内存扫描", "DEEP SCAN",
            "在映射扫描之上遍历全部可读匿名内存，抓取壳在运行时解密出来的隐藏 DEX。",
            true, true),

    FILES("私有目录扫描", "FILES",
            "递归应用数据目录与安装目录，抓取壳解密后落盘的 dex / vdex / odex 文件。",
            true, false),

    VDEX("VDEX / OAT 提取", "RUNTIME",
            "直接读取 ART 编译产物 base.vdex / base.odex，从运行时镜像还原原始 DEX。",
            true, true),

    APK("APK 静态提取", "STATIC",
            "解包 APK 取出 classesN.dex；未加固应用最快、最干净，也可作为兜底。",
            true, false),

    SO("加固 SO 转储", "NATIVE",
            "把壳的 libjiagu / libshella 等 native 库从内存完整 dump，供 IDA 分析。",
            true, true),

    FRIDA("Frida 脚本脱壳", "SCRIPT",
            "注入 frida-server 运行内置脚本 Hook 类加载器，并自动追加内存引擎保证产出。",
            true, true);

    public final String title;
    public final String code;
    public final String desc;
    public final boolean root;
    public final boolean needsLaunch;

    EngineType(String title, String code, String desc, boolean root, boolean needsLaunch) {
        this.title = title;
        this.code = code;
        this.desc = desc;
        this.root = root;
        this.needsLaunch = needsLaunch;
    }

    /** MCP-facing lookup: accepts the enum name (AUTO) or the display code (MAPPING). */
    public static EngineType fromCode(String code) {
        if (code == null) return AUTO;
        String c = code.trim().toUpperCase(java.util.Locale.US);
        for (EngineType t : values()) {
            if (t.name().equals(c) || t.code.replace(" ", "").toUpperCase(java.util.Locale.US).equals(c.replace(" ", ""))) {
                return t;
            }
        }
        return null;
    }

    public static String[] codes() {
        EngineType[] all = values();
        String[] out = new String[all.length];
        for (int i = 0; i < all.length; i++) out[i] = all[i].name().toLowerCase(java.util.Locale.US);
        return out;
    }
}
