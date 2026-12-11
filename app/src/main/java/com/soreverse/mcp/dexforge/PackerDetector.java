package com.soreverse.mcp.dexforge;


import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Multi-signal hardening detector:
 *   1. vendor fingerprints (file / asset / class / native-lib strings)
 *   2. generic shell heuristics (stub classes, suspicious libs, encrypted assets, tiny dex)
 *   3. manifest-level stub names
 * Produces a confidence score plus the evidence list that produced it.
 */
public final class PackerDetector {

    public static class Result {
        public boolean detected;
        public boolean custom;
        public String name = "未检测到已知加固";
        public String vendor = "";
        public String category = "";
        public String note = "";
        public String script = "";
        public String difficulty = "—";
        public PackerDB.Sig sig;
        public int score;
        public int confidence;
        public List<String> hits = new ArrayList<String>();
        public List<String> evidence = new ArrayList<String>();
        public String apkPath = "";
        public int apkCount;
        public boolean antiDebug;

        public String summary() {
            if (!detected) return "未检测到加固";
            return name + " · " + category + " · " + confidence + "%";
        }
    }

    private static final int STUB = 30;
    private static final int CUSTOM_THRESHOLD = 40;

    private static final String[] STUB_TOKENS = {
            "stubapp", "stubapplication", "stubshell", "shellapplication",
            "applicationwrapper", "appprotect", "dexhelper", "dexguard",
            "packerapplication", "shellapp"
    };

    private static final String[][] LIB_TOKENS = {
            {"jiagu", "360 加固"}, {"qihoo", "360 加固"},
            {"ijiami", "爱加密"}, {"s.h.e.l.l", "爱加密"},
            {"bangcle", "梆梆安全"}, {"secneo", "梆梆安全"},
            {"stubshell", "腾讯乐固"}, {"shella", "腾讯乐固"},
            {"yusafe", "腾讯御安全"},
            {"baiduprotect", "百度加固"},
            {"mobisec", "阿里聚安全"},
            {"nesec", "网易易盾"},
            {"chaosvmp", "娜迦"}, {"nagaina", "娜迦"},
            {"kiwivm", "几维安全"},
            {"dxprotect", "顶象"},
            {"payegis", "通付盾"},
            {"pairip", "Google Play 保护 (PairIP)"}
    };

    private static final Pattern SUSPICIOUS_LIB = Pattern.compile(
            "lib[a-z0-9_.-]{0,20}(jiagu|bangcle|secneo|ijiami|dexhelper|dexprotect|appprotect|dexguard|shellx|shella|stubshell|yusafe|baiduprotect|mobisec|nesec|chaosvmp|nagaina|kiwivm|dxprotect|payegis|pairip|vmp|protect|stub)");

    private static final Pattern OBfUSCATED_ASSET = Pattern.compile(
            "assets/[a-z0-9_]{1,7}\\.(dat|bin|jar|so|pak)");

    private static class Data {
        final List<String> entries = new ArrayList<String>();
        final Set<String> entrySet = new HashSet<String>();
        final StringBuilder dex = new StringBuilder();
        final StringBuilder classText = new StringBuilder("\n");
        final List<String> libNames = new ArrayList<String>();
        final List<String> libTexts = new ArrayList<String>();
        final List<String> encryptedAssets = new ArrayList<String>();
        boolean obfuscatedAssetDir;
        String manifest = "";
        String appClass = "";
        String factory = "";
        int dexClasses;
        int dexFiles;
        int assetScans;
        long apkSize;
    }

    private PackerDetector() {}

    public static Result detect(DexEnv env, String pkg, String apkPath) {
        Result r = new Result();
        r.apkPath = apkPath;

        List<File> apks = readableApks(env, pkg, apkPath);
        if (apks.isEmpty()) {
            r.note = "无法读取目标 APK（ROOT 未授权或路径不可用）";
            return r;
        }

        r.apkCount = apks.size();
        Data d = scan(apks);
        if (d.entries.isEmpty()) {
            r.note = "APK 解析失败";
            return r;
        }

        // ---- vendor fingerprints -------------------------------------------------
        Map<String, Integer> tokenScore = new HashMap<String, Integer>();
        List<String> tokenEvidence = new ArrayList<String>();
        for (String[] t : LIB_TOKENS) {
            for (String lib : d.libTexts) {
                if (lib.contains(t[0])) {
                    Integer old = tokenScore.get(t[1]);
                    tokenScore.put(t[1], (old == null ? 0 : old) + 30);
                    tokenEvidence.add(t[1] + " ← 原生库字符串 \"" + t[0] + "\"");
                    break;
                }
            }
        }
        // shell library names also visible inside plain dex strings
        for (String[] t : LIB_TOKENS) {
            if (d.dex.indexOf("lib" + t[0]) >= 0) {
                Integer old = tokenScore.get(t[1]);
                tokenScore.put(t[1], (old == null ? 0 : old) + 15);
            }
        }

        int best = 0;
        boolean bestClassHit = false;
        PackerDB.Sig bestSig = null;
        List<String> bestHits = new ArrayList<String>();

        for (int si = 0; si < PackerDB.SIGS.length; si++) {
            PackerDB.Sig sig = PackerDB.SIGS[si];
            if ("自研加固".equals(sig.category)) continue; // handled by heuristics
            int score = 0;
            boolean classHit = false;
            List<String> hits = new ArrayList<String>();

            for (String f : sig.files) {
                for (String e : d.entries) {
                    if (e.contains(f)) {
                        score += 35;
                        if (hits.size() < 5) hits.add(e);
                        break;
                    }
                }
            }
            for (String c : sig.classes) {
                if (d.classText.indexOf(c) >= 0) {
                    score += 25;
                    classHit = true;
                    if (hits.size() < 5) hits.add(c + "*");
                } else if (d.manifest.indexOf(c.replace('/', '.')) >= 0) {
                    score += 25;
                    classHit = true;
                    if (hits.size() < 5) hits.add("manifest:" + c);
                }
            }
            Integer ts = tokenScore.get(sig.name);
            if (ts != null) {
                score += ts;
                for (String ev : tokenEvidence) {
                    if (ev.startsWith(sig.name + " ") && hits.size() < 6) hits.add(ev);
                }
            }
            if (score > best || (score == best && classHit && !bestClassHit)) {
                best = score;
                bestSig = sig;
                bestHits = hits;
                bestClassHit = classHit;
            }
        }

        // ---- generic shell heuristics / anti-debug traits ------------------------
        int h = 0;
        List<String> evidence = new ArrayList<String>();

        String[] adTokens = {"tracerpid", "ptrace", "isdebuggerconnected",
                "waitingfordebugger", "frida", "xposed", "magisk", "substrate"};
        for (String token : adTokens) {
            if (d.dex.indexOf(token) >= 0) {
                r.antiDebug = true;
                evidence.add("反调试特征: " + token);
            }
        }
        if (r.antiDebug) h += 8;

        int stubHits = 0;
        for (String token : STUB_TOKENS) {
            if (d.classText.indexOf(token) >= 0) {
                stubHits++;
                evidence.add("Stub 类特征: " + token);
            }
        }
        if (stubHits > 0) h += Math.min(40, STUB);

        int libHits = 0;
        for (String lib : d.libNames) {
            if (SUSPICIOUS_LIB.matcher(lib).find()) {
                libHits++;
                if (libHits <= 4) evidence.add("可疑原生库: " + lib);
            }
        }
        if (libHits > 0) h += Math.min(30, libHits * 12);

        if (!d.encryptedAssets.isEmpty()) {
            h += 20;
            if (d.obfuscatedAssetDir) h += 5;
            for (int i = 0; i < Math.min(3, d.encryptedAssets.size()); i++) {
                evidence.add("高熵资源: " + d.encryptedAssets.get(i));
            }
        }

        boolean nativeDex = false;
        for (String lib : d.libTexts) {
            if (lib.contains("dex") && (lib.contains("decrypt") || lib.contains("native")
                    || lib.contains("shell") || lib.contains("mprotect")
                    || lib.contains("restore"))) {
                nativeDex = true;
                break;
            }
        }
        if (nativeDex) {
            h += 8;
            evidence.add("原生库含 DEX 解密 / 还原符号");
        }

        if (d.dexClasses > 0 && d.dexClasses < 250) {
            h += 15;
            evidence.add("DEX 过小: 可见类仅 " + d.dexClasses + " 个");
        }
        if (d.dex.indexOf("inmemorydexclassloader") >= 0) {
            h += 10;
            evidence.add("引用 InMemoryDexClassLoader");
        } else if (d.dex.indexOf("dexclassloader") >= 0) {
            h += 6;
            evidence.add("引用 DexClassLoader");
        }

        boolean badManifest = false;
        for (String token : STUB_TOKENS) {
            if (d.manifest.contains(token)) {
                badManifest = true;
                evidence.add("Manifest 出现 Stub: " + token);
                break;
            }
        }
        if (badManifest) h += 15;

        if (d.appClass.length() > 0 && !d.appClass.startsWith("android.")) {
            String norm = "\n" + d.appClass.replace('.', '/').toLowerCase(Locale.US) + "\n";
            if (d.classText.indexOf(norm) < 0) {
                h += (d.dexClasses > 0 && d.dexClasses < 500) ? 25 : 8;
                evidence.add("Application 类不在可见 DEX: " + d.appClass);
            }
        }
        if (d.factory.length() > 0 && !d.factory.startsWith("android.")
                && !d.factory.startsWith("androidx.")) {
            h += 12;
            evidence.add("自定义 AppComponentFactory: " + d.factory);
        }

        // ---- decide --------------------------------------------------------------
        if (bestSig != null && (best >= 35 || (bestClassHit && best >= 25))) {
            r.detected = true;
            r.custom = false;
            r.sig = bestSig;
            r.name = bestSig.name;
            r.vendor = bestSig.vendor;
            r.category = bestSig.category;
            r.note = bestSig.note;
            r.script = bestSig.script;
            r.difficulty = bestSig.difficulty;
            r.score = best;
            r.hits = bestHits;
            r.evidence = evidence;
            int base = 88 + Math.min(9, best / 12);
            if (stubHits > 0 || libHits > 0) base = Math.min(99, base + 3);
            r.confidence = Math.min(99, base);
            return r;
        }

        boolean strongCustom = stubHits > 0
                || (!d.encryptedAssets.isEmpty() && d.dexClasses > 0 && d.dexClasses < 250
                    && (nativeDex || libHits > 0 || d.factory.length() > 0))
                || (d.encryptedAssets.size() >= 2 && nativeDex)
                || (libHits >= 2 && d.dexClasses > 0 && d.dexClasses < 250);

        if (h >= CUSTOM_THRESHOLD && strongCustom) {
            r.detected = true;
            r.custom = true;
            r.name = "自研 / 未知企业加固";
            r.vendor = "Custom / 自研";
            r.category = "自研加固";
            r.difficulty = "中";
            r.note = "未命中商业厂商指纹，但检测到多个壳特征：DEX 在运行时解密，"
                    + "建议直接走内存链路（映射 → 深度 → 私有目录）。";
            r.script = "02_loader_hook.js";
            r.score = h;
            r.evidence = evidence;
            r.confidence = Math.min(92, 58 + h / 3);
            return r;
        }

        r.detected = false;
        r.custom = false;
        r.name = "未检测到加固";
        r.note = "已检查 DEX 结构、原生库、assets 与 Manifest，未发现壳特征。"
                + "可能存在代码混淆（R8/ProGuard），但 DEX 未被加密，可直接走 APK 提取。";
        r.evidence = evidence;
        r.score = h;
        r.confidence = Math.min(30, h);
        return r;
    }

    /* ------------------------------------------------------------------ */
    /* apk scan                                                            */
    /* ------------------------------------------------------------------ */

    private static Data scan(List<File> apks) {
        Data d = new Data();
        for (File apk : apks) {
            d.apkSize += apk.length();
            ZipFile zip = null;
            try {
                zip = new ZipFile(apk);
                Enumeration<? extends ZipEntry> en = zip.entries();
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    String name = e.getName();
                    String low = name.toLowerCase(Locale.US);
                    if (d.entrySet.add(low)) d.entries.add(low);

                    if (low.equals("androidmanifest.xml")) {
                        byte[] mb = readEntry(zip, e, 512 * 1024);
                        d.manifest += asciiLower(mb) + "\n" + utf16Lower(mb);
                        if (d.appClass.length() == 0) {
                            Axml.Info ai = Axml.parse(mb);
                            d.appClass = ai.applicationClass;
                            d.factory = ai.factory;
                        }
                    } else if (low.matches("classes[0-9]*\\.dex")) {
                        long size = e.getSize();
                        if (size <= 0 || size > 16 * 1024 * 1024) continue;
                        if (d.dex.length() > 24 * 1024 * 1024) continue;
                        byte[] b = readEntry(zip, e, 16 * 1024 * 1024);
                        java.util.List<String> names = classNames(b);
                        d.dexClasses += names.size();
                        d.dexFiles++;
                        for (String cn : names) d.classText.append(cn).append('\n');
                        d.dex.append(asciiLower(b));
                    } else if (low.startsWith("lib/") && low.endsWith(".so")) {
                        String base = low.substring(low.lastIndexOf('/') + 1);
                        if (!d.libNames.contains(base)) d.libNames.add(base);
                        long size = e.getSize();
                        if (size > 0 && size < 12 * 1024 * 1024 && d.libTexts.size() < 24) {
                            byte[] b = readEntry(zip, e, 768 * 1024);
                            d.libTexts.add(asciiLower(b));
                        }
                    } else if (low.startsWith("assets/")) {
                        if (low.startsWith("assets/dexopt/") || low.startsWith("assets/flutter_assets/")) {
                            continue;
                        }
                        String ext = low.substring(low.lastIndexOf('.') + 1);
                        if (isMediaExt(ext)) continue;
                        long size = e.getSize();
                        if (size < 4096 || size > 4 * 1024 * 1024) continue;
                        if (d.encryptedAssets.size() >= 6 || d.assetScans >= 80) continue;
                        d.assetScans++;
                        byte[] b = readEntry(zip, e, 128 * 1024);
                        if (b.length >= 2048 && !structuredBinary(b) && entropy(b) > 7.20) {
                            d.encryptedAssets.add(name + " (" + (size / 1024) + "KB)");
                            if (OBfUSCATED_ASSET.matcher(low).matches()
                                    || low.matches("assets/[a-z0-9]{1,3}/[a-z0-9]{1,6}")) {
                                d.obfuscatedAssetDir = true;
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                if (zip != null) try { zip.close(); } catch (Throwable ignored) {}
            }
        }
        return d;
    }

    private static List<File> readableApks(DexEnv env, String pkg, String apkPath) {
        List<File> out = new ArrayList<File>();
        List<String> paths = Shell.pmPathsNoRoot(pkg);
        if (paths.isEmpty() && apkPath != null && apkPath.length() > 0) paths.add(apkPath);
        for (String path : paths) {
            File f = new File(path);
            if (f.canRead() && f.length() > 0) {
                out.add(f);
            } else {
                File copy = new File(env.cacheDir(), "detect_" + Math.abs(path.hashCode()) + ".apk");
                if (!copy.exists() || copy.length() == 0) {
                    RootShell.exec("cat " + RootShell.quote(path) + " > "
                            + RootShell.quote(copy.getAbsolutePath()) + " && chmod 644 "
                            + RootShell.quote(copy.getAbsolutePath()), 240);
                }
                if (copy.exists() && copy.length() > 0) out.add(copy);
            }
        }
        return out;
    }

    private static byte[] readEntry(ZipFile zip, ZipEntry e, int max) {
        InputStream in = null;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try {
            in = zip.getInputStream(e);
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
                if (bos.size() >= max) break;
            }
        } catch (Throwable ignored) {
        } finally {
            if (in != null) try { in.close(); } catch (Throwable ignored) {}
        }
        return bos.toByteArray();
    }

    private static String asciiLower(byte[] b) {
        return new String(b, 0, b.length).toLowerCase(Locale.US);
    }

    private static String utf16Lower(byte[] b) {
        try {
            return new String(b, "UTF-16LE").toLowerCase(Locale.US);
        } catch (Throwable t) {
            return "";
        }
    }


    /** Extracts only class names defined by this dex (not arbitrary string constants). */
    private static java.util.List<String> classNames(byte[] dex) {
        java.util.List<String> out = new java.util.ArrayList<String>();
        if (dex == null || dex.length < 112) return out;
        int stringIdsSize = le32(dex, 56);
        int stringIdsOff = le32(dex, 60);
        int typeIdsSize = le32(dex, 64);
        int typeIdsOff = le32(dex, 68);
        int classDefsSize = le32(dex, 96);
        int classDefsOff = le32(dex, 100);
        if (stringIdsSize <= 0 || typeIdsSize <= 0 || classDefsSize <= 0) return out;
        if (classDefsSize > 300000) return out;
        if (stringIdsOff <= 0 || stringIdsOff + (long) stringIdsSize * 4 > dex.length) return out;
        if (typeIdsOff <= 0 || typeIdsOff + (long) typeIdsSize * 4 > dex.length) return out;
        if (classDefsOff <= 0 || classDefsOff + (long) classDefsSize * 32 > dex.length) return out;
        for (int i = 0; i < classDefsSize; i++) {
            int classIdx = le32(dex, classDefsOff + i * 32);
            if (classIdx < 0 || classIdx >= typeIdsSize) continue;
            int descIdx = le32(dex, typeIdsOff + classIdx * 4);
            if (descIdx < 0 || descIdx >= stringIdsSize) continue;
            int dataOff = le32(dex, stringIdsOff + descIdx * 4);
            String s = readDexString(dex, dataOff);
            if (s.length() > 2 && s.charAt(0) == 'L' && s.endsWith(";")) {
                out.add(s.substring(1, s.length() - 1).toLowerCase(Locale.US));
            }
        }
        return out;
    }

    private static String readDexString(byte[] d, int off) {
        if (off <= 0 || off >= d.length) return "";
        int p = off;
        while (p < d.length && (d[p++] & 0x80) != 0) { /* skip uleb128 size */ }
        StringBuilder sb = new StringBuilder();
        while (p < d.length) {
            int b = d[p++] & 0xff;
            if (b == 0) break;
            if (b < 0x80) {
                sb.append((char) b);
            } else if ((b & 0xE0) == 0xC0 && p < d.length) {
                int b2 = d[p++] & 0xff;
                sb.append((char) (((b & 0x1f) << 6) | (b2 & 0x3f)));
            } else if ((b & 0xF0) == 0xE0 && p + 1 < d.length) {
                int b2 = d[p++] & 0xff;
                int b3 = d[p++] & 0xff;
                sb.append((char) (((b & 0x0f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)));
            } else {
                sb.append('?');
            }
        }
        return sb.toString();
    }

    private static boolean isMediaExt(String ext) {
        return ext.equals("png") || ext.equals("jpg") || ext.equals("jpeg") || ext.equals("gif")
                || ext.equals("webp") || ext.equals("bmp") || ext.equals("svg")
                || ext.equals("ttf") || ext.equals("otf") || ext.equals("woff") || ext.equals("woff2")
                || ext.equals("mp3") || ext.equals("mp4") || ext.equals("m4a") || ext.equals("aac")
                || ext.equals("ogg") || ext.equals("wav") || ext.equals("flac") || ext.equals("webm")
                || ext.equals("mkv") || ext.equals("avi") || ext.equals("json") || ext.equals("xml")
                || ext.equals("html") || ext.equals("htm") || ext.equals("css") || ext.equals("js")
                || ext.equals("map") || ext.equals("txt") || ext.equals("csv") || ext.equals("md")
                || ext.equals("zip") || ext.equals("apk") || ext.equals("jar") || ext.equals("arsc")
                || ext.equals("so") || ext.equals("rs") || ext.equals("prof") || ext.equals("profm")
                || ext.equals("pb") || ext.equals("tflite") || ext.equals("onnx") || ext.equals("pt")
                || ext.equals("model");
    }

    /** PNG / JPEG / ZIP / ELF / media containers are high entropy but are not encrypted DEX. */
    private static boolean structuredBinary(byte[] b) {
        if (b.length < 8) return false;
        if ((b[0] & 0xff) == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G') return true;
        if ((b[0] & 0xff) == 0xFF && (b[1] & 0xff) == 0xD8) return true;
        if (b[0] == 'G' && b[1] == 'I' && b[2] == 'F') return true;
        if (b[0] == 'P' && b[1] == 'K' && (b[2] == 3 || b[2] == 5)) return true;
        if ((b[0] & 0xff) == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') return true;
        if (b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F') return true;
        if (b[0] == 'O' && b[1] == 'g' && b[2] == 'g' && b[3] == 'S') return true;
        if (b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F') return true;
        if (b[4] == 'f' && b[5] == 't' && b[6] == 'y' && b[7] == 'p') return true;
        return false;
    }

    private static double entropy(byte[] b) {
        int[] freq = new int[256];
        int n = Math.min(b.length, 262144);
        for (int i = 0; i < n; i++) freq[b[i] & 0xff]++;
        double e = 0;
        for (int i = 0; i < 256; i++) {
            if (freq[i] == 0) continue;
            double p = freq[i] / (double) n;
            e -= p * (Math.log(p) / Math.log(2));
        }
        return e;
    }

    private static int le32(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }
}
