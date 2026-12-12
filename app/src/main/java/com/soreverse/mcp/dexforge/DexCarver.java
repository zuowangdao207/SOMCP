package com.soreverse.mcp.dexforge;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.Adler32;

/** Finds DEX images inside raw memory regions and repairs their headers. */
public final class DexCarver {

    public static class Dex {
        public File file;
        public long size;
        public int classes;
        public int version;
        public String sha256 = "";
        public String source = "";
        public boolean repaired;
        public boolean headerOk;
        public String note = "";
        /** 通过最小结构校验（头部/字符串表/类表非空且不是几十~几百字节的碎片）。 */
        public boolean likelyValid;
        /** valid | small_fragment | header_suspect —— 与“是否列出该片段”分开标注。 */
        public String validity = "";

        public String prettySize() {
            if (size >= 1024 * 1024) return String.format(Locale.US, "%.2f MB", size / 1048576.0);
            return String.format(Locale.US, "%d KB", size / 1024);
        }
    }

    public static class Sink {
        public final File outDir;
        public final List<Dex> items = new ArrayList<Dex>();
        public final Set<String> shas = new HashSet<String>();
        public int seq = 1;
        public int cdex = 0;
        public long scanned = 0;

        public Sink(File dir) {
            outDir = dir;
            dir.mkdirs();
        }

        public boolean isEmpty() { return items.isEmpty(); }
    }

    public interface Log { void line(String s); }

    private DexCarver() {}

    public static void carve(File raw, String source, Sink sink, Log log) {
        if (raw == null || !raw.exists() || raw.length() < 112) return;
        RandomAccessFile raf = null;
        try {
            raf = new RandomAccessFile(raw, "r");
            long len = raf.length();
            sink.scanned += len;
            byte[] buf = new byte[1 << 20];
            long pos = 0;
            while (pos + 112 <= len) {
                int want = (int) Math.min(buf.length, len - pos);
                raf.seek(pos);
                int n = raf.read(buf, 0, want);
                if (n <= 0) break;
                int i = 0;
                while (true) {
                    int idx = findMagic(buf, n, i);
                    if (idx < 0) break;
                    long abs = pos + idx;
                    handle(raf, abs, len, source, sink, log);
                    i = idx + 4;
                }
                if (n < want) break;
                pos += n - 7;
            }
        } catch (Throwable e) {
            log.line("!! 解析内存段失败: " + e.getMessage());
        } finally {
            if (raf != null) try { raf.close(); } catch (Throwable ignored) {}
        }
    }

    private static int findMagic(byte[] b, int n, int from) {
        for (int i = from; i + 8 <= n; i++) {
            // any three-digit version: 035..039 are the common ones, 040/041 exist on
            // Android 14+ and used to be skipped entirely
            if (b[i] == 'd' && b[i + 1] == 'e' && b[i + 2] == 'x' && b[i + 3] == '\n'
                    && b[i + 4] >= '0' && b[i + 4] <= '9'
                    && b[i + 5] >= '0' && b[i + 5] <= '9'
                    && b[i + 6] >= '0' && b[i + 6] <= '9') {
                return i;
            }
            if (b[i] == 'c' && b[i + 1] == 'd' && b[i + 2] == 'e' && b[i + 3] == 'x') {
                return i;
            }
        }
        return -1;
    }

    private static void handle(RandomAccessFile raf, long pos, long fileLen, String source,
                               Sink sink, Log log) {
        try {
            byte[] head = new byte[112];
            raf.seek(pos);
            if (raf.read(head, 0, 112) != 112) return;

            boolean cdex = head[0] == 'c' && head[1] == 'd' && head[2] == 'e' && head[3] == 'x';
            if (cdex) {
                int csize = le32(head, 32);
                if (head[4] == '0' && head[5] == '0' && head[6] == '1' && head[7] == 0
                        && csize >= 0x88 && csize <= 96 * 1024 * 1024) {
                    sink.cdex++;
                    if (sink.cdex <= 3) {
                        log.line("!! 发现 CompactDex（运行时压缩格式），暂不转换: " + source);
                    }
                }
                return;
            }
            if (!(head[0] == 'd' && head[1] == 'e' && head[2] == 'x' && head[3] == '\n')) return;
            int version = (head[4] - '0') * 100 + (head[5] - '0') * 10 + (head[6] - '0');
            if (version < 35 || version > 41 || head[7] != 0) return;

            int fileSize = le32(head, 32);
            int headerSize = le32(head, 36);
            int endian = le32(head, 40);
            int mapOff = le32(head, 52);
            if (endian != 0x12345678) return;

            boolean salvaged = headerSize < 112;
            if (headerSize < 112) headerSize = 112;
            long remain = fileLen - pos;
            if (fileSize < 112 || fileSize > 96 * 1024 * 1024 || fileSize > remain) {
                int rebuilt = rebuildSize(raf, pos, remain, mapOff);
                if (rebuilt <= 0) return;
                fileSize = rebuilt;
                salvaged = true;
            }
            if (mapOff <= 0 || mapOff >= fileSize) return;

            int stringIdsSize = le32(head, 56);
            int typeIdsSize = le32(head, 64);
            int classDefsSize = le32(head, 96);
            int classDefsOff = le32(head, 100);
            if (stringIdsSize < 0 || stringIdsSize > 2000000) return;
            if (typeIdsSize < 0 || typeIdsSize > 2000000) return;
            if (classDefsSize < 0 || classDefsSize > 2000000) return;
            if (classDefsSize == 0) {
                int[] cd = mapSection(raf, pos, mapOff, 0x0006);
                if (cd != null) {
                    classDefsSize = cd[0];
                    classDefsOff = cd[1];
                    salvaged = true;
                }
            }
            if (classDefsSize == 0 && stringIdsSize == 0) return;

            byte[] dex = new byte[fileSize];
            raf.seek(pos);
            int off = 0, n;
            while (off < fileSize && (n = raf.read(dex, off, fileSize - off)) > 0) off += n;
            if (off != fileSize) return;

            // rebuild the pieces hardened shells like to erase
            put32(dex, 32, fileSize);
            put32(dex, 36, 112);
            put32(dex, 96, classDefsSize);
            put32(dex, 100, classDefsOff);
            if (salvaged) {
                log.line("!! 修复异常头部（file_size / map）：" + source + " → " + fileSize + "B");
            }

            // repair signature + checksum so the dex is loadable again
            byte[] sig = sha1(dex, 32, fileSize - 32);
            System.arraycopy(sig, 0, dex, 12, 20);
            Adler32 adler = new Adler32();
            adler.update(dex, 12, fileSize - 12);
            put32(dex, 8, (int) adler.getValue());

            String sha = sha256(dex);
            if (sink.shas.contains(sha)) return;
            sink.shas.add(sha);

            String name = String.format(Locale.US, "dex_%04d_%s.dex", sink.seq++, sha.substring(0, 8));
            File out = new File(sink.outDir, name);
            FileOutputStream fos = new FileOutputStream(out);
            try { fos.write(dex); } finally { fos.close(); }

            Dex d = new Dex();
            d.file = out;
            d.size = fileSize;
            d.classes = classDefsSize;
            d.version = version;
            d.sha256 = sha;
            d.source = source;
            d.repaired = salvaged;
            d.headerOk = !salvaged;
            if (salvaged) d.note = "header rebuilt";
            // 结构有效性与“是否把它列出来”分开：内存里命中 dex 魔数的几十~几百字节
            // 碎片（.bss 残留、误命中）不能被当成完整业务 DEX。
            boolean sane = classDefsSize >= 1 && stringIdsSize >= 1 && fileSize >= 112;
            boolean tiny = fileSize < 1024 || classDefsSize < 2;
            d.likelyValid = sane && !tiny;
            d.validity = d.likelyValid ? "valid" : (sane ? "small_fragment" : "header_suspect");
            sink.items.add(d);

            log.line("++ 提取 " + name + "  " + d.prettySize() + " · " + classDefsSize + " 个类 · "
                    + source);
        } catch (Throwable e) {
            log.line("!! DEX 修复失败: " + e.getMessage());
        }
    }


    /** Reconstruct file_size when the shell zeroed it: map_list normally sits at EOF. */
    private static int rebuildSize(RandomAccessFile raf, long pos, long remain, int mapOff) {
        if (mapOff < 112 || mapOff + 4 > remain) return -1;
        try {
            byte[] b = new byte[4];
            raf.seek(pos + mapOff);
            if (raf.read(b, 0, 4) != 4) return -1;
            int count = le32(b, 0);
            if (count <= 0 || count > 512) return -1;
            long end = mapOff + 4 + 12L * count;
            if (end < 112 || end > remain || end > 96L * 1024 * 1024) return -1;
            return (int) ((end + 3) & ~3L);
        } catch (Throwable t) {
            return -1;
        }
    }

    /** Reads a map_list entry: returns {count, offset}. */
    private static int[] mapSection(RandomAccessFile raf, long pos, int mapOff, int wanted) {
        try {
            byte[] b = new byte[4];
            raf.seek(pos + mapOff);
            if (raf.read(b, 0, 4) != 4) return null;
            int count = le32(b, 0);
            if (count <= 0 || count > 512) return null;
            byte[] it = new byte[12];
            for (int i = 0; i < count; i++) {
                raf.seek(pos + mapOff + 4 + i * 12L);
                if (raf.read(it, 0, 12) != 12) return null;
                int type = (it[0] & 0xff) | ((it[1] & 0xff) << 8);
                if (type == wanted) return new int[]{le32(it, 4), le32(it, 8)};
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static int le32(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8) | ((b[off + 2] & 0xff) << 16)
                | ((b[off + 3] & 0xff) << 24);
    }

    private static void put32(byte[] b, int off, int v) {
        b[off] = (byte) (v & 0xff);
        b[off + 1] = (byte) ((v >> 8) & 0xff);
        b[off + 2] = (byte) ((v >> 16) & 0xff);
        b[off + 3] = (byte) ((v >> 24) & 0xff);
    }

    public static byte[] sha1(byte[] b, int off, int len) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            md.update(b, off, len);
            return md.digest();
        } catch (Throwable t) {
            return new byte[20];
        }
    }

    public static String sha256(byte[] b) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(b);
            StringBuilder sb = new StringBuilder();
            for (byte x : d) sb.append(String.format(Locale.US, "%02x", x));
            return sb.toString();
        } catch (Throwable t) {
            return "unknown";
        }
    }
}
