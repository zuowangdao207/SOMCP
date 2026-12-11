package com.soreverse.mcp.dexforge;

import java.util.ArrayList;
import java.util.List;

/** Minimal binary AndroidManifest parser: string pool + application class / factory. */
public final class Axml {

    public static class Info {
        public String applicationClass = "";
        public String factory = "";
        public final List<String> strings = new ArrayList<String>();
    }

    private Axml() {}

    public static Info parse(byte[] d) {
        Info info = new Info();
        if (d == null || d.length < 32) return info;
        try {
            int off = 8;
            List<String> pool = null;
            while (off + 8 <= d.length) {
                int type = u16(d, off);
                int size = u32(d, off + 4);
                if (size <= 0 || off + size > d.length || size < 8) break;
                if (type == 0x0001) {
                    pool = parsePool(d, off, size);
                    if (pool != null) info.strings.addAll(pool);
                } else if (type == 0x0102 && pool != null) {
                    parseStartElement(d, off, pool, info);
                }
                off += size;
            }
        } catch (Throwable ignored) {}
        return info;
    }

    private static List<String> parsePool(byte[] d, int chunkOff, int chunkSize) {
        try {
            int headerSize = u16(d, chunkOff + 2);
            int count = u32(d, chunkOff + 8);
            int flags = u32(d, chunkOff + 16);
            int stringsStart = u32(d, chunkOff + 20);
            boolean utf8 = (flags & 0x100) != 0;
            if (count < 0 || count > 200000) return null;
            int base = chunkOff + headerSize;
            if (base + count * 4 > d.length) return null;
            int dataBase = chunkOff + stringsStart;
            List<String> out = new ArrayList<String>(Math.min(count, 4096));
            for (int i = 0; i < count; i++) {
                int so = u32(d, base + i * 4);
                if (so < 0) continue;
                out.add(readPoolString(d, dataBase + so, utf8, dataBase));
            }
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    private static String readPoolString(byte[] d, int p, boolean utf8, int dataBase) {
        if (p <= 0 || p >= d.length) return "";
        try {
            if (utf8) {
                p = skipUleb(d, p);          // utf16 length
                int len = 0, shift = 0, b;
                do {
                    b = d[p++] & 0xff;
                    len |= (b & 0x7f) << shift;
                    shift += 7;
                } while ((b & 0x80) != 0 && p < d.length);
                int end = Math.min(d.length, p + len);
                StringBuilder sb = new StringBuilder();
                while (p < end) {
                    int c = d[p++] & 0xff;
                    if (c == 0) break;
                    if (c < 0x80) sb.append((char) c);
                    else if ((c & 0xE0) == 0xC0 && p < end) {
                        int c2 = d[p++] & 0xff;
                        sb.append((char) (((c & 0x1f) << 6) | (c2 & 0x3f)));
                    } else if ((c & 0xF0) == 0xE0 && p + 1 < end) {
                        int c2 = d[p++] & 0xff, c3 = d[p++] & 0xff;
                        sb.append((char) (((c & 0x0f) << 12) | ((c2 & 0x3f) << 6) | (c3 & 0x3f)));
                    }
                }
                return sb.toString();
            } else {
                int len = 0, shift = 0, b;
                do {
                    b = d[p++] & 0xff;
                    len |= (b & 0x7f) << shift;
                    shift += 7;
                } while ((b & 0x80) != 0 && p < d.length);
                if (((p - dataBase) & 1) != 0) p++; // UTF-16 payload is 2-byte aligned
                int end = Math.min(d.length, p + len * 2);
                StringBuilder sb = new StringBuilder();
                while (p + 1 < end) {
                    int c = (d[p] & 0xff) | ((d[p + 1] & 0xff) << 8);
                    p += 2;
                    if (c == 0) break;
                    sb.append((char) c);
                }
                return sb.toString();
            }
        } catch (Throwable t) {
            return "";
        }
    }

    private static void parseStartElement(byte[] d, int chunkOff, List<String> pool, Info info) {
        int ext = chunkOff + 16;
        if (ext + 20 > d.length) return;
        int nameIdx = u32(d, ext + 4);
        String elem = str(pool, nameIdx);
        int attrStart = u16(d, ext + 8);
        int attrSize = u16(d, ext + 10);
        int attrCount = u16(d, ext + 12);
        if (attrCount < 0 || attrCount > 200 || attrSize < 20) return;
        if (!"application".equals(elem)) return;
        int p = ext + attrStart;
        for (int i = 0; i < attrCount; i++) {
            if (p + 20 > d.length) return;
            int an = u32(d, p + 4);
            int raw = u32(d, p + 8);
            int data = u32(d, p + 16);
            String attr = str(pool, an);
            int valIdx = (raw != -1 && raw != 0xFFFFFFFF) ? raw : data;
            String value = str(pool, valIdx);
            if ("name".equals(attr) && value.length() > 0) {
                info.applicationClass = value;
            } else if ("appComponentFactory".equals(attr) && value.length() > 0) {
                info.factory = value;
            }
            p += attrSize;
        }
    }

    private static String str(List<String> pool, int idx) {
        if (idx < 0 || idx >= pool.size()) return "";
        String s = pool.get(idx);
        return s == null ? "" : s;
    }

    private static int skipUleb(byte[] d, int p) {
        while (p < d.length && (d[p++] & 0x80) != 0) { /* skip */ }
        return p;
    }

    private static int u16(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8);
    }

    private static int u32(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8)
                | ((b[o + 2] & 0xff) << 16) | ((b[o + 3] & 0xff) << 24);
    }
}
