package com.soreverse.mcp.dexforge;

/** The two text helpers DEXFORGE's Runner borrowed from its UI class. */
public final class DexText {

    private DexText() {}

    public static String ellipsize(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max - 1) + "…";
    }

    public static String join(String[] arr, String sep) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < arr.length; i++) {
            if (i > 0) b.append(sep);
            b.append(arr[i]);
        }
        return b.toString();
    }

    public static String join(java.util.List<String> list, String sep) {
        return join(list.toArray(new String[0]), sep);
    }

    /**
     * Package names reach `su -c` commands, so anything that is not a plain Android package
     * identifier is rejected before it can be interpolated into a shell line.
     */
    public static boolean isPackage(String s) {
        if (s == null) return false;
        int n = s.length();
        if (n == 0 || n > 255) return false;
        if (s.charAt(0) == '.' || s.charAt(n - 1) == '.') return false;
        boolean prevDot = false;
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_' || c == '.';
            if (!ok) return false;
            if (c == '.') {
                if (prevDot) return false;
                prevDot = true;
            } else {
                prevDot = false;
            }
        }
        return true;
    }
}
