package io.github.begdebekir.burp.sessionlifecycle;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure parsing of the places a session or token lives: {@code Cookie} / {@code Set-Cookie} headers and token fields
 * in a login/refresh response body. Everything here is string-in / string-out so it can be unit tested without Burp;
 * the extension applies the results to real {@link burp.api.montoya.http.message.requests.HttpRequest}s.
 */
public final class Carriers {

    private Carriers() {}

    /** Names that strongly suggest a session identifier cookie. */
    private static final Pattern SESSION_NAME = Pattern.compile(
            "(?i).*(sess|sid|auth|token|login|jsessionid|phpsessid|asp\\.?net|connect\\.sid|csrf-?token|remember).*");

    /** Parse a {@code Cookie} request header into an ordered name→value map. */
    public static Map<String, String> parseCookieHeader(String header) {
        Map<String, String> out = new LinkedHashMap<>();
        if (header == null) return out;
        for (String part : header.split(";")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            int eq = p.indexOf('=');
            if (eq < 0) out.put(p, "");
            else out.put(p.substring(0, eq).trim(), p.substring(eq + 1).trim());
        }
        return out;
    }

    /** Render a name→value map back into a {@code Cookie} header value. */
    public static String buildCookieHeader(Map<String, String> cookies) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : cookies.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }

    /** Return the {@code Cookie} header with one cookie set / added (others preserved and ordered). */
    public static String setCookie(String header, String name, String value) {
        Map<String, String> m = parseCookieHeader(header);
        m.put(name, value);
        return buildCookieHeader(m);
    }

    public static String cookieValue(String header, String name) {
        return parseCookieHeader(header).get(name);
    }

    public static boolean sessionLooking(String cookieName) {
        return cookieName != null && SESSION_NAME.matcher(cookieName).matches();
    }

    /** A parsed {@code Set-Cookie} response header value. */
    public static final class SetCookie {
        public final String name;
        public final String value;
        /** True when the cookie is being deleted ({@code Max-Age=0} or an expiry in the past / epoch). */
        public final boolean cleared;

        SetCookie(String name, String value, boolean cleared) {
            this.name = name;
            this.value = value;
            this.cleared = cleared;
        }
    }

    /** Parse a single {@code Set-Cookie} header value; returns null if it has no {@code name=value} pair. */
    public static SetCookie parseSetCookie(String value) {
        if (value == null) return null;
        String[] parts = value.split(";");
        if (parts.length == 0) return null;
        String first = parts[0].trim();
        int eq = first.indexOf('=');
        if (eq < 0) return null;
        String name = first.substring(0, eq).trim();
        String val = first.substring(eq + 1).trim();
        boolean cleared = false;
        for (int i = 1; i < parts.length; i++) {
            String attr = parts[i].trim().toLowerCase(Locale.ROOT);
            if (attr.startsWith("max-age=")) {
                try {
                    if (Long.parseLong(attr.substring("max-age=".length()).trim()) <= 0) cleared = true;
                } catch (NumberFormatException ignored) {
                    // ignore malformed max-age
                }
            } else if (attr.startsWith("expires=")) {
                String exp = attr.substring("expires=".length());
                if (exp.contains("1970") || exp.contains("1969") || exp.contains("01 jan 1970")) cleared = true;
            }
        }
        if (val.isEmpty()) cleared = true;
        return new SetCookie(name, val, cleared);
    }

    /** Extract a token value for {@code key} from a JSON body (any nesting), or null. */
    public static String extractToken(String body, String key) {
        if (body == null || key == null) return null;
        Object root = MiniJson.tryParse(body);
        if (root != null) {
            String v = findInJson(root, key.toLowerCase(Locale.ROOT));
            if (v != null) return v;
        }
        // Fall back to a flat regex for non-JSON or oddly shaped bodies.
        Matcher m = Pattern.compile("(?i)\"?" + Pattern.quote(key) + "\"?\\s*[:=]\\s*\"?([A-Za-z0-9._\\-+/=]+)\"?").matcher(body);
        return m.find() ? m.group(1) : null;
    }

    private static String findInJson(Object node, String keyLower) {
        Map<String, Object> obj = MiniJson.asObject(node);
        if (obj != null) {
            for (Map.Entry<String, Object> e : obj.entrySet()) {
                if (e.getKey().toLowerCase(Locale.ROOT).equals(keyLower) && e.getValue() instanceof String s) return s;
            }
            for (Object v : obj.values()) {
                String r = findInJson(v, keyLower);
                if (r != null) return r;
            }
        }
        return null;
    }

    /** Return {@code body} with the string field {@code key} set to {@code value} (JSON or form-encoded). */
    public static String setToken(String body, String key, String value) {
        if (body == null) return null;
        Map<String, Object> obj = MiniJson.asObject(MiniJson.tryParse(body));
        if (obj != null && obj.containsKey(key)) {
            obj.put(key, value);
            return MiniJson.compact(obj);
        }
        // JSON with the key nested: replace the quoted value in place, escaping the replacement safely.
        Matcher jm = Pattern.compile("(\"" + Pattern.quote(key) + "\"\\s*:\\s*\")(?:[^\"\\\\]|\\\\.)*\"").matcher(body);
        if (jm.find()) {
            return new StringBuilder(body).replace(jm.start(), jm.end(), jm.group(1) + jsonEscape(value) + "\"").toString();
        }
        // Form-encoded.
        Matcher fm = Pattern.compile("(?i)(" + Pattern.quote(key) + "=)[^&\\s]*").matcher(body);
        if (fm.find()) return fm.replaceFirst(Matcher.quoteReplacement(key + "=" + value));
        return body;
    }

    private static String jsonEscape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
