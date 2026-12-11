package io.github.begdebekir.burp.sessionlifecycle;

import io.github.begdebekir.burp.common.MiniJson;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal, read-only JWT handling for lifecycle checks: decode the payload and read the {@code exp} / {@code iat}
 * timestamps. SessionLifecycle never forges, signs, cracks or edits tokens — that is the job of the JWT extensions
 * it deliberately does not duplicate. This class only looks at a token's expiry so the tool can tell whether an
 * expired token is still being accepted and how long a token lives.
 */
public final class JwtLite {
    /** Loose compact-JWS matcher used to find a token inside a header value. */
    public static final Pattern PATTERN = Pattern.compile("eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*");

    public final String raw;
    public final Map<String, Object> payload;

    private JwtLite(String raw, Map<String, Object> payload) {
        this.raw = raw;
        this.payload = payload;
    }

    /** Returns null when the string is not a decodable JWS compact token with a JSON object payload. */
    public static JwtLite parse(String token) {
        if (token == null) return null;
        String t = token.trim();
        String[] parts = t.split("\\.", -1);
        if (parts.length != 3) return null;
        try {
            String headerJson = new String(b64d(parts[0]), StandardCharsets.UTF_8);
            String payloadJson = new String(b64d(parts[1]), StandardCharsets.UTF_8);
            if (MiniJson.asObject(MiniJson.tryParse(headerJson)) == null) return null;
            Map<String, Object> p = MiniJson.asObject(MiniJson.tryParse(payloadJson));
            if (p == null) return null;
            return new JwtLite(t, p);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** The first JWT found anywhere in a string (e.g. an {@code Authorization} header), or null. */
    public static JwtLite firstIn(String text) {
        if (text == null) return null;
        Matcher m = PATTERN.matcher(text);
        while (m.find()) {
            JwtLite j = parse(m.group());
            if (j != null) return j;
        }
        return null;
    }

    /** {@code exp} as epoch seconds, or null if absent / not numeric. */
    public Long exp() {
        return claimSeconds("exp");
    }

    /** {@code iat} as epoch seconds, or null if absent / not numeric. */
    public Long iat() {
        return claimSeconds("iat");
    }

    private Long claimSeconds(String name) {
        Object v = payload.get(name);
        if (v instanceof Number n) return n.longValue();
        if (v instanceof String s) {
            try {
                return (long) Double.parseDouble(s.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    /** True when the token carries an {@code exp} that is at or before {@code nowSeconds}. */
    public boolean isExpired(long nowSeconds) {
        Long e = exp();
        return e != null && e <= nowSeconds;
    }

    public boolean hasExp() {
        return exp() != null;
    }

    /** Declared lifetime ({@code exp - iat}) in seconds, or null if either claim is missing. */
    public Long lifetimeSeconds() {
        Long e = exp(), i = iat();
        return (e != null && i != null) ? e - i : null;
    }

    public static byte[] b64d(String s) {
        String t = s.replace('+', '-').replace('/', '_').replace("=", "");
        return Base64.getUrlDecoder().decode(t);
    }
}
