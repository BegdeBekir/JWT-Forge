package io.github.begdebekir.burp.sessionlifecycle;

import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Map;

/**
 * Offline unit tests of the pure lifecycle logic: JWT expiry/lifetime reading, the authentication oracle's
 * calibration and classification, cookie / Set-Cookie / token parsing, and the refresh rotation-reuse verdict.
 * Request-level behaviour is covered by the end-to-end test; nothing here touches Burp or the network.
 */
public final class SelfTest {

    public static void main(String[] args) {
        jwt();
        oracle();
        carriers();
        refresh();
        stripComments();
        T.done();
    }

    // ---- JWT expiry / lifetime (read-only; no signing or forging) ----
    static String b64(String s) { return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes()); }
    static String tok(String payload) { return b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64(payload) + ".sig"; }

    static void jwt() {
        JwtLite expired = JwtLite.parse(tok("{\"sub\":\"a\",\"iat\":1000,\"exp\":2000}"));
        T.check("JWT parses", expired != null);
        T.eq("exp read", 2000L, expired.exp());
        T.eq("iat read", 1000L, expired.iat());
        T.eq("lifetime seconds", 1000L, expired.lifetimeSeconds());
        T.check("isExpired at later now", expired.isExpired(3000));
        T.check("not expired at earlier now", !expired.isExpired(1500));
        T.check("expired exactly at exp (<=)", expired.isExpired(2000));

        JwtLite noExp = JwtLite.parse(tok("{\"sub\":\"a\",\"iat\":1000}"));
        T.check("no exp -> hasExp false", noExp != null && !noExp.hasExp());
        T.check("no exp -> never expired", !noExp.isExpired(999999));
        T.check("no exp -> null lifetime", noExp.lifetimeSeconds() == null);

        T.check("non-jwt returns null", JwtLite.parse("not.a.jwt") == null);
        T.check("two-part string is not a jwt", JwtLite.parse("eyJhbGciOiJIUzI1NiJ9.payload") == null);
        T.check("null token -> null", JwtLite.parse(null) == null);

        String header = "Bearer " + tok("{\"exp\":5}") + " trailing";
        JwtLite found = JwtLite.firstIn(header);
        T.check("firstIn finds JWT inside a header", found != null && found.exp() == 5L);
        T.check("firstIn on plain text -> null", JwtLite.firstIn("hello world") == null);
    }

    // ---- authentication oracle ----
    static void oracle() {
        AuthOracle statusDiff = new AuthOracle(200, "{\"user\":\"alice\",\"authenticated\":true}",
                401, "{\"authenticated\":false}");
        T.check("calibrated when status + body differ", statusDiff.calibrated());
        T.check("authed ref classifies AUTHENTICATED",
                statusDiff.classify(200, "{\"user\":\"alice\",\"authenticated\":true}") == AuthOracle.Auth.AUTHENTICATED);
        T.check("unauth ref classifies UNAUTHENTICATED",
                statusDiff.classify(401, "{\"authenticated\":false}") == AuthOracle.Auth.UNAUTHENTICATED);
        T.check("a different authed user still classifies AUTHENTICATED",
                statusDiff.classify(200, "{\"user\":\"bob\",\"authenticated\":true}") == AuthOracle.Auth.AUTHENTICATED);
        T.check("isAuthenticated convenience", statusDiff.isAuthenticated(200, "{\"user\":\"carol\",\"authenticated\":true}"));

        // Same status for both references: calibration must rely on the body differing.
        AuthOracle bodyOnly = new AuthOracle(200, "welcome alice your private dashboard account settings logout",
                200, "please log in to continue sign in username password");
        T.check("calibrated on body difference at same status", bodyOnly.calibrated());
        T.check("body-only authed classify", bodyOnly.isAuthenticated(200, "welcome alice your private dashboard account settings logout"));
        T.check("body-only unauth classify",
                bodyOnly.classify(200, "please log in to continue sign in username password") == AuthOracle.Auth.UNAUTHENTICATED);

        // Not calibratable: identical authed/unauth responses.
        AuthOracle same = new AuthOracle(200, "{\"ok\":true}", 200, "{\"ok\":true}");
        T.check("not calibrated when references are identical", !same.calibrated());
    }

    // ---- cookie / Set-Cookie / token parsing ----
    static void carriers() {
        Map<String, String> cm = Carriers.parseCookieHeader("SID=abc; theme=dark; lang=en");
        T.eq("cookie count parsed", 3, cm.size());
        T.eq("cookie value parsed", "abc", cm.get("SID"));
        T.eq("set a cookie preserves others", "SID=xyz; theme=dark; lang=en", Carriers.setCookie("SID=abc; theme=dark; lang=en", "SID", "xyz"));
        T.eq("add a new cookie", "SID=abc; new=1", Carriers.setCookie("SID=abc", "new", "1"));
        T.eq("cookieValue helper", "abc", Carriers.cookieValue("SID=abc; x=1", "SID"));
        T.check("set cookie on empty header", Carriers.setCookie(null, "SID", "v").equals("SID=v"));

        T.check("sessionLooking matches SID", Carriers.sessionLooking("SID"));
        T.check("sessionLooking matches JSESSIONID", Carriers.sessionLooking("JSESSIONID"));
        T.check("sessionLooking matches session", Carriers.sessionLooking("my_session"));
        T.check("sessionLooking skips theme", !Carriers.sessionLooking("theme"));

        Carriers.SetCookie sc = Carriers.parseSetCookie("SID=abc123; Path=/; HttpOnly");
        T.check("set-cookie name", sc != null && sc.name.equals("SID"));
        T.eq("set-cookie value", "abc123", sc.value);
        T.check("set-cookie not cleared", !sc.cleared);
        T.check("max-age 0 means cleared", Carriers.parseSetCookie("SID=abc; Max-Age=0").cleared);
        T.check("empty value means cleared", Carriers.parseSetCookie("SID=; Path=/").cleared);
        T.check("expires 1970 means cleared", Carriers.parseSetCookie("SID=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT").cleared);
        T.check("no equals -> null", Carriers.parseSetCookie("justflag") == null);

        T.eq("extract access_token from JSON", "AT123",
                Carriers.extractToken("{\"access_token\":\"AT123\",\"token_type\":\"Bearer\"}", "access_token"));
        T.eq("extract refresh_token from JSON", "RT456",
                Carriers.extractToken("{\"access_token\":\"AT\",\"refresh_token\":\"RT456\"}", "refresh_token"));
        T.eq("extract nested token", "NEST",
                Carriers.extractToken("{\"data\":{\"access_token\":\"NEST\"}}", "access_token"));
        T.check("missing token -> null", Carriers.extractToken("{\"x\":1}", "access_token") == null);

        String set = Carriers.setToken("{\"refresh_token\":\"OLD\",\"grant_type\":\"refresh_token\"}", "refresh_token", "NEW");
        T.check("setToken replaced the value", set.contains("NEW") && !set.contains("\"OLD\""));
        T.eq("setToken re-extracts to NEW", "NEW", Carriers.extractToken(set, "refresh_token"));
        T.eq("setToken on form body", "refresh_token=NEW&x=1", Carriers.setToken("refresh_token=OLD&x=1", "refresh_token", "NEW"));
    }

    // ---- refresh rotation / reuse verdict ----
    static void refresh() {
        List<Refresh.Finding> reusable = Refresh.classify(true, true);
        T.eq("reuse accepted -> one finding", 1, reusable.size());
        T.check("reuse accepted -> NO_ROTATION", reusable.get(0) == Refresh.Finding.NO_ROTATION);

        List<Refresh.Finding> rotatedNoDetect = Refresh.classify(false, true);
        T.eq("rotation but R2 survives reuse -> one finding", 1, rotatedNoDetect.size());
        T.check("-> NO_REUSE_DETECTION", rotatedNoDetect.get(0) == Refresh.Finding.NO_REUSE_DETECTION);

        T.check("rotation + family revoked -> no finding", Refresh.classify(false, false).isEmpty());
        // When reuse is accepted we report no rotation and do not also claim missing detection.
        T.check("reuse accepted even with R2 alive is a single NO_ROTATION", Refresh.classify(true, false).size() == 1);
    }

    // ---- raw-request comment stripping ----
    static void stripComments() {
        String in = "# a comment\n\n# another\nGET /me HTTP/1.1\nHost: h\n";
        T.check("strips leading comments", SessionLifecycleExtension.stripComments(in).startsWith("GET /me"));
        T.check("blank input -> blank", SessionLifecycleExtension.stripComments("# only comment\n").isBlank());
        T.check("keeps body with inner # untouched",
                SessionLifecycleExtension.stripComments("POST /x HTTP/1.1\nHost: h\n\n{\"n\":\"#1\"}").contains("#1"));
    }
}
