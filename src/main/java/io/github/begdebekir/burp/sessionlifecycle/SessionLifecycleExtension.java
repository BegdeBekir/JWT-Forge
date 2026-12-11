package io.github.begdebekir.burp.sessionlifecycle;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.awt.Component;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * SessionLifecycle — proves whether sessions and tokens actually stop working when they should.
 *
 * <p>Every check is decided by a <b>probe</b>: a tester-chosen authenticated request whose response differs when the
 * session is valid. The tool first calibrates the probe (authenticated vs stripped) so a status code is never trusted
 * on its own, then mints fresh sessions by replaying the login request — so the tester's own browser session is never
 * killed — and asks, after logout / password change / expiry / reuse, whether the session <i>still</i> authenticates
 * the probe. It works for cookie sessions and for bearer tokens (JWT or opaque) alike; the token format does not
 * matter, only its lifecycle. SessionLifecycle never forges, signs, cracks or edits tokens — that is left to the JWT
 * extensions it deliberately does not duplicate.</p>
 */
public class SessionLifecycleExtension implements BurpExtension {
    static final String NAME = "SessionLifecycle";
    static final String AUTH_HEADER = "Authorization";
    static final long LONG_LIFETIME_SECONDS = 24L * 3600;

    private static final String BG_SESSION =
            "A session or token must stop working once the server has a reason to end it — the user logged out, changed "
            + "their password, or the token expired. If it keeps authenticating requests, a stolen or captured credential "
            + "stays usable long after it should, and logout / password change give users a false sense of safety.";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();

    private JTextField target;
    private JCheckBox useHttps;
    private JTextArea loginRequest;
    private JTextArea probeRequest;
    private JTextArea logoutRequest;
    private JTextArea passwordChangeRequest;
    private JTextArea refreshRequest;
    private JTextField expiredToken;
    private JCheckBox reportIssues;
    private JLabel stats;

    /** Cached calibration for the current probe/login (recomputed by the Calibrate button). */
    private volatile Calibration calib;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "sessionlifecycle", 3);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        try {
            api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        } catch (Throwable t) {
            // Passive registration is best effort; the suite tab still works in every edition.
        }
        api.extension().registerUnloadingHandler(() -> {
            saveSettings();
            if (table != null) table.saveNow();
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded — open the SessionLifecycle tab, set a login request and an "
                + "authenticated probe request, then Calibrate and run the lifecycle checks.");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        target = new JTextField(Ui.pref(api, "sl.target", ""), 28);
        target.setToolTipText("Target host[:port] the requests below are sent to, e.g. app.example.com or 127.0.0.1:8080");
        useHttps = new JCheckBox("HTTPS", Ui.prefBool(api, "sl.https", true));

        loginRequest = Ui.area(7, Ui.pref(api, "sl.login",
                "# Login request. SessionLifecycle replays it to mint FRESH sessions, so your own session is never killed.\n"
                        + "# Paste a raw request (right-click a request → SessionLifecycle: use as login request).\n"), mono);
        probeRequest = Ui.area(7, Ui.pref(api, "sl.probe",
                "# Probe request: an AUTHENTICATED request whose response clearly differs when the session is valid\n"
                        + "# (e.g. GET /api/me). This is the oracle for every check — calibrate it first.\n"), mono);
        logoutRequest = Ui.area(5, Ui.pref(api, "sl.logout",
                "# Optional: logout request (for the logout-invalidation check).\n"), mono);
        passwordChangeRequest = Ui.area(5, Ui.pref(api, "sl.pw",
                "# Optional: password-change request (for the password-change-invalidation check).\n"), mono);
        refreshRequest = Ui.area(5, Ui.pref(api, "sl.refresh",
                "# Optional: OAuth refresh request carrying \"refresh_token\" (for the rotation / reuse check).\n"), mono);
        expiredToken = new JTextField(Ui.pref(api, "sl.expired", ""), 40);
        expiredToken.setToolTipText("Optional: an already-expired JWT to test. Leave blank to use the JWT in the probe's Authorization header.");
        reportIssues = new JCheckBox("Report confirmed findings as Burp issues", Ui.prefBool(api, "sl.issues", true));
        stats = new JLabel("Run: 0 | Findings: 0");

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton calibrate = Ui.button("Calibrate probe", e -> confirm("Calibrate probe",
                "Logs in once and sends the probe twice (with the fresh session and with it stripped) to check the probe can tell "
                        + "authenticated from unauthenticated.", this::calibrate));
        JButton bLogout = Ui.button("Check logout", e -> confirm("Logout invalidation",
                "Mints a fresh session, sends your logout request with it, then re-sends the probe to see if the session still works.",
                this::checkLogout));
        JButton bPw = Ui.button("Check password change", e -> confirm("Password-change invalidation",
                "Mints two fresh sessions, changes the password using one, then checks whether the OTHER (pre-change) session still works.",
                this::checkPasswordChange));
        JButton bFix = Ui.button("Check session fixation", e -> confirm("Session fixation",
                "Logs in while presenting a session id chosen before login, then checks whether that pre-login id is valid afterwards.",
                this::checkFixation));
        JButton bRefresh = Ui.button("Check refresh rotation", e -> confirm("Refresh rotation / reuse",
                "Replays your refresh request: refresh with R, refresh with R again, then checks whether the rotated token is revoked.",
                this::checkRefresh));
        JButton bConc = Ui.button("Check concurrent sessions", e -> confirm("Concurrent sessions",
                "Mints two fresh sessions and checks whether both are valid at the same time.", this::checkConcurrent));
        JButton bExp = Ui.button("Check expired token", e -> confirm("Expired token accepted",
                "Sends the probe carrying an expired JWT to see whether the server still accepts it.", this::checkExpiredToken));
        JButton bAll = Ui.button("Run all checks", e -> confirm("Run all checks",
                "Runs every applicable check above in order. State-changing requests (logout, password change) will be sent with "
                        + "sessions the tool minted itself.", this::runAll));

        JPanel reqGrid = new JPanel(new GridLayout(1, 2, 8, 0));
        reqGrid.add(Ui.titled("Login request (mints fresh sessions)", Ui.scroll(loginRequest)));
        reqGrid.add(Ui.titled("Probe request (authenticated oracle)", Ui.scroll(probeRequest)));
        JPanel optGrid = new JPanel(new GridLayout(1, 3, 8, 0));
        optGrid.add(Ui.titled("Logout request", Ui.scroll(logoutRequest)));
        optGrid.add(Ui.titled("Password-change request", Ui.scroll(passwordChangeRequest)));
        optGrid.add(Ui.titled("Refresh request", Ui.scroll(refreshRequest)));

        JPanel controls = Ui.stack(
                Ui.row(new JLabel("Target: "), target, useHttps, save, calibrate),
                reqGrid,
                optGrid,
                Ui.field("Expired JWT to test (optional): ", expiredToken),
                Ui.row(bLogout, bPw, bFix, bRefresh, bConc, bExp),
                Ui.row(bAll, reportIssues, stats));

        table = new ResultsTable(api,
                new String[]{"#", "Check", "Carrier", "Result", "Severity", "Detail"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("SessionLifecycle — session & token lifecycle");
        table.setColumnWidths(40, 180, 110, 150, 70, 520);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("SessionLifecycle — do sessions and tokens stop working when they should?",
                "Proves logout, password-change and expiry invalidation, session fixation and refresh-token rotation by replaying a "
                        + "calibrated probe. The tool logs in by itself to mint fresh sessions, so your own session is never affected."),
                BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        return root;
    }

    private void confirm(String title, String what, Runnable action) {
        int r = JOptionPane.showConfirmDialog(Ui.frame(api),
                what + "\n\nSend these requests now?", NAME + " — " + title, JOptionPane.YES_NO_OPTION);
        if (r == JOptionPane.YES_OPTION) Workers.run(api, pool, action);
    }

    private void saveSettings() {
        Ui.savePref(api, "sl.target", target.getText());
        Ui.savePrefBool(api, "sl.https", useHttps.isSelected());
        Ui.savePref(api, "sl.login", loginRequest.getText());
        Ui.savePref(api, "sl.probe", probeRequest.getText());
        Ui.savePref(api, "sl.logout", logoutRequest.getText());
        Ui.savePref(api, "sl.pw", passwordChangeRequest.getText());
        Ui.savePref(api, "sl.refresh", refreshRequest.getText());
        Ui.savePref(api, "sl.expired", expiredToken.getText());
        Ui.savePrefBool(api, "sl.issues", reportIssues.isSelected());
    }

    // ------------------------------------------------------------------ request building / sending

    private burp.api.montoya.http.HttpService service() {
        String t = target.getText().trim();
        boolean secure = useHttps.isSelected();
        String host = t;
        int port = secure ? 443 : 80;
        int colon = t.lastIndexOf(':');
        if (colon > 0 && colon < t.length() - 1) {
            try {
                port = Integer.parseInt(t.substring(colon + 1).trim());
                host = t.substring(0, colon).trim();
            } catch (NumberFormatException ignored) {
                host = t;
            }
        }
        return burp.api.montoya.http.HttpService.httpService(host, port, secure);
    }

    /** Build a request from raw text (one of the text areas), normalising line endings and Content-Length. */
    private HttpRequest build(String rawText) {
        String raw = stripComments(rawText).replace("\r\n", "\n").replace("\n", "\r\n");
        if (!raw.endsWith("\r\n\r\n")) raw = raw.endsWith("\r\n") ? raw + "\r\n" : raw + "\r\n\r\n";
        HttpRequest r = HttpRequest.httpRequest(service(), raw);
        return r.withBody(r.body());
    }

    /** Drop leading # comment / blank lines, keeping the request itself. */
    static String stripComments(String rawText) {
        if (rawText == null) return "";
        String[] lines = rawText.split("\r?\n", -1);
        int start = 0;
        while (start < lines.length) {
            String t = lines[start].trim();
            if (t.isEmpty() || t.startsWith("#")) start++;
            else break;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < lines.length; i++) {
            if (i > start) sb.append('\n');
            sb.append(lines[i]);
        }
        return sb.toString();
    }

    private HttpRequestResponse send(HttpRequest req) {
        return Net.send(api, req);
    }

    private static int status(HttpRequestResponse rr) { return Net.status(rr); }
    private static String body(HttpRequestResponse rr) { return Net.body(rr); }
    private static boolean is2xx(HttpRequestResponse rr) { int s = Net.status(rr); return s >= 200 && s < 300; }

    // ------------------------------------------------------------------ sessions

    /** A minted set of credentials: session cookies plus optional bearer / refresh tokens. */
    private static final class Session {
        final LinkedHashMap<String, String> cookies = new LinkedHashMap<>();
        String access;
        String refresh;
        HttpRequestResponse loginRr;

        boolean empty() { return cookies.isEmpty() && access == null; }
    }

    private Session mint() {
        return mintFrom(build(loginRequest.getText()));
    }

    private Session mintWith(String cookieName, String value) {
        HttpRequest login = build(loginRequest.getText());
        login = Net.setHeader(login, "Cookie", Carriers.setCookie(login.headerValue("Cookie"), cookieName, value));
        return mintFrom(login);
    }

    private Session mintFrom(HttpRequest login) {
        Session s = new Session();
        HttpRequestResponse rr = send(login);
        s.loginRr = rr;
        if (Net.ok(rr)) {
            for (HttpHeader h : rr.response().headers()) {
                if (!h.name().equalsIgnoreCase("Set-Cookie")) continue;
                Carriers.SetCookie sc = Carriers.parseSetCookie(h.value());
                if (sc != null && !sc.cleared) s.cookies.put(sc.name, sc.value);
            }
            String b = body(rr);
            s.access = Carriers.extractToken(b, "access_token");
            if (s.access == null) s.access = Carriers.extractToken(b, "token");
            s.refresh = Carriers.extractToken(b, "refresh_token");
        }
        return s;
    }

    private String bearerScheme(HttpRequest probe) {
        String a = probe.headerValue(AUTH_HEADER);
        if (a != null) {
            int sp = a.indexOf(' ');
            if (sp > 0) return a.substring(0, sp + 1);
        }
        return "Bearer ";
    }

    /** Apply a minted session's carriers (cookies + bearer) to a request. */
    private HttpRequest applyTo(HttpRequest req, Session s) {
        HttpRequest r = req;
        if (!s.cookies.isEmpty()) {
            Map<String, String> cm = Carriers.parseCookieHeader(r.headerValue("Cookie"));
            cm.putAll(s.cookies);
            r = Net.setHeader(r, "Cookie", Carriers.buildCookieHeader(cm));
        }
        if (s.access != null) {
            r = Net.setHeader(r, AUTH_HEADER, bearerScheme(req) + s.access);
        }
        return r;
    }

    /** Remove a session's carriers to build the unauthenticated variant. */
    private HttpRequest stripSession(HttpRequest req, Session s) {
        HttpRequest r = req;
        if (!s.cookies.isEmpty()) {
            Map<String, String> cm = Carriers.parseCookieHeader(r.headerValue("Cookie"));
            for (String name : s.cookies.keySet()) cm.remove(name);
            r = cm.isEmpty() ? Net.removeHeaderAll(r, "Cookie") : Net.setHeader(r, "Cookie", Carriers.buildCookieHeader(cm));
        }
        r = Net.removeHeaderAll(r, AUTH_HEADER);
        return r;
    }

    // ------------------------------------------------------------------ calibration

    private static final class Calibration {
        boolean ok;
        String message = "";
        AuthOracle oracle;
        boolean bearer;
        String cookieName;
        HttpRequestResponse authedRr;
        HttpRequestResponse unauthRr;
        HttpRequestResponse loginRr;

        static Calibration fail(String msg) { Calibration c = new Calibration(); c.message = msg; return c; }
    }

    /** Button action: (re)compute and report the calibration. */
    void calibrate() {
        calib = computeCalibration();
        String carrier = calib.bearer ? "bearer token" : (calib.cookieName != null ? "cookie " + calib.cookieName : "unknown");
        if (calib.ok) {
            LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
            m.put("Login (mint)", calib.loginRr);
            m.put("Probe — authenticated", calib.authedRr);
            m.put("Probe — stripped", calib.unauthRr);
            addRow("Calibration", carrier, "CALIBRATED", "Info",
                    "Probe tells authenticated (" + status(calib.authedRr) + ") from unauthenticated ("
                            + status(calib.unauthRr) + "). Carrier: " + carrier + ".", ResultsTable.GREEN, m, false);
        } else {
            addRow("Calibration", "—", "NOT CALIBRATED", "Info", calib.message, ResultsTable.YELLOW, null, false);
        }
    }

    private Calibration ensureCalibrated() {
        Calibration c = calib;
        if (c == null) {
            c = computeCalibration();
            calib = c;
        }
        return c;
    }

    private Calibration computeCalibration() {
        if (Text.isBlank(stripComments(loginRequest.getText())) || Text.isBlank(stripComments(probeRequest.getText())))
            return Calibration.fail("set both a login request and a probe request first");
        Session s;
        try {
            s = mint();
        } catch (RuntimeException e) {
            return Calibration.fail("could not build / send the login request: " + e.getMessage());
        }
        if (s.empty())
            return Calibration.fail("the login request returned no session cookie and no token — check the login request and target");
        HttpRequest probe;
        try {
            probe = build(probeRequest.getText());
        } catch (RuntimeException e) {
            return Calibration.fail("could not build the probe request: " + e.getMessage());
        }
        HttpRequestResponse authed = send(applyTo(probe, s));
        HttpRequestResponse unauth = send(stripSession(probe, s));
        if (!Net.ok(authed) || !Net.ok(unauth))
            return Calibration.fail("the probe request did not return a response (check the target and the request)");
        AuthOracle oracle = new AuthOracle(status(authed), body(authed), status(unauth), body(unauth));
        if (!oracle.calibrated())
            return Calibration.fail("the probe returns the same thing with and without the session, so it cannot be used as an "
                    + "oracle — choose a probe whose response clearly changes when authenticated");
        Calibration c = new Calibration();
        c.ok = true;
        c.oracle = oracle;
        c.bearer = s.access != null && s.cookies.isEmpty();
        c.cookieName = detectCookieCarrier(probe, s, oracle);
        c.authedRr = authed;
        c.unauthRr = unauth;
        c.loginRr = s.loginRr;
        return c;
    }

    private String detectCookieCarrier(HttpRequest probe, Session s, AuthOracle oracle) {
        if (s.cookies.isEmpty()) return null;
        String fallback = null;
        for (String name : s.cookies.keySet()) {
            if (fallback == null && Carriers.sessionLooking(name)) fallback = name;
            HttpRequest r = applyTo(probe, s);
            Map<String, String> cm = Carriers.parseCookieHeader(r.headerValue("Cookie"));
            cm.remove(name);
            r = cm.isEmpty() ? Net.removeHeaderAll(r, "Cookie") : Net.setHeader(r, "Cookie", Carriers.buildCookieHeader(cm));
            HttpRequestResponse rr = send(r);
            if (Net.ok(rr) && oracle.classify(status(rr), body(rr)) == AuthOracle.Auth.UNAUTHENTICATED) return name;
        }
        return fallback != null ? fallback : s.cookies.keySet().iterator().next();
    }

    private boolean authed(Calibration c, HttpRequestResponse rr) {
        return Net.ok(rr) && c.oracle.isAuthenticated(status(rr), body(rr));
    }

    // ------------------------------------------------------------------ checks

    void checkLogout() {
        Calibration c = ensureCalibrated();
        if (!c.ok) { unverifiable("Logout invalidation", c.message); return; }
        if (Text.isBlank(stripComments(logoutRequest.getText()))) { unverifiable("Logout invalidation", "no logout request configured"); return; }
        Session s = mint();
        HttpRequest probe = build(probeRequest.getText());
        HttpRequestResponse before = send(applyTo(probe, s));
        if (!authed(c, before)) { unverifiable("Logout invalidation", "could not mint a working session to test with"); return; }
        HttpRequestResponse logoutRr = send(applyTo(build(logoutRequest.getText()), s));
        HttpRequestResponse after = send(applyTo(build(probeRequest.getText()), s));
        boolean still = authed(c, after);
        String carrier = carrierLabel(c);
        LinkedHashMap<String, HttpRequestResponse> m = evidence(s.loginRr, before, logoutRr, after,
                "Login (mint)", "Probe before logout", "Logout", "Probe after logout");
        if (still) {
            String sev = c.bearer ? "High" : "Medium";
            finding("Logout invalidation", carrier, "STILL VALID", sev,
                    "The session still authenticated the probe after the logout request was sent"
                            + (c.bearer ? " (long-lived bearer token — logout did nothing server-side)." : "."), m);
            reportIssue("Session not invalidated on logout",
                    "After the logout request was sent with a freshly minted session, the same session still authenticated the "
                            + "probe request <b>" + Text.html(probeLine()) + "</b>. The server treats logout as a client-side action "
                            + "only" + (c.bearer ? ", which is especially dangerous for a stateless bearer token that cannot be recalled." : ".")
                            + " SessionLifecycle confirmed this by re-sending the probe with the logged-out session; the evidence is attached.",
                    "Invalidate the session on the server when the user logs out: delete the server-side session, and for stateless "
                            + "tokens keep a short expiry and a server-side revocation (deny) list that logout adds to.",
                    c.bearer ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM, after, before, logoutRr);
        } else {
            ok("Logout invalidation", carrier, "The session was rejected after logout.", m);
        }
    }

    void checkPasswordChange() {
        Calibration c = ensureCalibrated();
        if (!c.ok) { unverifiable("Password-change invalidation", c.message); return; }
        if (Text.isBlank(stripComments(passwordChangeRequest.getText()))) { unverifiable("Password-change invalidation", "no password-change request configured"); return; }
        Session victim = mint();
        Session actor = mint();
        HttpRequestResponse before = send(applyTo(build(probeRequest.getText()), victim));
        if (!authed(c, before)) { unverifiable("Password-change invalidation", "could not mint a working session to test with"); return; }
        HttpRequestResponse pwRr = send(applyTo(build(passwordChangeRequest.getText()), actor));
        HttpRequestResponse after = send(applyTo(build(probeRequest.getText()), victim));
        boolean still = authed(c, after);
        String carrier = carrierLabel(c);
        LinkedHashMap<String, HttpRequestResponse> m = evidence(victim.loginRr, before, pwRr, after,
                "Victim login (mint)", "Victim probe before", "Password change (other session)", "Victim probe after");
        if (still) {
            finding("Password-change invalidation", carrier, "STILL VALID", "High",
                    "A session issued before the password change still authenticated the probe after the password was changed "
                            + "from a different session.", m);
            reportIssue("Sessions not invalidated on password change",
                    "After the password was changed using one session, another session of the same user that was issued <b>before</b> the "
                            + "change still authenticated the probe <b>" + Text.html(probeLine()) + "</b>. A user who changes their password "
                            + "(often because it may be compromised) expects every other session to be logged out; here they are not.",
                    "On a password change, invalidate all of the user's other sessions server-side (and revoke tokens issued before the "
                            + "change), keeping only the session that performed the change.",
                    AuditIssueSeverity.HIGH, after, before, pwRr);
        } else {
            ok("Password-change invalidation", carrier, "The pre-change session was rejected after the password change.", m);
        }
    }

    void checkFixation() {
        Calibration c = ensureCalibrated();
        if (!c.ok) { unverifiable("Session fixation", c.message); return; }
        if (c.bearer || c.cookieName == null) {
            unverifiable("Session fixation", "applies to cookie-based sessions; this probe uses "
                    + (c.bearer ? "a bearer token" : "a session carrier the tool could not identify"));
            return;
        }
        String fixed = "slfix" + Text.rand(14);
        Session s = mintWith(c.cookieName, fixed);
        String issued = s.cookies.get(c.cookieName);
        boolean idUnchanged = issued == null || issued.equals(fixed);
        HttpRequest probe = build(probeRequest.getText());
        Map<String, String> cm = Carriers.parseCookieHeader(probe.headerValue("Cookie"));
        cm.put(c.cookieName, fixed);
        HttpRequest fixedProbe = Net.removeHeaderAll(Net.setHeader(probe, "Cookie", Carriers.buildCookieHeader(cm)), AUTH_HEADER);
        HttpRequestResponse rr = send(fixedProbe);
        boolean validAfter = authed(c, rr);
        String carrier = "cookie " + c.cookieName;
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        m.put("Login presenting a pre-set " + c.cookieName, s.loginRr);
        m.put("Probe with the pre-login " + c.cookieName, rr);
        if (validAfter) {
            finding("Session fixation", carrier, "FIXATED", "High",
                    "A " + c.cookieName + " value chosen before login was valid as an authenticated session after login"
                            + (idUnchanged ? " and login did not issue a new session id." : "."), m);
            reportIssue("Session fixation (session id not renewed at login)",
                    "A session identifier (<b>" + Text.html(c.cookieName) + "</b>) that was set <b>before</b> authentication remained valid "
                            + "as an authenticated session after login. An attacker who plants a known session id in a victim's browser can "
                            + "ride the victim's session once they log in."
                            + (idUnchanged ? " The login response did not issue a fresh session id." : ""),
                    "Always issue a brand-new session identifier at login and invalidate any identifier presented before authentication.",
                    AuditIssueSeverity.HIGH, rr, s.loginRr);
        } else {
            ok("Session fixation", carrier, "The pre-login session id was not valid after login (a new id was issued).", m);
        }
    }

    void checkRefresh() {
        Calibration c = ensureCalibrated();
        if (!c.ok) { unverifiable("Refresh rotation / reuse", c.message); return; }
        if (Text.isBlank(stripComments(refreshRequest.getText()))) { info("Refresh rotation / reuse", "—", "no refresh request configured — skipped", null); return; }
        Session s = mint();
        if (s.refresh == null) { unverifiable("Refresh rotation / reuse", "no refresh_token found in the login response"); return; }
        HttpRequestResponse rr1 = sendRefresh(s.refresh);
        String r2 = Net.ok(rr1) ? Carriers.extractToken(body(rr1), "refresh_token") : null;
        if (!is2xx(rr1) || r2 == null) { unverifiable("Refresh rotation / reuse", "the first refresh did not succeed or returned no new refresh_token"); return; }
        HttpRequestResponse rr2 = sendRefresh(s.refresh); // reuse the original R
        boolean reuseAccepted = is2xx(rr2) && Carriers.extractToken(body(rr2), "refresh_token") != null;
        HttpRequestResponse rr3 = sendRefresh(r2); // is the rotated-to token still usable after the reuse?
        boolean r2Valid = is2xx(rr3) && Carriers.extractToken(body(rr3), "refresh_token") != null;
        List<Refresh.Finding> fs = Refresh.classify(reuseAccepted, r2Valid);
        LinkedHashMap<String, HttpRequestResponse> m = evidence(s.loginRr, rr1, rr2, rr3,
                "Login (mint)", "Refresh #1 (R → R2)", "Refresh #2 (reuse R)", "Refresh R2 after reuse");
        if (fs.isEmpty()) {
            ok("Refresh rotation / reuse", "refresh token", "Refresh tokens are rotated (single-use) and reuse is detected.", m);
        } else {
            for (Refresh.Finding f : fs) {
                String detail = f == Refresh.Finding.NO_ROTATION
                        ? "The same refresh token was accepted a second time, so refresh tokens are not rotated — a captured refresh "
                            + "token stays usable indefinitely."
                        : "Refresh tokens are rotated, but reusing an old one did not revoke the family: the token it had been rotated to "
                            + "still worked, so refresh-token theft cannot be detected (OAuth 2.0 Security BCP).";
                finding("Refresh rotation / reuse", "refresh token", f == Refresh.Finding.NO_ROTATION ? "NO ROTATION" : "NO REUSE DETECTION",
                        "Medium", detail, m);
                reportIssue(f.label, detail
                        + "<br><br>SessionLifecycle replayed the refresh request three times (refresh with R, refresh with R again, then the "
                        + "rotated token) to confirm this; the evidence is attached.",
                        "Rotate refresh tokens on every use (make each single-use) and, when an already-used refresh token is presented, "
                            + "revoke the entire token family so stolen tokens are detected and cut off.",
                        AuditIssueSeverity.MEDIUM, rr2, rr1, rr3);
            }
        }
    }

    private HttpRequestResponse sendRefresh(String token) {
        HttpRequest r = build(refreshRequest.getText());
        String nb = Carriers.setToken(r.bodyToString(), "refresh_token", token);
        if (nb != null && !nb.equals(r.bodyToString())) r = r.withBody(nb);
        return send(r);
    }

    void checkConcurrent() {
        Calibration c = ensureCalibrated();
        if (!c.ok) { unverifiable("Concurrent sessions", c.message); return; }
        Session s1 = mint();
        Session s2 = mint();
        HttpRequestResponse p1 = send(applyTo(build(probeRequest.getText()), s1));
        HttpRequestResponse p2 = send(applyTo(build(probeRequest.getText()), s2));
        int n = (authed(c, p1) ? 1 : 0) + (authed(c, p2) ? 1 : 0);
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        m.put("Session 1 probe", p1);
        m.put("Session 2 probe", p2);
        String detail = n >= 2
                ? "Two independent logins are both valid at the same time (concurrent sessions allowed, count = " + n + "). This is "
                    + "informational — report it only if the application's policy forbids concurrent sessions."
                : "Only " + n + " of the two fresh logins remained valid, so the server appears to allow a single session per user.";
        info("Concurrent sessions", carrierLabel(c), detail, m);
    }

    void checkExpiredToken() {
        Calibration c = ensureCalibrated();
        if (!c.ok) { unverifiable("Expired token accepted", c.message); return; }
        String raw = expiredToken.getText().trim();
        String token = !raw.isEmpty() ? raw : bearerFromProbe();
        JwtLite j = token == null ? null : JwtLite.parse(token);
        if (j == null) j = token == null ? null : JwtLite.firstIn(token);
        if (j == null) {
            unverifiable("Expired token accepted", "no JWT available — paste an expired JWT, or use a probe whose Authorization header carries a JWT");
            return;
        }
        long now = System.currentTimeMillis() / 1000L;
        if (!j.isExpired(now)) {
            unverifiable("Expired token accepted", "the token's exp is not in the past" + (j.hasExp() ? "" : " (it has no exp claim)")
                    + " — capture or paste a token that has already expired");
            return;
        }
        HttpRequest probe = build(probeRequest.getText());
        probe = Net.setHeader(probe, AUTH_HEADER, bearerScheme(probe) + j.raw);
        HttpRequestResponse rr = send(probe);
        boolean still = authed(c, rr);
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        m.put("Probe with the expired JWT", rr);
        if (still) {
            finding("Expired token accepted", "bearer token", "ACCEPTED", "High",
                    "A JWT whose exp is in the past (expired " + (now - j.exp()) + "s ago) still authenticated the probe — the server "
                            + "does not enforce token expiry.", m);
            reportIssue("Expired token still accepted",
                    "A JWT whose <code>exp</code> claim is in the past still authenticated the probe <b>" + Text.html(probeLine())
                            + "</b>. The server does not validate the token's expiry, so a captured token never stops working.",
                    "Validate the <code>exp</code> claim on every request and reject expired tokens; keep access tokens short-lived.",
                    AuditIssueSeverity.HIGH, rr);
        } else {
            ok("Expired token accepted", "bearer token", "The expired token was rejected (expiry is enforced).", m);
        }
    }

    void runAll() {
        calibrate();
        Calibration c = ensureCalibrated();
        if (!c.ok) return;
        checkLogout();
        checkPasswordChange();
        checkFixation();
        checkRefresh();
        checkConcurrent();
        checkExpiredToken();
    }

    private String bearerFromProbe() {
        HttpRequest probe = build(probeRequest.getText());
        String a = probe.headerValue(AUTH_HEADER);
        if (a == null) return null;
        int sp = a.indexOf(' ');
        return sp > 0 ? a.substring(sp + 1).trim() : a.trim();
    }

    private String probeLine() {
        HttpRequest probe = build(probeRequest.getText());
        return probe.method() + " " + probe.url();
    }

    private String carrierLabel(Calibration c) {
        return c.bearer ? "bearer token" : (c.cookieName != null ? "cookie " + c.cookieName : "session");
    }

    // ------------------------------------------------------------------ results table + issues

    private LinkedHashMap<String, HttpRequestResponse> evidence(HttpRequestResponse a, HttpRequestResponse b,
            HttpRequestResponse d, HttpRequestResponse e, String la, String lb, String ld, String le) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (a != null) m.put(la, a);
        if (b != null) m.put(lb, b);
        if (d != null) m.put(ld, d);
        if (e != null) m.put(le, e);
        return m;
    }

    private void addRow(String check, String carrier, String result, String severity, String detail,
                        Color color, LinkedHashMap<String, HttpRequestResponse> messages, boolean isFinding) {
        table.add(new Object[]{counter.incrementAndGet(), check, carrier, result, severity, detail},
                color, messages == null ? new LinkedHashMap<>() : messages);
        if (isFinding) findings.incrementAndGet();
        Ui.later(() -> stats.setText("Run: " + counter.get() + " | Findings: " + findings.get()));
    }

    private void finding(String check, String carrier, String result, String severity, String detail,
                         LinkedHashMap<String, HttpRequestResponse> m) {
        addRow(check, carrier, result, severity, detail, ResultsTable.RED, m, true);
    }

    private void ok(String check, String carrier, String detail, LinkedHashMap<String, HttpRequestResponse> m) {
        addRow(check, carrier, "OK", "Info", detail, ResultsTable.GREEN, m, false);
    }

    private void info(String check, String carrier, String detail, LinkedHashMap<String, HttpRequestResponse> m) {
        addRow(check, carrier, "INFO", "Info", detail, null, m, false);
    }

    private void unverifiable(String check, String why) {
        addRow(check, "—", "UNVERIFIABLE", "Info", why, ResultsTable.YELLOW, null, false);
    }

    private void reportIssue(String name, String detailHtml, String remediationHtml, AuditIssueSeverity severity,
                             HttpRequestResponse base, HttpRequestResponse... evidence) {
        if (!reportIssues.isSelected() || base == null) return;
        try {
            api.siteMap().add(Issues.issue(name + " (SessionLifecycle)", detailHtml, remediationHtml, BG_SESSION,
                    base, severity, AuditIssueConfidence.FIRM, evidence));
        } catch (Exception e) {
            // Community edition / no scanner: the results table still shows the finding.
        }
    }

    // ------------------------------------------------------------------ passive scan check

    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return "SessionLifecycle passive"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            List<AuditIssue> issues = new ArrayList<>();
            if (rr == null || rr.request() == null) return AuditResult.auditResult(issues);
            HttpRequest req = rr.request();

            // 1. Session identifier not regenerated: a Set-Cookie echoes a session id the request already carried.
            if (rr.hasResponse()) {
                String reqCookie = req.headerValue("Cookie");
                for (HttpHeader h : rr.response().headers()) {
                    if (!h.name().equalsIgnoreCase("Set-Cookie")) continue;
                    Carriers.SetCookie sc = Carriers.parseSetCookie(h.value());
                    if (sc == null || sc.cleared || !Carriers.sessionLooking(sc.name)) continue;
                    String had = Carriers.cookieValue(reqCookie, sc.name);
                    if (had != null && !had.isEmpty() && had.equals(sc.value)) {
                        issues.add(Issues.issue("Session identifier not regenerated (SessionLifecycle)",
                                "The response re-issues the session cookie " + Issues.code(sc.name) + " with the <b>same value</b> the "
                                        + "request already carried, so the session id is not renewed. If this happens across a login, the "
                                        + "application may be vulnerable to session fixation.",
                                "Issue a fresh session identifier whenever the privilege level changes (especially at login).",
                                BG_SESSION, rr, AuditIssueSeverity.LOW, AuditIssueConfidence.TENTATIVE,
                                Issues.markRequest(Issues.markResponse(rr, sc.name + "=" + sc.value), sc.name + "=" + sc.value)));
                    }
                }
            }

            // 2. JWT with a very long declared lifetime (exp - iat) — informational lifecycle note.
            JwtLite j = JwtLite.firstIn(req.toString());
            if (j == null && rr.hasResponse()) j = JwtLite.firstIn(rr.response().toString());
            if (j != null) {
                Long life = j.lifetimeSeconds();
                if (life != null && life > LONG_LIFETIME_SECONDS) {
                    issues.add(Issues.issue("JWT with a long lifetime (SessionLifecycle)",
                            "A JWT in this message is valid for " + (life / 3600) + " hours (exp - iat). A long-lived token stays usable "
                                    + "for that whole window if it is stolen, and cannot be recalled unless the server keeps a revocation list.",
                            "Keep access tokens short-lived (minutes to an hour) and use refresh tokens with rotation.",
                            BG_SESSION, rr, AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN, rr));
                }
            }
            return AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    // ------------------------------------------------------------------ context menu

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty() || sel.get(0) == null) return List.of();
            HttpRequestResponse rr = sel.get(0);
            List<Component> items = new ArrayList<>();
            items.add(assign("SessionLifecycle: use as login request", rr, loginRequest));
            items.add(assign("SessionLifecycle: use as probe request", rr, probeRequest));
            items.add(assign("SessionLifecycle: use as logout request", rr, logoutRequest));
            items.add(assign("SessionLifecycle: use as password-change request", rr, passwordChangeRequest));
            items.add(assign("SessionLifecycle: use as refresh request", rr, refreshRequest));
            return items;
        }

        private JMenuItem assign(String label, HttpRequestResponse rr, JTextArea area) {
            JMenuItem item = new JMenuItem(label);
            item.addActionListener(e -> {
                String host = rr.httpService() == null ? "" : rr.httpService().host()
                        + (rr.httpService().port() == 80 || rr.httpService().port() == 443 ? "" : ":" + rr.httpService().port());
                Ui.later(() -> {
                    area.setText(rr.request().toString());
                    if (!host.isEmpty() && Text.isBlank(target.getText())) {
                        target.setText(host);
                        useHttps.setSelected(rr.httpService() != null && rr.httpService().secure());
                    }
                    saveSettings();
                });
            });
            return item;
        }
    }
}
