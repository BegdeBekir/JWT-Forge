package io.github.begdebekir.burp.sessionlifecycle;

import java.util.ArrayList;
import java.util.List;

/**
 * Pure verdict logic for refresh-token rotation and reuse detection, following the OAuth 2.0 Security Best Current
 * Practice (draft-ietf-oauth-security-topics): a public-client refresh token should be rotated on every use
 * (single-use) and reusing an old one should invalidate the whole token family.
 *
 * <p>The extension observes three facts by replaying the captured refresh request:</p>
 * <ol>
 *   <li>refresh with R succeeds and yields R2 (the flow works at all);</li>
 *   <li>refresh with R a second time — {@code reuseAccepted};</li>
 *   <li>after that second attempt, whether R2 still works — {@code r2ValidAfterReuse}.</li>
 * </ol>
 */
public final class Refresh {

    private Refresh() {}

    public enum Finding {
        NO_ROTATION("Refresh token is not rotated (reusable)"),
        NO_REUSE_DETECTION("Rotated refresh token, but reuse is not detected");

        public final String label;
        Finding(String label) { this.label = label; }
    }

    /**
     * @param reuseAccepted     the same refresh token was accepted a second time (no single-use rotation)
     * @param r2ValidAfterReuse the rotated-to token still worked after the old token was reused
     */
    public static List<Finding> classify(boolean reuseAccepted, boolean r2ValidAfterReuse) {
        List<Finding> out = new ArrayList<>();
        if (reuseAccepted) {
            out.add(Finding.NO_ROTATION);
        } else if (r2ValidAfterReuse) {
            // Rotation is in place (the old token was rejected) but reusing it did not revoke the family.
            out.add(Finding.NO_REUSE_DETECTION);
        }
        return out;
    }
}
