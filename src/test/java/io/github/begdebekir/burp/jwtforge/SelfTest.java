package io.github.begdebekir.burp.jwtforge;

import io.github.begdebekir.burp.test.T;

import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.util.List;

public class SelfTest {
    static final String JWT_IO = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    public static void main(String[] args) throws Exception {
        Jwt j = Jwt.parse(JWT_IO);
        T.check("parses jwt.io token", j != null);
        T.eq("alg", "HS256", j.alg());
        T.eq("payload claim", "John Doe", j.payload().get("name"));
        T.check("verifies with correct secret", j.verifiesWith("your-256-bit-secret"));
        T.check("does not verify with wrong secret", !j.verifiesWith("nope"));
        T.eq("cracks with built-in list", "your-256-bit-secret", j.crack(Jwt.WEAK_SECRETS));
        T.eq("re-signing reproduces the original token", JWT_IO, Jwt.signHmac("HS256", "your-256-bit-secret", j.headerJson, j.payloadJson));

        StringBuilder hex = new StringBuilder();
        for (byte b : Jwt.hmac("HS256", new byte[0], new byte[0])) hex.append(String.format("%02x", b));
        T.eq("HMAC-SHA256 with empty key (RFC vector)", "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad", hex.toString());

        List<Jwt> found = Jwt.findAll("Authorization: Bearer " + JWT_IO + "\r\nCookie: a=" + JWT_IO + "; b=eyJnot.valid");
        T.eq("findAll dedupes and skips junk", 1, found.size());

        List<Jwt.Attack> attacks = j.automaticAttacks();
        Jwt none = Jwt.parse(attacks.get(0).token());
        T.eq("none attack sets alg", "none", none.alg());
        T.eq("none attack has empty signature", "", none.signatureB64);
        T.eq("none attack keeps payload", j.payloadJson, none.payloadJson);
        Jwt kid = Jwt.parse(attacks.stream().filter(a -> a.id().equals("kid-traversal")).findFirst().get().token());
        T.check("kid traversal header", kid.headerJson.contains("dev/null"));
        T.check("kid traversal signed with empty key", java.security.MessageDigest.isEqual(
                Jwt.hmac("HS256", new byte[0], kid.signingInput().getBytes(StandardCharsets.UTF_8)), Jwt.b64d(kid.signatureB64)));

        Jwt jwk = Jwt.parse(attacks.stream().filter(a -> a.id().equals("jwk")).findFirst().get().token());
        Signature v = Signature.getInstance("SHA256withRSA");
        v.initVerify(Jwt.rsaKey().getPublic());
        v.update(jwk.signingInput().getBytes(StandardCharsets.UTF_8));
        T.check("embedded-jwk token verifies with the embedded key", v.verify(Jwt.b64d(jwk.signatureB64)));
        T.check("embedded-jwk header contains jwk", jwk.header().containsKey("jwk"));

        T.check("invalid signature differs", !j.invalidSignature().equals(JWT_IO));
        T.eq("key confusion makes two variants", 2, j.keyConfusion("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----").size());
        T.check("withHeader keeps other fields", Jwt.withHeader(j.headerJson, "kid", "1").contains("\"typ\":\"JWT\""));
        java.security.interfaces.RSAPublicKey pub = (java.security.interfaces.RSAPublicKey) Jwt.rsaKey().getPublic();
        String jwksDoc = io.github.begdebekir.burp.common.MiniJson.compact(java.util.Map.of("keys", java.util.List.of(Jwt.jwk(pub, "k1"))));
        java.util.List<String> pems = Jwt.pemsFromJwks(jwksDoc);
        T.check("JWKS -> PEM round trip", pems.size() == 1 && pems.get(0).equals(Jwt.pem(pub.getEncoded())));
        T.check("PEM header", pems.get(0).startsWith("-----BEGIN PUBLIC KEY-----"));
        T.eq("jwks_uri from OIDC metadata", "https://id.example/keys", Jwt.jwksUri("{\"issuer\":\"x\",\"jwks_uri\":\"https://id.example/keys\"}"));
        T.check("non-RSA keys ignored", Jwt.pemsFromJwks("{\"keys\":[{\"kty\":\"oct\",\"k\":\"abc\"}]}").isEmpty());
        T.done();
    }
}
