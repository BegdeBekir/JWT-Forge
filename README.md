<div align="center">

# JWT-Forge

**The complete JWT attack workbench for Burp: decode, edit, re-sign, crack and auto-attack JSON Web Tokens.**

[![build](https://github.com/BegdeBekir/JWT-Forge/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/JWT-Forge/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/JWT-Forge?label=release&color=orange)](https://github.com/BegdeBekir/JWT-Forge/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

JWT Forge finds JSON Web Tokens anywhere in a request (headers, cookies, parameters, bodies) and gives you everything
needed to break them: a **JWT editor tab** inside every message editor, a **token workbench** with one-click attacks, an **offline HMAC
secret cracker**, and **passive + active scanner checks** that confirm forged tokens are actually accepted by the server.

## Features

- **"JWT Forge" message-editor tab** — decoded header/payload as pretty JSON, edit and re-sign in place; Content-Length is fixed automatically.
- **Automatic attacks** (one click or via the active scanner):
  - `alg: none` (4 spellings: `none`, `None`, `NONE`, `nOnE`) and stripped signature
  - **HS256 with an empty key**
  - **`kid` path traversal** to `/dev/null` (empty-key HMAC) and **`kid` SQL injection**
  - **Embedded JWK** (attacker key in the header, CVE-2018-0114 style)
  - **ECDSA "psychic signature"** (CVE-2022-21449, `r = s = 0`)
- **Algorithm confusion** RS256 → HS256 using a server public key (PEM).
- **jku / x5u injection**: generates the forged token *and* the JWKS document to host.
- **HMAC secret cracker** — built-in list of common secrets + your own wordlist, multi-threaded.
- **Passive checks**: `alg=none`, weak secret (auto-cracked with the built-in list), missing `exp`, very long lifetime, sensitive data in claims, JWT in URL.
- **Active check** with a control request: a token with a broken signature is sent first; only if that is **rejected** are forgeries reported — no false positives on endpoints that ignore the token.
- **Published-key algorithm confusion** (new in 1.2): for RS/PS/ES tokens the scanner fetches the server's JWKS (`/.well-known/jwks.json`, `/jwks.json`, `/.well-known/openid-configuration` → `jwks_uri` …), converts every key to PEM and tries **RS256 → HS256** signing with it — no key needed from you.
- **One-click attack** from the context menu: *JWT Forge: attack this request* runs every forgery (none, blank signature, kid traversal, weak secret, key confusion) without starting a scan.
- **Automatic jku / x5u injection test** (new in 1.3): the active check points both headers at fresh Burp Collaborator URLs. A server that downloads keys from a URL in the token is reported (**High** when it makes an HTTP request) — host a JWKS there with JWT Forge's *jku / x5u* tool and every claim is forgeable.
- **Target-aware secret guessing** (new in 1.4): besides the built-in list, the cracker derives ~5 000 candidates from the token and the target — host name labels, `iss`, `aud`, `azp`, `client_id`, `tenant`, `realm`, `kid` — combined with common prefixes / suffixes (`-secret`, `_jwt`, `2024`, `prod` …) and case variants. Secrets like `acme-jwt-secret` or `AcmeProd2024` are found without a wordlist; used by the passive check, the context menu and the workbench.

## Compared with similar extensions

JWT Editor, JSON Web Token Attacker (JOSEPH), JWT Scanner and JSON Web Tokens cover editing, signing and some attacks. JWT Forge puts the whole workflow in one place and checks the result for you:

- **Control-request verification**: a token with a broken signature is sent first, and forgeries are only reported when that control is rejected — no "accepted" findings on endpoints that ignore the token.
- **Out-of-band jku / x5u detection** with Burp Collaborator, **published-key algorithm confusion** (JWKS fetched automatically), ECDSA psychic signatures, `kid` traversal / SQL injection and embedded JWK in one active check.
- Built-in **secret cracker** with **target-aware candidates** (derived from the host and the token's claims), editor tab and one-click forgeries.

## How it works

The active check takes the baseline response, sends a **control** token with an invalid signature and compares it with the
baseline. If the control is rejected (different status / page), every forgery is sent and any forgery whose response matches the
**authenticated baseline** is reported as *JWT forgery accepted*. If the control itself is accepted, a single *JWT signature not verified*
issue is raised instead.

## Installation

### Prebuilt JAR (recommended)

1. Download **`JWT-Forge.jar`** from the [latest release](https://github.com/BegdeBekir/JWT-Forge/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **JWT Forge** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

- **Edit a token**: open any request containing a JWT in Repeater → **JWT Forge** tab → edit claims → choose an attack or sign with a key → Send.
- **Workbench**: **JWT Forge** suite tab → paste a token → *Attacks*, *Sign / Crack*, *Key confusion*, *jku / x5u* sub-tabs.
- **Crack**: right-click a request → **JWT Forge: crack HMAC secret with wordlist…**
- **Decode quickly**: right-click → **JWT Forge: show decoded claims**.
- **Scan**: run an active scan — the JWT Forge check runs automatically on requests that carry a token.

## Settings

Wordlists and keys are supplied per action in the workbench; nothing needs configuring up-front.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| JWT forgery accepted: *attack* | High |
| JWT signature not verified | High |
| JWT signed with a weak secret | High |
| JWT uses alg=none | High |
| Sensitive data in JWT payload | Medium |
| JWT without expiration / with a very long lifetime | Low |
| JWT transmitted in URL | Low |
| JWT algorithm confusion (RS→HS256) with the published key | High |
| JWT jku / x5u header URL fetched by the server | High (HTTP) / Medium (DNS only) |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| JWT Forge tab and context-menu actions | ✅ | ✅ |
| Passive scan check (weak / missing claims, alg=none, weak secrets) | ✅ | — |
| Active scan check (forgeries verified with a control request, jku / x5u, key confusion) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |

JWT Forge reports its findings as Burp issues and works on the token in front of you, so it keeps no results table of its own. In Community edition use the workbench and the context-menu attacks; the scanner checks need Professional.

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/JWT-Forge.jar`.

```bash
git clone https://github.com/BegdeBekir/JWT-Forge.git
cd JWT-Forge
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/JWT-Forge.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.jwtforge` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/JWT-Forge/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/jwtforge/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| **JWT-Forge** (this one) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
