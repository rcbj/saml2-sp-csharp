# saml2-sp

Server-side SAML 2.0 service provider for C#. It sends a signed `AuthnRequest` on HTTP-Redirect or HTTP-POST, accepts a `Response` on HTTP-POST, HTTP-Redirect, or HTTP-Artifact, verifies XML signatures, decrypts encrypted assertions, and can poll a Shared Signals transmitter for CAEP and RISC events.

License: MIT. `develop` and `main` are one commit. Package id: `IyaSec.Saml2Sp`. A pull request merged into `main` publishes the package to nuget.org after the test workflow succeeds on that commit. A direct push does not. The key comes from nuget.org Trusted Publishing (`NuGet/login` trades the workflow's GitHub OIDC token for a one-hour API key); the `NUGET_USER` repository secret is the nuget.org profile name that owns the policy for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Usage

```csharp
var sp = ServiceProvider.FromFile("saml.json", null, null);
var request = sp.Login(new LoginOptions { RelayState = "/home" });
var who = sp.Acs(method, rawUrl, body, new[] { request.Id });
```

The package is `IyaSec.Saml2Sp` and the namespace is `IyaSec.Saml`. `saml.json` uses the same keys as the Python service provider: `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `signatureAlgorithm`, `encryptionKey`, `encryptionCertificate`, `allowCbcEncryption`, `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, and `signals`. A value may be PEM text, a file path, or an `env:` / `file:` placeholder. `signals` omitted or `true` leaves the Shared Signals receiver available and is omitted from the resolved configuration. `false` turns it off, does not require transmitter metadata, and is stored as `signals: false`. Any other value is a configuration error: `signals must be true or false`. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

`idpCa` is the iya-sts TLS listener CA trust chain for the HTTPS fetches (metadata, artifact resolution, the Shared Signals receiver). Every certificate in it is read: the self-signed ones are the trust anchors and the rest are intermediates the server's chain may be built through; a file with no self-signed certificate trusts every certificate in it. The chain is built from the server's leaf through the file alone, so a forged leaf sent with the real CA certificates is refused. The server's certificate must also name the host in the URL: a DNS name must match a DNS SAN and an IP literal such as `127.0.0.1` an IP address SAN. A certificate that chains to the file but names another host is refused.

**Plain http.** Identity-provider metadata from a URL, artifact resolution and every Shared Signals transmitter call (configuration, JWKS, stream and poll) use https. A plain `http://` URL is refused before any DNS lookup or connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys, an `ArtifactResolve` returns the assertion, and Shared Signals carry SETs and the bearer token. A URL with userinfo is never loopback. Redirects to plain http are never followed: none from a loopback http URL, and .NET never follows https to http; the 3xx is the answer, and a metadata fetch fails on it. A URL containing whitespace or a control character is refused before it is parsed, so two parsers cannot disagree about its host. The `SamlException` keeps the fetch's code (`metadata`, `artifact`, `ssf`) and names the scheme and host only. There is no opt-out. The service provider's own entityID and ACS URLs may stay http: they are never fetched.

`Login` returns a redirect URL or `PostFormHtml` fields. `Acs` accepts a POST body as a string or a map. Artifact resolution is a signed SOAP `ArtifactResolve`. What the SP signs, and with which method, is in [Signed by the library](#signed-by-the-library); what it accepts is in [Signature algorithms](#signature-algorithms). Success is `urn:oasis:names:tc:SAML:2.0:status:Success`.

A `pep` object turns on the embedded Remote PEP (`IyaSec.IyaPep` 0.1.0). The application name is the service provider's entityID. `pdpUrl` defaults to the identity provider's entityID. `Decide` does not throw, and only a Permit is HTTP 200; every PEP failure is 403. `ssf.clientCertificate` and `ssf.clientKey` are the receiver's own TLS client identity (both or neither). [docs/remote-pep.md](docs/remote-pep.md) is the whole of it.

**The PEP is optional, as the Rust crate's `pep` feature.** A plain `dotnet build` has none, needs no package that nuget.org lacks, and refuses a `pep` section when the configuration is read (`ConfigFile.PepNotBuilt`). `-p:IyaPep=true` builds it in. `IyaSec.IyaPep` is pinned to the `iya-pep-csharp` commit in `iya-pep.commit`, never a branch. `scripts/pack_iya_pep.sh iya-pep.commit /nupkg` packs it into `/nupkg`, and `nuget.config` lets that package come only from there. The test image, the demo image and `publish.yml` all build this way. The released `IyaSec.Saml2Sp` package is built with the PEP and carries `IyaSec.IyaPep.dll` itself rather than depending on a package no feed serves. Without the PEP, `ServiceProvider.Pep`, `Decide`, `DecideSession` and `SignalsReceiver.UsePep` do not exist, and `saml2-sp authzen-phase` refuses.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-csharp-demo \
  saml2-sp generate-keys --config demo/saml.json --cn "saml2-sp-csharp demo SP"
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-csharp-demo \
  saml2-sp metadata --config demo/saml.json
```

`generate-keys` names the certificate `CN=<--cn, default 'saml2-sp service provider'>, O=saml2-sp`, with the entityID (`--entity-id`, else the configuration's `entityId`) as a subjectAltName URI: never a bare host such as `CN=localhost`. The install script names the demo's `CN=saml2-sp-csharp demo SP`. `python3 scripts/configure_iya_sts.py --new-sp-keys` replaces an existing key pair with one under that name and registers the new metadata. It keeps the old certificate's fingerprint in `generated/retired-sp-certificates.txt`, so its trust anchor and stored copy are taken off iya-sts.

## Signature algorithms

### Verified

Every signature an iya-sts identity provider can put on what this library receives is verified by `SignatureAlgorithms.cs`: JWS on Security Event Tokens (`SignatureAlgorithms.Jws`) and XML Signature on Responses, assertions and ArtifactResponses (`SignatureAlgorithms.Xml`). The verifier takes the algorithm from these lists and the key, never from the token alone (RFC 8725). Nothing else is accepted.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | Security Event Tokens (`Jws.VerifyCompact`) | `RSA` key, 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | Security Event Tokens (`Jws.VerifyCompact`) | `RSA` key, 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | Security Event Tokens (`Jws.VerifyCompact`) | `RSA` key, 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens (`Jws.VerifyCompact`) | `RSA` key, 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens (`Jws.VerifyCompact`) | `RSA` key, 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens (`Jws.VerifyCompact`) | `RSA` key, 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens (`Jws.VerifyCompact`) | `EC` key on `P-256`; signature `r \|\| s`, never DER |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens (`Jws.VerifyCompact`) | `EC` key on `P-384`; signature `r \|\| s`, never DER |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens (`Jws.VerifyCompact`) | `EC` key on `P-521`; signature `r \|\| s`, never DER |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens (`Jws.VerifyCompact`) | `EC` key on `secp256k1`; `r \|\| s` |
| `EdDSA` | Ed25519 or Ed448 (RFC 8037) | Security Event Tokens (`Jws.VerifyCompact`) | `OKP` key; its `crv` (`Ed25519` or `Ed448`) decides, and must be the curve of the key |
| `Ed25519` | Ed25519 (RFC 9864 name) | Security Event Tokens (`Jws.VerifyCompact`) | `OKP` key on `Ed25519` only; iya-sts never sends this name in a JWS, other transmitters may |
| `ML-DSA-44` | ML-DSA-44 (FIPS 204), pure, empty context | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same (RFC 9964) |
| `ML-DSA-65` | ML-DSA-65 (FIPS 204), pure, empty context | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same (RFC 9964) |
| `ML-DSA-87` | ML-DSA-87 (FIPS 204), pure, empty context | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same (RFC 9964) |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; draft name |
| `ML-DSA-44-ES256` | Composite: ML-DSA-44 + ECDSA P-256 | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07 and -03) |
| `ML-DSA-65-ES256` | Composite: ML-DSA-65 + ECDSA P-256 | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07 and -03) |
| `ML-DSA-65-ES384` | Composite: ML-DSA-65 + ECDSA P-384 | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07) |
| `ML-DSA-87-ES384` | Composite: ML-DSA-87 + ECDSA P-384 | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07 and -03) |
| `ML-DSA-44-Ed25519` | Composite: ML-DSA-44 + Ed25519 | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07 and -03) |
| `ML-DSA-65-Ed25519` | Composite: ML-DSA-65 + Ed25519 | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-03 only) |
| `ML-DSA-87-Ed448` | Composite: ML-DSA-87 + Ed448 (SHAKE256 pre-hash, 64 octets) | Security Event Tokens (`Jws.VerifyCompact`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-03 only) |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS #1 v1.5, SHA-256 (RFC 9231) | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | RSA certificate key, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA PKCS #1 v1.5, SHA-384 (RFC 9231) | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | RSA certificate key, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA PKCS #1 v1.5, SHA-512 (RFC 9231) | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | RSA certificate key, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA, SHA-256 (RFC 9231) | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | EC certificate key of 256 bits or more (P-256, P-384, P-521); SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA, SHA-384 (RFC 9231) | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | EC certificate key of 256 bits or more (P-256, P-384, P-521); SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44, pure, empty context | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | certificate key id-ml-dsa-44 (`2.16.840.1.101.3.4.3.17`, RFC 9881); draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65, pure, empty context | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | certificate key id-ml-dsa-65 (`2.16.840.1.101.3.4.3.18`, RFC 9881); draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87, pure, empty context | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | certificate key id-ml-dsa-87 (`2.16.840.1.101.3.4.3.19`, RFC 9881); draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s, pure, empty context | Response, Assertion and ArtifactResponse (`Canon.VerifySigned`) | certificate key id-slh-dsa-sha2-128s (`2.16.840.1.101.3.4.3.20`, RFC 9909); draft URI |

- **Keys:** a SET's key comes from the transmitter's JWKS, chosen by `kid` when the header has one; a key whose own `alg` names another algorithm is skipped. The key must fit the algorithm: `kty`, the `EC` curve, the `OKP` `crv`, and the `AKP` key's `alg`. RSA under 2048 bits is refused (`SignatureAlgorithms.MinRsaBits`).
- **Composites:** draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both accepted (an ECDSA half as `0x04 || x || y` with a DER signature, or `x || y` with `r || s`); both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped.
- **Names:** `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered by RFC 9964, `ES256K` by RFC 8812, `EdDSA` by RFC 8037 and `Ed25519` by RFC 9864; the `SLH-DSA-*` JWS names and the composite names are draft names. The post-quantum XML URIs come from draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft, and may change.
- **Refused:** an unsigned SET, `alg` `none`, `HS256`/`HS384`/`HS512`, any other RFC 9864 name (`Ed448`, `ESP256`, ...), a `crit` header, and the SHA-1 XML methods (`rsa-sha1`, `ecdsa-sha1`) or any SignatureMethod not in the table.
- **Certificates:** XML signatures are checked against the identity provider's certificate, configured or read from its metadata, never the KeyInfo certificate alone. That certificate may hold an RSA key (2048 bits or more), an EC key of 256 bits or more (P-256, P-384, P-521), an ML-DSA key (`2.16.840.1.101.3.4.3.17`-`.19`) or an SLH-DSA-SHA2-128s key (`2.16.840.1.101.3.4.3.20`), parameters absent. The key must be the one the SignatureMethod names; the ECDSA hash is the method's, not the curve's.
- **HTTP-Redirect binding:** a query string signature on a message the identity provider sends by redirect (`Bindings.ReadRedirect`) is checked exactly as an XML signature is: the `SigAlg` must be one of the SignatureMethod URIs in the table above (anything else, `rsa-sha1` included, is refused), and it is verified with the same method dispatch (`SignatureAlgorithms.VerifyXml`) against the identity provider's configured certificate, so the key must be the kind the method names (RSA for `rsa-sha*`, an EC key of 256 bits or more for `ecdsa-sha*`, that exact ML-DSA parameter set or the SLH-DSA-SHA2-128s key), RSA keys need 2048 bits or more (`SignatureAlgorithms.MinRsaBits`), and an ECDSA signature is raw `r || s` or DER. The service provider signs its own redirect queries with `#rsa-sha256`, and its XML signatures (a POST `AuthnRequest`, the `ArtifactResolve`) with `#rsa-sha256`, exclusive canonicalization and a SHA-256 digest.
- **Canonicalization:** `Canon.VerifySigned` computes the digest itself. A Reference whose Transforms list no canonicalization (iya-sts's ECDSA signatures list only `enveloped-signature`) is serialized with inclusive Canonical XML 1.0 over the signed element in its document, as XML Signature section 4.4.3.2 requires: the namespace declarations in scope from its ancestors and their inherited `xml:*` attributes (Canonical XML 1.0 section 2.4) are part of the digest, after the enveloped Signature is removed. Exclusive canonicalization (a listed `xml-exc-c14n#` Transform) is unchanged. DigestMethod is SHA-256, SHA-384 or SHA-512.
- **iya-sts ECDSA assertions ([rcbj/iya-sts#2692](https://github.com/rcbj/iya-sts/issues/2692)):** iya-sts omits the exclusive-c14n transform on ECDSA signatures, so an ECDSA-signed assertion nested in a Response that declares other namespaces (`xmlns:samlp`) fails its digest here, as in every verifier that follows XML Signature ([#78](https://github.com/rcbj/saml2-sp-csharp/issues/78)). A standalone ECDSA assertion, or an ECDSA-signed Response, verifies. Fix the signer (iya-sts#2692) or sign the Response.
- **Runtime:** .NET 10 (`net10.0`). RSA and ECDSA on the NIST curves use .NET's own `System.Security.Cryptography`; Ed25519, Ed448, secp256k1, ML-DSA and SLH-DSA use [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0 (MIT), because .NET 10 has no EdDSA, its `MLDsa` needs OpenSSL 3.5 or a recent Windows (`MLDsa.IsSupported` is false on Ubuntu 24.04's OpenSSL 3.0 and on macOS), and its `SlhDsa` is still `[Experimental]` (SYSLIB5006). The result is the same on every operating system .NET 10 runs on.
- **Interop:** `tests/IyaSec.Saml2Sp.Tests/vectors` holds vectors produced by iya-sts's own signer (data only; see its README). `SignatureVectorTests` runs every one through `Jws.VerifyCompact` or `Canon.VerifySigned`; `EveryListedAlgorithmHasAVectorThatVerifies` and `EveryListedXmlMethodHasAVectorThatVerifies` fail if an allowed algorithm has no passing vector.

### Signed by the library

Every request the service provider sends is signed with its own key, `privateKey`, matching `certificate`; both are required because every AuthnRequest is signed. The SignatureMethod comes from the key (`XmlSigning.Choose`); `signatureAlgorithm` (a name below, or its URI) chooses among the methods the key can make, and one it cannot is refused when the service provider is created. Every method below is accepted by iya-sts (outbound harness, image `iya-sts:outbound-5a5d6aa`: all 33 signed messages — POST, Redirect and ArtifactResolve for each method — accepted in development and in product).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `AuthnRequest` on HTTP-POST (`Provider` → `Canon.SignEnveloped`) | enveloped XML Signature with SignatureMethod `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`, `#rsa-sha384`, `#rsa-sha512`, `#ecdsa-sha256`, `#ecdsa-sha384`, `#ecdsa-sha512` (raw `r \|\| s`, XML Signature 1.1), `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65`, `#ml-dsa-87`, `#slh-dsa-sha2-128s`, `#slh-dsa-shake-128s` (pure, empty context; draft-eastlake-rfc9231bis-xmlsec-uris-11); CanonicalizationMethod `http://www.w3.org/2001/10/xml-exc-c14n#`; one Reference to the request's `ID` with Transforms enveloped-signature then exc-c14n; DigestMethod `http://www.w3.org/2001/04/xmlenc#sha256`, except `http://www.w3.org/2001/04/xmldsig-more#sha384` for rsa-sha384, ecdsa-sha384 and ml-dsa-65 and `http://www.w3.org/2001/04/xmlenc#sha512` for rsa-sha512, ecdsa-sha512 and ml-dsa-87; KeyInfo carries `certificate`; the Signature is placed after `Issuer` | the key's: `rsa-sha256` (RSA), `ecdsa-sha256`/`-sha384`/`-sha512` (P-256/P-384/P-521), the ML-DSA or SLH-DSA key's own | RSA of 2048 bits or more (iya-sts wants 3072 in product); EC P-256, P-384, P-521 (the curve read from its OID; secp256k1, brainpool and the rest refused); ML-DSA-44/65/87; SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s. PEM (PKCS#8, PKCS#1, SEC 1). Ed25519, Ed448, X25519/X448 and composite keys are refused (iya-sts has no composite XML URI) | `requestBinding` `post`; `signatureAlgorithm` (an RSA key: any `rsa-sha*`; an EC key: any `ecdsa-sha*`) |
| `AuthnRequest` on HTTP-Redirect (`Bindings.RedirectQuery`) | query signature with the same methods, `SigAlg=<URI>`, over the query octets as sent, `SAMLRequest=…[&RelayState=…]&SigAlg=…` (SAML Bindings §3.4.4.1), `Signature` in standard base64; the request XML carries no Signature | as above | as above | `requestBinding` `redirect`; `signatureAlgorithm` |
| `ArtifactResolve` on the SOAP back channel (`Artifact.Resolve` → `Canon.SignEnveloped`) | as the HTTP-POST row | as above | as above | `responseBinding` `artifact`; `signatureAlgorithm` |
| The self-signed service-provider certificate (`Keys.CreateSelfSignedKeyPair`, run by `generate-keys`) | RSA: `sha256WithRSAEncryption` (.NET `CertificateRequest`); other keys (BouncyCastle `X509V3CertificateGenerator`): ECDSA with the curve's hash, ML-DSA, SLH-DSA | the key's | `--key-type` `rsa` (`--bits` 2048, 3072 or 4096, default 3072), `ec-p256`, `ec-p384`, `ec-p521`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-shake-128s` | `--key-type`, default `rsa` |
| The ML-KEM encryption certificate (`Keys.CreateEncryptionKeyPair`, `generate-keys --encryption`) | issued and signed by the new signing key (an ML-KEM key cannot sign), keyUsage keyEncipherment | — | `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` | `--encryption`, with `--encryption-key`/`--encryption-cert` or the configuration's `encryptionKey`/`encryptionCertificate` |
| TLS client authentication on the Shared Signals stream | .NET's TLS stack signs the handshake (`HttpSend`); the library does not | — | `ssf.clientKey` (PEM RSA or EC) with `ssf.clientCertificate`; an ML-DSA or SLH-DSA `privateKey` cannot be the TLS client key, so set `ssf.clientKey` then | `ssf.clientCertificate` / `ssf.clientKey` |

- Tested by `SamlOutboundTests`: every method signs a POST AuthnRequest, a Redirect AuthnRequest and an ArtifactResolve, checked by a verifier written apart from the library; `EveryOfferedMethodHasASignAndVerifyTest` fails if a method is added without one. With `OUTBOUND_ARTIFACTS=<dir>` the test writes each signed message in the input format of the iya-sts outbound harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`); CI cannot run it.
- The library's own verifier ([Verified](#verified)) does not list `ecdsa-sha512` or `slh-dsa-shake-128s`, which it signs: iya-sts's interop vectors have none for them.
- The library sends no LogoutRequest or LogoutResponse, and the SP metadata `SamlMetadata` writes is unsigned (it declares `AuthnRequestsSigned="true"`).
- The embedded PEP (a `pep` section) signs its own RFC 7523 assertion and DPoP proofs in the optional `IyaSec.IyaPep` package, not here: `ES256` for its P-256 key, `RS256` for an RSA key of 2048 bits or more, from `pep.assertionKey`. `EmbeddedPep` refuses a PEP key that is `privateKey` or `ssf.clientKey`.

## Encryption algorithms

The library decrypts; it never encrypts. Decryption is `XmlDecryption.DecryptElement` with the decryption key: `encryptionKey` (with `encryptionCertificate`) when set, otherwise `privateKey` when it is RSA or EC. An ML-DSA or SLH-DSA `privateKey` cannot decrypt: without `encryptionKey` an encrypted assertion is refused, and `wantAssertionsEncrypted` is a configuration error.

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| `saml:EncryptedAssertion` in a Response (`Response`) | **RSA** (2048 bits or more): `http://www.w3.org/2009/xmlenc11#rsa-oaep` with any DigestMethod (`xmldsig#sha1`, `xmlenc#sha256`, `xmldsig-more#sha384`, `xmlenc#sha512`) and any MGF (`xmlenc11#mgf1sha1`, `mgf1sha224`, `mgf1sha256`, `mgf1sha384`, `mgf1sha512`; SHA-1 when absent), and `OAEPparams`; `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (MGF1-SHA-1). **EC** P-256/P-384/P-521: `xmlenc#kw-aes128`, `#kw-aes192`, `#kw-aes256` under `xenc:AgreementMethod` `http://www.w3.org/2009/xmlenc11#ECDH-ES` with `xenc11:ConcatKDF` (SHA-256/384/512) and the originator's `dsig11:ECKeyValue` on the same curve. **ML-KEM-512/768/1024**: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` with `KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf` (PRF hmac-sha256/384/512, `Info`, `KeyLength` = the content cipher's key length, no salt): content key = HKDF(ML-KEM.Decaps(CipherValue)), nothing wrapped. The first `xenc:EncryptedKey` that fits the key is used | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm`; `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` only with `allowCbcEncryption` (only the last padding octet is read, XML Encryption §5.2, so ISO 10126 padding as Apache Santuario sends is accepted) | `rsa-1_5`, a key method that does not fit the key, an EC key off P-256/384/521, an HKDF KeyLength that is not the cipher's, an unknown PRF or digest, 3DES and any other content algorithm, AES-CBC unless allowed | `encryptionKey`/`encryptionCertificate`; `allowCbcEncryption` (default `false`); `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion |
| `saml:EncryptedID` in the assertion's Subject | as above | as above | as above | — |
| `saml:EncryptedAttribute` in an AttributeStatement | as above | as above | as above | — |

- **One error.** Every failure that depends on the ciphertext or the key (wrong key, bad tag, bad padding, a ciphertext or content key of the wrong length) is the one `SamlException` (`decryption`) `the encrypted content could not be decrypted`, so a CBC padding oracle has nothing to read; a refused algorithm, which the sender names in the clear, is named. AES-CBC has no integrity of its own and is decrypted before the assertion's signature can be checked; leave it off unless the identity provider can send nothing else.
- **Published encryption key.** `SamlMetadata` (the `metadata` command) publishes `certificate` as `KeyDescriptor use="signing"`, and the decryption key's certificate as `use="encryption"` when it is RSA or ML-KEM, listing exactly what is accepted: the AES-GCM ciphers, AES-CBC only when allowed, and the key's methods (`rsa-oaep` and `rsa-oaep-mgf1p`, or the `ml-kem-*` URI). iya-sts encrypts to an RSA or ML-KEM certificate it finds there, choosing the method by the key type. **An EC encryption key is not published**: iya-sts refuses SP metadata with an EC `use="encryption"` key (rcbj/iya-sts#2710); register its certificate as the SP's `samlEncryptionCertificate` in iya-sts instead, and iya-sts then encrypts with ECDH-ES.
- **An ML-KEM key.** `saml2-sp generate-keys --encryption ml-kem-768` writes an ML-KEM key and a certificate for it (issued by the signing key), where the configuration's `encryptionKey` and `encryptionCertificate` point. With OpenSSL 3.5 the same can be made by hand; an ML-KEM key cannot sign a request, so the signing key issues its certificate: `openssl genpkey -algorithm ML-KEM-768 -out enc.key`, `openssl pkey -in enc.key -pubout -out enc.pub`, then `openssl x509 -new -force_pubkey enc.pub -subj "/CN=sp encryption/O=saml2-sp" -key sp.key -days 1095 -extfile <(printf 'keyUsage=critical,keyEncipherment') -out enc.crt`.
- **Tests.** `XmlEncryptionTests` decrypts every iya-sts vector in `tests/IyaSec.Saml2Sp.Tests/outbound/xmlenc` (ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, EC P-256), requires another key or a changed octet to fail with the one error, round-trips every accepted key method and content cipher through an encryptor written apart from the library, and fails if an accepted algorithm has no passing test.
- No JWE is sent or accepted. TLS is .NET's (`HttpSend`, TLS 1.2 or 1.3).

**Other cryptography:** request and `ArtifactResolve` IDs are `_` + 20 bytes from `RandomNumberGenerator` (`Ids.New`); the artifact's SourceID is checked as the SHA-1 of the identity provider's entityID (SAML Bindings §3.6.4, an identifier); assertion ids are remembered until they expire (`Replay`, no hashing).

## Shared Signals

```csharp
var receiver = SignalsReceiver.Create(new ReceiverOptions
{
    Transmitter = "https://idp.example",
    OnEndSessions = (ids, ev) => null,
});
receiver.Track(localId, login, null);
receiver.Start();
receiver.Stop();
```

The receiver discovers the transmitter, keeps one poll stream (`urn:ietf:rfc:8936`), and verifies each Security Event Token against the published JWKS. `Stop` waits until a poll already running has finished. By default a session ends on `session-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, and `sessions-revoked`.

## Thread safety

Build **one `ServiceProvider` and one `SignalsReceiver` per process** and share them across every request thread. Each user's state (the pending request ids, the login) belongs in that user's own session, never in a shared field.

| Object | Shared across threads? | |
|---|---|---|
| `ServiceProvider` | Yes | `Login`, `Acs`, `AcsAsync`, `Metadata`, `RefreshMetadata` and `Decide` may run at once. An assertion is accepted once, whichever thread presents it. |
| `IReplayCache` / `MemoryReplayCache` | Yes | `MemoryReplayCache` is per process. Several processes behind a load balancer pass their own `IReplayCache` over a shared store to `ServiceProvider.Create` or `FromFile`; its `CheckAndRecord` must be one atomic insert-if-absent. |
| `MemorySessionIndex` | Yes | Every member takes one lock. |
| `SignalsReceiver` | Yes | `Track`, `Untrack`, `On`, `PollOnce`, `Start` and `Stop` may run at once. Concurrent `Start` calls start one poll; a `Stop` during `Start` wins. |
| The back channel | Yes | One `HttpClient` per trust setting, reused for every call, its connections recycled every two minutes. `Acs` (artifact binding) and `RefreshMetadata` block the calling thread for the exchange; `AcsAsync` and `RefreshMetadataAsync` do not. |
| `SamlLogin`, `LoginRequest` | No | Values for one sign-in. |

## Tests

```bash
docker build --target test .
```

The suite runs in a container. The image packs `IyaSec.IyaPep` from the commit `iya-pep.commit` names into `/nupkg`. It then runs the .NET suite with the PEP (`-p:IyaPep=true`), where the PEP tests do not skip, and again without it, where a `pep` section must be refused. Last come the install script's Python tests (`scripts/test_*.py`).

Signatures and decryption are real (`System.Security.Cryptography.Xml` exclusive canonicalization, RSA, and AES-GCM). The stub identity provider is in the test project. Keys are generated in the test. The suite also covers the install script writing the whole trust chain where `idpCa` points and the library taking that file as its trust store, a forged leaf sent with the real CA certificates, the host-name check, and the generated password going to a `0600` file. No live iya-sts: that is `scripts/live_iya_sts.py`, below.

## The iya-sts TLS trust chain (`idpCa`)

`idpCa` names the file that holds the iya-sts TLS listener CA trust chain; the demo's is `generated/idp-ca.pem` (relative to `demo/`). `scripts/configure_iya_sts.py`, the install script, writes it on every run: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS issuing CA, intermediate, root), or the chain the TLS handshake presents when that path is missing. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. `python3 scripts/trust_chain.py --config demo/saml.json --idp https://host:port` refreshes the file by itself.

The demo image carries the file from build time: the Dockerfile copies `demo/` after the build, and `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated` (no keys, no metadata, no password). A build before the install script has run (a fresh clone, CI's `--target test`) copies nothing from `demo/generated` and still succeeds. Run the install script, then build the demo image; after running it against a different iya-sts, rebuild.

## Live sign-in

`python3 scripts/live_iya_sts.py` is the live half, on the host's standard-library Python and Docker. It starts a fresh iya-sts (main, memory mode, no persistence, no clustering) unless `IYA_STS_URL` is already set; `IYA_STS_IMAGE` starts one from an image you already have. It follows the install order: it copies the checkout to a scratch build context, points that copy's `demo/saml.json` at this iya-sts and demo port (leaving `idpCa` as written), builds the demo image, runs the install script inside it (which writes the key pair, the IdP metadata and the trust chain where `idpCa` names it), builds the image again so it carries that chain, and runs it with only the key pair and the IdP metadata mounted. The .NET SDK never runs on the host. The script signs in through `/authn-api`, emits credential-change, then session-revoked, and requires `GET /live-status` to show both. That JSON is `signedIn`, `subject`, `receiver`, and `events` of `type` (the full CAEP URI) and `jti`. It has no tokens or assertions. session-revoked leaves `signedIn` false. The last thing it prints is JSON with `"ok": true`.

```sh
python3 scripts/live_iya_sts.py
IYA_STS_IMAGE=iya-sts-live:main LIVE_STS_PORT=18526 LIVE_DEMO_PORT=18626 python3 scripts/live_iya_sts.py
```

The defaults are 18526 for iya-sts and 18626 for the demo. Do not bind host ports 3000, 8081, or 18481 to 18495. The containers are `iya-sts-live-saml2-sp-csharp` and `saml2-sp-csharp-live-demo`, and the script removes both. Secrets reach `docker run` as `-e NAME`, never on the command line. A second run against an already-registered service provider needs a fresh iya-sts. The demo mounts `ssf-client.key` and `ssf-client.crt` when the install script wrote them. `python3 scripts/live_iya_sts.py --pep` also checks `GET /attribute-protected` and `GET /orders/42` in central mode and then in local mode. `python3 scripts/live_authzen.py` (ports 18518 and 18618) and `python3 scripts/live_ui.py` (ports 18519 and 18619) are the AuthZEN table and the browser pass.

iya-sts main may set the assertion SessionIndex to the assertion id. The CAEP session-revoked subject names the sign-on session, so the index finds nobody. The demo then ends its one session from the event handler (`Remember` in `demo/IyaSec.Saml2Sp.Demo/Program.cs`). That is demo code.

[`.github/workflows/nightly.yml`](.github/workflows/nightly.yml) runs `docker build --target test .` and then the live script at 07:42 UTC (`42 7 * * *`), and on `workflow_dispatch`. Push and pull-request CI stays in `tests.yml`.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`docker compose up --build`. `GET /healthz` is `200` with body `ok` and does not dial an identity provider. `GET /live-status` is described under Live sign-in. Pages: sign-in, `/login` (redirect or POST form), `/saml/acs`, and logout. Loopback entityID and assertion-consumer URLs follow `PORT` (default 3000). Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `demo/saml.json` uses `file:` placeholders and omits `signals`. Do not commit `demo/generated/`.

`scripts/configure_iya_sts.py` is standard-library Python. It calls this library's `saml2-sp` command for keys, metadata, and the identity-provider summary, so run it in the demo image, where that command, `python3` and `openssl` are installed:

```sh
docker compose build
docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp -e ADMIN_API_CLIENT_SECRET \
  -v "$PWD/demo:/app/demo" saml2-sp-csharp-demo \
  python3 scripts/configure_iya_sts.py --idp https://localhost:8081
docker compose build
```

The second build bakes the trust chain into the image. The container `PORT` wins over the shell `PORT`. A generated test-user password is never printed: it is written to `demo/generated/<user>.password` (mode `0600`) and only that path is shown.
