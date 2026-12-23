# Changelog

## 1.0.0 (unreleased)

First release: SAML 2.0 Single Sign-On and Single Logout for Lucee (`InitSAMLAuthRequest`, `ProcessSAMLResponse`, `InitSAMLLogoutRequest`, `ProcessSAMLLogoutRequest`, `SendSAMLLogoutResponse`, `GenerateSAMLSPMetadata`, ...), IdP and SP configuration in the Lucee Administrator or `this.security.samlsettings`.

- login responses are checked as strictly as logout messages: signatures and digests with SHA-1 (or DSA) are rejected, only RSA with SHA-256/384/512 is accepted. Before, a login response signed with SHA-1 was accepted on Java versions whose XML signature policy still allows SHA-1 (Java 11).
- the SP setting `requestStore` now works for clusters: `cache` keeps pending requests and used message IDs in the default object cache of the application (or of the server), `redis` in the cache the sessions are stored in. `default` keeps them in memory of the server, as before.
- rejected login responses, logout responses and logout requests are logged to the `application` log (source `saml`) with IdP, SP, client address and reason; a login the IdP declined is logged at INFO.
- SAML messages in a URL (HTTP-Redirect binding) are decoded correctly when a '+' in the base64 was not URL encoded; before, such a message was rejected at random. Base64 decoding is now strict: line breaks are allowed, any other character that is not base64 is rejected.
- the Administrator pages for IdPs and SPs work on Lucee builds without the ESAPI extension (for example the light builds): they use the built-in `htmlEditFormat()` and `jsStringFormat()` instead of the `encodeFor...()` functions.
- tests for encrypted assertions (AES-GCM and AES-CBC, RSA-OAEP), SHA-1 rejection on login and the `cache` request store.
- Maven build like the other Lucee extensions: `source/java` is a Maven module compiled against `org.lucee:lucee` (provided), no hand-downloaded Lucee jar; CI-friendly `${revision}` version; GitHub Actions build, test (Lucee 7.0 and 7.1) and release workflow; the extension manifest declares `groupId`/`artifactId` (`org.lucee:saml-extension`).
- requires Lucee 7.0.0.202 or newer; Lucee 6.2 is not supported.
