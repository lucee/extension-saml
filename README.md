# Lucee SAML Extension

SAML 2.0 Single Sign-On and Single Logout for Lucee.

## Requirements

- Lucee 7.0.0.202 or newer (tested on the latest 7.0 and 7.1). Lucee 6 is not supported.
- To build: Java 11 or newer, Maven 3

## 1. Build

```
mvn clean package
```

This creates `target/saml-extension-<version>.lex`. The Java code in `source/java` is a Maven module that
compiles against `org.lucee:lucee` (a `provided` dependency, downloaded from Maven Central); nothing has
to be downloaded by hand.

The version is `${revision}`: local and pull request builds use `1.0.0.0-SNAPSHOT` (`extension.version.base`,
`.build` and `.qualifier` in `pom.xml`). GitHub Actions ([.github/workflows/main.yml](.github/workflows/main.yml))
builds and tests every push and pull request; a push to `main`, or a manual run with *deploy* ticked, publishes
the next build number (`-Drevision=1.0.0.N[-qualifier]`). For a release candidate or final release, pick the
qualifier in a manual run or change `extension.version.qualifier`.

## 2. Install

Use one of these:

- Copy the `.lex` file to `{lucee-server}/deploy/`. Lucee installs it within a minute.
- Or, in the Lucee Administrator, go to **Extensions > Applications** and upload the `.lex` file.

## 3. Configure

Define an IdP (your login server, e.g. Keycloak, Entra ID, Okta) and an SP (your application).

**Option A: Lucee Administrator**

Go to **Security > IDP Configuration** and **Security > SP Configuration**. To register your
application with the IdP, download the SP metadata from the SP Configuration page.

**Option B: Application.cfc**

```cfml
component {
	this.name = "myapp";
	this.sessionManagement = true;

	this.security.samlsettings = {
		idp: [{
			name: "myidp",
			entityID: "https://idp.example.com/metadata",
			ssoURL: "https://idp.example.com/sso",
			sloURL: "https://idp.example.com/slo",
			signcertificate: expandPath( "./idp.pem" )
		}],
		sp: [{
			name: "mysp",
			entityId: "https://app.example.com/sp",
			acsURL: "https://app.example.com/acs.cfm",
			sloURL: "https://app.example.com/slo.cfm"
		}]
	};
}
```

**Clusters: request store**

`InitSAMLAuthRequest` and `InitSAMLLogoutRequest` remember each request until the IdP answers (InResponseTo,
replay protection). By default this is memory of the server that sent the request. When several servers
share the load, the answer can reach another server; set `requestStore` of the SP (Administrator: *Request
Store*) so all of them share the requests:

| `requestStore` | Where requests and used message IDs are kept |
|---|---|
| `default` | memory of this server |
| `cache` | the default object cache of the application (`this.cache.object`), otherwise the server's default object cache |
| `redis` | the cache the sessions are stored in (`this.sessionStorage`), normally a Redis cache |

With `cache` or `redis`, a login answering a request is used up atomically on every node (the cache's
`remove` decides which node gets it). The IDs of received messages without a request (IdP initiated
logins, logout requests of the IdP) are remembered with a check followed by a write, because Lucee's cache
API has no atomic "add if absent". A replay to the *same* node is always rejected; the same message sent to
two *different* nodes within the same few milliseconds can be accepted by both.

**Logging**

Rejected messages (invalid signature, wrong issuer, replay, undecodable, ...) are written to the
`application` log with the source `saml`, the IdP/SP names, the client address and the reason. A login the
IdP declined (status other than Success) is logged at INFO.

## 4. Use

**login.cfm**: sends the user to the IdP.

```cfml
InitSAMLAuthRequest({ idp: { name: "myidp" }, sp: { name: "mysp" } });
```

**acs.cfm**: the IdP posts the login result here.

```cfml
result = ProcessSAMLResponse( "myidp", "mysp" );
if ( result.AUTHENTICATED ) {
	sessionRotate();
	session.user = result.NAMEID;
	location( len( result.RELAYSTATE ) ? result.RELAYSTATE : "/", false );
}
```

`RELAYSTATE` is the `relayState` passed to `InitSAMLAuthRequest`, never the value in the response (a
different RelayState in the response is rejected). For a login started at the IdP (`idpInitiatedSSO`) there
is no request: `RELAYSTATE` is the value of the response only if it is a relative URL, otherwise empty.

If the IdP declines the login (status other than Success), `AUTHENTICATED` is false; `STATUSCODE` and
`STATUSMESSAGE` are only filled when the response is signed.

**Encrypted assertions** are decrypted with the key of the SP keystore (`signKeystorePath`), published as
encryption key in the SP metadata. Supported: RSA-OAEP key transport and AES-GCM; AES-CBC only when the IdP
also signs the response (document), since CBC does not protect the ciphertext. RSA PKCS#1 v1.5 is not
supported.

**logout.cfm**: logs the user out at the IdP.

```cfml
structDelete( session, "user" );
InitSAMLLogoutRequest({ idp: { name: "myidp" }, sp: { name: "mysp" } });
```

**slo.cfm**: handles logout messages from the IdP.

```cfml
if ( IsSAMLLogoutRequest() ) {
	req = ProcessSAMLLogoutRequest( "myidp", "mysp" );
	structDelete( session, "user" );
	SendSAMLLogoutResponse( req.SESSIONINDEX, "myidp", "mysp" );
}
else if ( IsSAMLLogoutResponse() ) {
	ProcessSAMLResponse( "myidp", "mysp" );
}
```

## 5. Run the tests

GitHub Actions runs them on Lucee 7.0 and 7.1 (`testLabels=saml`). To run them locally:

The tests run with [script-runner](https://github.com/lucee/script-runner) and the Lucee test suite.
You need a checkout of [lucee/Lucee](https://github.com/lucee/Lucee) and of script-runner.

```
mvn clean package
export testLabels=saml
export testAdditional=/path/to/extension-saml/tests
ant -buildfile /path/to/script-runner/build.xml \
    -DluceeVersionQuery=7.0/stable/light \
    -Dwebroot=/path/to/lucee/test \
    -Dexecute=/bootstrap-tests.cfm \
    -DextensionDir=/path/to/extension-saml/target
```

## License

Copyright (C) 2026 MitrahSoft

This library is free software; you can redistribute it and/or modify it under the terms of the
GNU Lesser General Public License as published by the Free Software Foundation; either version 2.1
of the License, or (at your option) any later version. See [License.txt](License.txt).

## Trademarks

SAML and Security Assertion Markup Language are trademarks of OASIS, the open standards consortium
where the SAML specification is owned and developed. Adobe and ColdFusion are trademarks of Adobe Inc.

This project is independent. It is not affiliated with, endorsed by, or supported by Adobe or OASIS.
Compatibility with Adobe ColdFusion is based only on Adobe's public documentation.
