component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	variables.PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
	variables.RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig##rsa-sha1";

	function beforeAll() {
		// server level configurations (Administrator), resolved like the Application.cfc ones
		variables.api = new org.lucee.extension.saml.SAMLAdmin( request.SERVERADMINPASSWORD );
		cleanup();
		var cert = fileRead( getDirectoryFromPath( getCurrentTemplatePath() ) & "SAMLSettings/idp-test.pem" );
		api.addIdpMetadata( alias: "lpsrvidp", entityid: "https://idp.srv/realm", ssourl: "https://idp.srv/sso", slourl: "https://idp.srv/slo", signcertificate: cert );
		api.addSpMetadata( alias: "lpsrvsp", entityid: "lp-srv-sp", acsurl: "http://localhost:8888/__lpsrv/acs.cfm", slourl: "http://localhost:8888/__lpsrv/slo.cfm" );
	}

	function afterAll() {
		cleanup();
	}

	private function cleanup() {
		try { api.deleteIdpMetadata( "lpsrvidp" ); } catch ( any e ) {}
		try { api.deleteSpMetadata( "lpsrvsp" ); } catch ( any e ) {}
	}

	function run( testResults, testBox ) {

		describe( "ProcessSAMLLogoutRequest", function() {

			// ---- valid requests ------------------------------------------------------------------

			it( "accepts a signed LogoutRequest sent with the HTTP-POST binding", function() {
				var r = ok( post() );
				expect( r.NAMEID ).toBe( "frank" );
				expect( r.NAMEIDFORMAT ).toBe( PERSISTENT );
				expect( r.NAMEIDQUALIFIER ).toBe( "" );
				expect( r.NAMEIDSPQUALIFIER ).toBe( "" );
				expect( r.SESSIONINDEX ).toBe( "sess-frank" );
				expect( r.SESSIONINDEXES ).toBe( [ "sess-frank" ] );
				expect( r.RELAYSTATE ).toBe( "" );
				expect( r.CURRENTSESSION ).toBeFalse();
			});

			it( "accepts a signed LogoutRequest sent with the HTTP-Redirect binding, including RelayState", function() {
				var r = ok( redirect( { relayState: "/home.cfm?from=idp" } ) );
				expect( r.NAMEID ).toBe( "frank" );
				expect( r.SESSIONINDEX ).toBe( "sess-frank" );
				expect( r.RELAYSTATE ).toBe( "/home.cfm?from=idp" );
			});

			it( "returns the RelayState of the HTTP-POST binding", function() {
				var r = ok( post( {}, { RelayState: "/after-logout.cfm" } ) );
				expect( r.RELAYSTATE ).toBe( "/after-logout.cfm" );
			});

			it( "returns all NameID qualifiers", function() {
				var r = ok( post( { nameQualifier: "https://idp.lp/realm", spNameQualifier: "lp-sp-entity" } ) );
				expect( r.NAMEIDQUALIFIER ).toBe( "https://idp.lp/realm" );
				expect( r.NAMEIDSPQUALIFIER ).toBe( "lp-sp-entity" );
			});

			it( "accepts a NameID without optional attributes", function() {
				var r = ok( post( { nameIdFormat: "" } ) );
				expect( r.NAMEID ).toBe( "frank" );
				expect( r.NAMEIDFORMAT ).toBe( "" );
				expect( r.NAMEIDQUALIFIER ).toBe( "" );
			});

			it( "keeps all SessionIndex values (SESSIONINDEX is the first)", function() {
				var r = ok( redirect( { sessionIndexes: [ "s-1", "s-2", "s-3" ] } ) );
				expect( r.SESSIONINDEX ).toBe( "s-1" );
				expect( r.SESSIONINDEXES ).toBe( [ "s-1", "s-2", "s-3" ] );
			});

			it( "accepts a LogoutRequest without SessionIndex", function() {
				var r = ok( post( { sessionIndexes: [] } ) );
				expect( r.SESSIONINDEX ).toBe( "" );
				expect( r.SESSIONINDEXES ).toBe( [] );
			});

			it( "does not depend on the namespace prefix", function() {
				expect( ok( post( { prefix: "lo" } ) ).NAMEID ).toBe( "frank" );
			});

			it( "resolves configuration names case insensitively and accepts named arguments", function() {
				expect( ok( post( {}, {}, "", "LP-IDP", "Lp-Sp" ) ).NAMEID ).toBe( "frank" );
				expect( ok( post( {}, {}, "named" ) ).NAMEID ).toBe( "frank" );
			});

			it( "uses server level configurations (Administrator)", function() {
				var b = build( { issuer: "https://idp.srv/realm", destination: "http://localhost:8888/__lpsrv/slo.cfm" } );
				expect( ok( call( form: { SAMLRequest: b.post }, idp: "LPSRVIDP", sp: "lpsrvsp" ) ).NAMEID ).toBe( "frank" );
			});

			it( "works together with IsSAMLLogoutRequest", function() {
				var res = post( {}, {}, "detect" );
				expect( listFirst( res, "|" ) ).toBe( "DETECTED:true" );
				expect( listRest( res, "|" ) ).toMatch( "^OK:" );
			});

			it( "keeps the validated request for the LogoutResponse (request scope)", function() {
				// RelayState with a character _internalRequest encodes, otherwise the sent query differs from the signed one
				var b = build( { sign: "redirect", relayState: "/rs?x=1", sessionIndexes: [ "a", "b" ] } );
				var res = call( url: redirectUrl( b ), case: "context" );
				expect( res ).toInclude( "|CONTEXT:{" );
				var ctx = deserializeJSON( listLast( res, "|" ).replace( "CONTEXT:", "" ) );
				expect( ctx.requestId ).toBe( b.id ); // InResponseTo, not the SessionIndex
				expect( ctx.idp ).toBe( "lp-idp" );
				expect( ctx.sp ).toBe( "lp-sp" );
				expect( ctx.nameId ).toBe( "frank" );
				expect( ctx.sessionIndexes ).toBe( "a;b" );
				expect( ctx.relayState ).toBe( "/rs?x=1" );
				expect( ctx.binding ).toBe( "REDIRECT" );
				expect( ctx.expiresInSeconds ).toBeBetween( 500, 540 );
			});

			it( "keeps no request context when validation fails", function() {
				expect( post( { sign: "none" }, {}, "context" ) ).toInclude( "CONTEXT:NONE" );
			});

			// ---- sessions ------------------------------------------------------------------------

			it( "reports CURRENTSESSION for the login of the current session and changes no session", function() {
				var res = post( {}, {}, "session", "lp-idp", "lp-sp", { login: "frank", si: "sess-frank" } );
				expect( deserializeJSON( mid( listFirst( res, "|" ), 4 ) ).CURRENTSESSION ).toBeTrue();
				expect( res ).toInclude( "|SAMLLOGIN:frank|APPUSER:frank" );
			});

			it( "does not touch the session of another user", function() {
				var res = post( {}, {}, "session", "lp-idp", "lp-sp", { login: "grace", si: "sess-grace" } );
				expect( deserializeJSON( mid( listFirst( res, "|" ), 4 ) ).CURRENTSESSION ).toBeFalse();
				expect( res ).toInclude( "|SAMLLOGIN:grace|APPUSER:grace" );
				// same user, other session
				res = post( {}, {}, "session", "lp-idp", "lp-sp", { login: "frank", si: "sess-other" } );
				expect( deserializeJSON( mid( listFirst( res, "|" ), 4 ) ).CURRENTSESSION ).toBeFalse();
			});

			it( "matches the login when the request names it among several SessionIndex values or names none", function() {
				var res = post( { sessionIndexes: [ "sess-a", "sess-frank", "sess-b" ] }, {}, "session", "lp-idp", "lp-sp", { login: "frank", si: "sess-frank" } );
				expect( deserializeJSON( mid( listFirst( res, "|" ), 4 ) ).CURRENTSESSION ).toBeTrue();
				res = post( { sessionIndexes: [] }, {}, "session", "lp-idp", "lp-sp", { login: "frank", si: "sess-frank" } );
				expect( deserializeJSON( mid( listFirst( res, "|" ), 4 ) ).CURRENTSESSION ).toBeTrue( "no SessionIndex means all sessions of the user" );
			});

			it( "does not match the same NameID value in another NameID format", function() {
				var res = post( {}, {}, "session", "lp-idp", "lp-sp", { login: "frank", si: "sess-frank", fmt: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" } );
				expect( deserializeJSON( mid( listFirst( res, "|" ), 4 ) ).CURRENTSESSION ).toBeFalse();
				// unspecified or missing formats match any format
				res = post( {}, {}, "session", "lp-idp", "lp-sp", { login: "frank", si: "sess-frank", fmt: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" } );
				expect( deserializeJSON( mid( listFirst( res, "|" ), 4 ) ).CURRENTSESSION ).toBeTrue();
				res = post( {}, {}, "session", "lp-idp", "lp-sp", { login: "frank", si: "sess-frank", fmt: "" } );
				expect( deserializeJSON( mid( listFirst( res, "|" ), 4 ) ).CURRENTSESSION ).toBeTrue();
			});

			it( "reports CURRENTSESSION false when the request arrives in a session without the login (e.g. the browser did not send the session cookie)", function() {
				// every _internalRequest without cookies gets a new session, like a cross-site POST with SameSite=Lax cookies
				var r = ok( post() );
				expect( r.CURRENTSESSION ).toBeFalse();
				expect( r.NAMEID ).toBe( "frank" );
			});

			it( "does not change the session when the request is rejected", function() {
				var res = post( { sign: "none" }, {}, "session", "lp-idp", "lp-sp", { login: "frank", si: "sess-frank" } );
				expect( res ).toMatch( "^ERROR: " );
				expect( res ).toInclude( "|SAMLLOGIN:frank|APPUSER:frank" );
			});

			// ---- replay --------------------------------------------------------------------------

			it( "rejects a replayed LogoutRequest", function() {
				var b = build();
				ok( call( form: { SAMLRequest: b.post } ) );
				expect( call( form: { SAMLRequest: b.post } ) ).toInclude( "was already processed" );
				// redirect binding
				var r = build( { sign: "redirect" } );
				ok( call( url: redirectUrl( r ) ) );
				expect( call( url: redirectUrl( r ) ) ).toInclude( "was already processed" );
			});

			it( "rejects the same LogoutRequest twice in one request", function() {
				var res = post( {}, {}, "twice" );
				expect( listFirst( res, "|" ) ).toBe( "OK:" );
				expect( listRest( res, "|" ) ).toInclude( "was already processed" );
			});

			it( "does not register rejected requests for replay protection", function() {
				var id = "_lqfixed" & replace( createUUID(), "-", "", "all" );
				expect( post( { id: id, sign: "none" } ) ).toInclude( "is not signed" );
				expect( ok( post( { id: id } ) ).NAMEID ).toBe( "frank" );
			});

			it( "registers concurrent duplicates only once", function() {
				expect( call( case: "concurrent" ) ).toBe( "WINS:1" );
			});

			// ---- configuration and arguments ------------------------------------------------------

			it( "requires a SAMLRequest", function() {
				expect( call() ).toInclude( "there is no [SAMLRequest] in the request" );
				expect( call() ).toInclude( "Single Logout URL" );
			});

			it( "rejects unknown IdP or SP names", function() {
				expect( post( {}, {}, "", "no-such-idp" ) ).toMatch( "^ERROR: .*no-such-idp" );
				expect( post( {}, {}, "", "lp-idp", "no-such-sp" ) ).toMatch( "^ERROR: .*no-such-sp" );
			});

			it( "requires both arguments", function() {
				expect( call( case: "arity" ) ).toMatch( "^ERROR: " );
			});

			it( "requires a signing certificate of the IdP and an SLO URL of the SP", function() {
				expect( post( {}, {}, "", "lp-idp-nocert" ) ).toInclude( "has no signing certificate" );
				expect( post( {}, {}, "", "lp-idp", "lp-sp-noslo" ) ).toInclude( "has no Single Logout URL" );
			});

			// ---- wrong message -------------------------------------------------------------------

			it( "rejects other SAML messages", function() {
				expect( post( { root: "AuthnRequest" } ) ).toInclude( "expected a samlp:LogoutRequest" );
				expect( post( { root: "LogoutResponse" } ) ).toInclude( "expected a samlp:LogoutRequest" );
				expect( post( { ns: "urn:oasis:names:tc:SAML:1.0:protocol" } ) ).toInclude( "expected a samlp:LogoutRequest" );
				// a LogoutRequest in the wrong parameter
				expect( call( form: { SAMLResponse: build().post } ) ).toInclude( "there is no [SAMLRequest]" );
			});

			it( "rejects undecodable data and malformed XML", function() {
				expect( call( form: { SAMLRequest: "***not base64***" } ) ).toInclude( "is not valid base64" );
				expect( call( url: { SAMLRequest: toBase64( "not deflated", "utf-8" ) } ) ).toInclude( "base64/DEFLATE" );
				expect( call( form: { SAMLRequest: toBase64( "<samlp:LogoutRequest", "utf-8" ) } ) ).toInclude( "not well-formed XML" );
			});

			it( "rejects requests without ID or with another SAML version", function() {
				expect( post( { noId: "1", sign: "none" } ) ).toInclude( "has no ID" );
				expect( post( { version: "1.1" } ) ).toInclude( "unsupported SAML version" );
			});

			it( "requires exactly one plain NameID", function() {
				expect( post( { nameId: "" } ) ).toInclude( "has no NameID" );
				expect( post( { subjectXml: '<saml:EncryptedID><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc##"/></saml:EncryptedID>' } ) )
					.toInclude( "encrypted identifiers (EncryptedID) are not supported" );
				expect( post( { subjectXml: '<saml:BaseID NameQualifier="x"/>' } ) ).toInclude( "BaseID" );
				expect( post( { subjectXml: '<saml:NameID>a</saml:NameID><saml:NameID>b</saml:NameID>' } ) ).toInclude( "more than one NameID" );
			});

			// ---- signature -----------------------------------------------------------------------

			it( "requires a signature", function() {
				expect( post( { sign: "none" } ) ).toInclude( "is not signed by the IdP" );
				expect( redirect( { sign: "unsigned" } ) ).toInclude( "is not signed" );
			});

			it( "rejects messages changed after signing", function() {
				var b = build();
				expect( call( form: { SAMLRequest: toBase64( replace( b.xml, ">frank<", ">admin<" ), "utf-8" ) } ) ).toInclude( "is not valid for the certificate of the IdP" );
				// HTTP-Redirect: RelayState is covered by the signature
				var r = build( { sign: "redirect", relayState: "/a?x=1" } );
				var u = redirectUrl( r );
				u[ "RelayState" ] = "/evil?x=1";
				expect( call( url: u ) ).toInclude( "is not valid for the certificate of the IdP" );
			});

			it( "rejects signatures of untrusted keys, even with the certificate in the message", function() {
				var b = build( { key: "lp-untrusted" } );
				expect( b.xml ).toInclude( "X509Certificate" );
				expect( call( form: { SAMLRequest: b.post } ) ).toInclude( "is not valid for the certificate of the IdP" );
				expect( redirect( { key: "lp-untrusted" } ) ).toInclude( "is not valid for the certificate of the IdP" );
			});

			it( "rejects insecure signature algorithms", function() {
				expect( redirect( { sigAlg: RSA_SHA1, jca: "SHA1withRSA" } ) ).toInclude( "is not supported" );
			});

			it( "rejects XML signature wrapping", function() {
				var b = build();
				var sig = reMatch( "<ds:Signature[\s\S]*</ds:Signature>", b.xml )[ 1 ];
				var head = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0" IssueInstant="#now_()#" Destination="http://localhost:8888/__lp/slo.cfm"';
				// the signature moved to a forged request, the signed original hidden inside
				var forged = '<samlp:LogoutRequest #head# ID="_forged"><saml:Issuer>https://idp.lp/realm</saml:Issuer>' & sig
					& '<saml:NameID>admin</saml:NameID><samlp:Extensions>' & b.xml & '</samlp:Extensions></samlp:LogoutRequest>';
				expect( call( form: { SAMLRequest: toBase64( forged, "utf-8" ) } ) ).toInclude( "does not reference the element itself" );
				// forged request with the ID of the signed one
				var dup = '<samlp:LogoutRequest #head# ID="#b.id#"><saml:Issuer>https://idp.lp/realm</saml:Issuer>'
					& '<saml:NameID>admin</saml:NameID><samlp:Extensions>' & b.xml & '</samlp:Extensions></samlp:LogoutRequest>';
				expect( call( form: { SAMLRequest: toBase64( dup, "utf-8" ) } ) ).toInclude( "duplicate ID" );
			});

			// ---- issuer, destination, time -------------------------------------------------------

			it( "checks the issuer", function() {
				expect( post( { issuer: "https://evil.example" } ) ).toInclude( "was issued by [https://evil.example]" );
				expect( post( { issuer: "" } ) ).toInclude( "has no Issuer" );
			});

			it( "checks the destination", function() {
				expect( post( { destination: "http://localhost:8888/other/slo.cfm" } ) ).toInclude( "is addressed to [http://localhost:8888/other/slo.cfm]" );
				expect( redirect( { destination: "" } ) ).toInclude( "has no Destination" );
			});

			it( "checks IssueInstant and NotOnOrAfter", function() {
				expect( post( { ageMinutes: 10 } ) ).toInclude( "has expired (IssueInstant" );
				expect( post( { ageMinutes: -10 } ) ).toInclude( "was issued in the future" );
				expect( post( { issueInstantRaw: "yesterday" } ) ).toInclude( "invalid IssueInstant" );
				expect( post( { notOnOrAfterMinutes: -5 } ) ).toInclude( "has expired (NotOnOrAfter" );
				expect( ok( post( { notOnOrAfterMinutes: 5 } ) ).NAMEID ).toBe( "frank" );
			});

			// ---- request input -------------------------------------------------------------------

			it( "rejects duplicate or ambiguous parameters", function() {
				var a = build().post;
				expect( call( form: { SAMLRequest: a & "," & a } ) ).toInclude( "was sent more than once" );
				expect( call( form: { SAMLRequest: a }, url: { SAMLRequest: "x" } ) ).toInclude( "as form field and as URL parameter" );
				expect( call( form: { SAMLRequest: a, SAMLResponse: a } ) ).toInclude( "only one SAML message is allowed" );
			});

			it( "rejects XML with a DOCTYPE (XXE)", function() {
				var xxe = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>' & build( { nameId: "&e;", sign: "none" } ).xml;
				expect( call( form: { SAMLRequest: toBase64( xxe, "utf-8" ) } ) ).toInclude( "contains a DOCTYPE" );
			});

			it( "rejects oversized messages and decompression bombs", function() {
				var padding = "<!--" & repeatString( "x", 1200000 ) & "-->";
				var big = replace( build( { sign: "none" } ).xml, "</saml:Issuer>", "</saml:Issuer>" & padding );
				expect( call( form: { SAMLRequest: toBase64( big, "utf-8" ) } ) ).toInclude( "larger than" );
				var bomb = createObject( "java", "org.lucee.extension.saml.message.SAMLEncoding", "org.lucee.saml.extension" ).deflateBase64( big );
				expect( len( bomb ) ).toBeLT( 100000 );
				expect( call( url: { SAMLRequest: bomb } ) ).toInclude( "larger than" );
			});
		});
	}

	// ---- helpers ---------------------------------------------------------------------------------

	private string function now_() {
		return dateTimeFormat( dateConvert( "local2utc", now() ), "yyyy-mm-dd'T'HH:nn:ss'Z'" );
	}

	/** builds a LogoutRequest in the scene app (where the signing keys are configured) */
	private struct function build( struct opts = {} ) {
		var res = _internalRequest( template: scene(), url: { case: "build" }, form: { opts: serializeJSON( arguments.opts ) } );
		return deserializeJSON( trim( res.filecontent ) );
	}

	/** builds a message signed for HTTP-POST and processes it */
	private string function post( struct opts = {}, struct form = {}, string case = "", string idp = "lp-idp", string sp = "lp-sp", struct url = {} ) {
		var f = duplicate( arguments.form );
		f.SAMLRequest = build( arguments.opts ).post;
		return call( form: f, url: arguments.url, case: arguments.case, idp: arguments.idp, sp: arguments.sp );
	}

	/** builds a message signed for HTTP-Redirect (opts.sign "unsigned" leaves the signature out) and processes it */
	private string function redirect( struct opts = {} ) {
		if ( !structKeyExists( arguments.opts, "sign" ) ) arguments.opts.sign = "redirect";
		return call( url: redirectUrl( build( arguments.opts ) ) );
	}

	/**
	 * the Redirect parameters URL encoded as they were signed. _internalRequest sends a value as it is when it
	 * has only "safe" characters (which can include '+' and '/'), so a raw base64 value would not match the
	 * signed query string; an encoded value (only %XX and safe characters) is sent unchanged.
	 */
	private struct function redirectUrl( required struct built ) {
		var enc = createObject( "java", "java.net.URLEncoder" );
		var u = structNew( "ordered" );
		for ( var k in [ "SAMLRequest", "RelayState", "SigAlg", "Signature" ] ) {
			if ( structKeyExists( arguments.built.redirect, k ) ) u[ k ] = enc.encode( arguments.built.redirect[ k ], "UTF-8" );
		}
		return u;
	}

	private string function call( struct form = {}, struct url = {}, string case = "", string idp = "lp-idp", string sp = "lp-sp" ) {
		var u = duplicate( arguments.url );
		u[ "cfg_idp" ] = arguments.idp;
		u[ "cfg_sp" ] = arguments.sp;
		if ( len( arguments.case ) ) u[ "case" ] = arguments.case;
		var res = _internalRequest( template: scene(), form: arguments.form, url: u );
		return trim( res.filecontent );
	}

	/** the struct of a successful call, fails the test with the error otherwise */
	private struct function ok( required string res ) {
		if ( left( arguments.res, 3 ) != "OK:" ) fail( arguments.res );
		return deserializeJSON( mid( arguments.res, 4 ) );
	}

	private string function scene() {
		return getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLLogoutRequestProcess/index.cfm";
	}
}
