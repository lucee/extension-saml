component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	variables.SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
	variables.RESPONDER = "urn:oasis:names:tc:SAML:2.0:status:Responder";
	variables.PARTIAL = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout";
	variables.RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig##rsa-sha1";

	function run( testResults, testBox ) {

		describe( "ProcessSAMLResponse with a LogoutResponse (SP initiated logout)", function() {

			// ---- valid responses -----------------------------------------------------------------

			it( "accepts a signed LogoutResponse (HTTP-POST) and returns SUCCESSFULLOGOUT", function() {
				var req = pending( rs: "/goodbye.cfm" );
				var r = ok( post( { inResponseTo: req } ) );
				expect( r.SUCCESSFULLOGOUT ).toBeTrue();
				expect( r.AUTHENTICATED ).toBeFalse();
				expect( r.STATUSCODE ).toBe( SUCCESS );
				expect( r.STATUSCODES ).toBe( [ SUCCESS ] );
				expect( r.INRESPONSETO ).toBe( req );
				expect( r.ISSUER ).toBe( "https://idp.lrp/realm" );
				expect( r.RELAYSTATE ).toBe( "/goodbye.cfm" );
			});

			it( "accepts a signed LogoutResponse (HTTP-Redirect) with the RelayState of the request", function() {
				var req = pending( rs: "/bye?x=1" );
				var r = ok( redirect( { inResponseTo: req, relayState: "/bye?x=1" } ) );
				expect( r.SUCCESSFULLOGOUT ).toBeTrue();
				expect( r.RELAYSTATE ).toBe( "/bye?x=1" );
			});

			it( "is detected by IsSAMLLogoutResponse (unchanged) and then validated", function() {
				var req = pending();
				var res = post( { inResponseTo: req }, {}, "detect" );
				expect( res ).toMatch( "^DETECTED:true\|OK:" );
			});

			it( "returns the RelayState of the request when the IdP does not return one", function() {
				var req = pending( rs: "/home.cfm" );
				expect( ok( post( { inResponseTo: req } ) ).RELAYSTATE ).toBe( "/home.cfm" );
			});

			// ---- status ----------------------------------------------------------------------------

			it( "returns SUCCESSFULLOGOUT=false with the status when the IdP could not log out", function() {
				var r = ok( post( { inResponseTo: pending(), status: RESPONDER, statusMessage: "session not found" } ) );
				expect( r.SUCCESSFULLOGOUT ).toBeFalse();
				expect( r.STATUSCODE ).toBe( RESPONDER );
				expect( r.STATUSMESSAGE ).toBe( "session not found" );
			});

			it( "returns SUCCESSFULLOGOUT=false for a partial logout (nested status)", function() {
				var r = ok( post( { inResponseTo: pending(), nestedStatus: PARTIAL } ) );
				expect( r.SUCCESSFULLOGOUT ).toBeFalse();
				expect( r.STATUSCODES ).toBe( [ SUCCESS, PARTIAL ] );
			});

			it( "rejects a response without a StatusCode", function() {
				expect( post( { inResponseTo: pending(), statusXml: "<samlp:Status/>" } ) ).toInclude( "has no StatusCode" );
			});

			// ---- signature -------------------------------------------------------------------------

			it( "rejects an unsigned response (POST and Redirect)", function() {
				expect( post( { inResponseTo: pending(), sign: "none" } ) ).toInclude( "the logout response is not signed by the IdP" );
				expect( redirect( { inResponseTo: pending(), sign: "unsigned" } ) ).toInclude( "is not signed" );
			});

			it( "rejects a response changed after signing", function() {
				var res = post( { inResponseTo: pending(), status: RESPONDER, tamperFrom: RESPONDER, tamperTo: SUCCESS } );
				expect( res ).toMatch( "^ERROR: " );
				expect( res ).notToInclude( "OK:" );
			});

			it( "rejects a response signed with an untrusted key, also with the certificate embedded", function() {
				expect( post( { inResponseTo: pending(), key: "lrp-untrusted" } ) ).toMatch( "^ERROR: " );
				expect( redirect( { inResponseTo: pending(), key: "lrp-untrusted" } ) ).toInclude( "signature of the message is not valid" );
			});

			it( "rejects SHA-1 signatures", function() {
				var res = redirect( { inResponseTo: pending(), sigAlg: RSA_SHA1, jca: "SHA1withRSA" } );
				expect( res ).toMatch( "^ERROR: " );
				expect( res ).toInclude( "rsa-sha1" );
			});

			it( "rejects duplicate IDs (signature wrapping)", function() {
				var b = build( { inResponseTo: pending(), id: "_dup1", extraXml: '<samlp:Extensions><saml:Issuer ID="_dup1"/></samlp:Extensions>' } );
				expect( postBuilt( b.xml ) ).toInclude( "duplicate ID" );
			});

			// ---- issuer, destination, time -------------------------------------------------------

			it( "checks issuer and destination", function() {
				expect( post( { inResponseTo: pending(), issuer: "https://evil.example" } ) ).toInclude( "was issued by [https://evil.example]" );
				expect( post( { inResponseTo: pending(), issuer: "", sign: "none" } ) ).toInclude( "has no Issuer" );
				expect( post( { inResponseTo: pending(), destination: "http://evil/slo.cfm" } ) ).toInclude( "is addressed to [http://evil/slo.cfm]" );
				expect( post( { inResponseTo: pending(), destination: "" } ) ).toInclude( "has no Destination" );
			});

			it( "rejects expired and future responses", function() {
				expect( post( { inResponseTo: pending(), ageMinutes: 10 } ) ).toInclude( "has expired" );
				expect( post( { inResponseTo: pending(), ageMinutes: -10 } ) ).toInclude( "issued in the future" );
				expect( post( { inResponseTo: pending(), issueInstantRaw: "yesterday" } ) ).toInclude( "invalid IssueInstant" );
			});

			it( "rejects wrong versions and missing IDs", function() {
				expect( post( { inResponseTo: pending(), version: "1.1" } ) ).toInclude( "unsupported SAML version" );
				expect( post( { inResponseTo: pending(), noId: "yes", sign: "none" } ) ).toInclude( "has no ID" );
			});

			// ---- correlation and replay -------------------------------------------------------------

			it( "rejects unsolicited responses (no InResponseTo)", function() {
				expect( post() ).toInclude( "has no InResponseTo, unsolicited logout responses are not accepted" );
			});

			it( "rejects a response to an unknown request or to a login request", function() {
				expect( post( { inResponseTo: "_never-sent" } ) ).toInclude( "is not a pending logout request" );
				expect( post( { inResponseTo: pending( type: "authn" ) } ) ).toInclude( "is not a pending logout request" );
			});

			it( "does not use up a request of another SP", function() {
				var req = pending( sp: "lrp-sp-other" );
				expect( post( { inResponseTo: req } ) ).toInclude( "is not a pending logout request of IdP [lrp-idp] / SP [lrp-sp]" );
				expect( ok( post( opts: { inResponseTo: req }, sp: "lrp-sp-other" ) ).SUCCESSFULLOGOUT ).toBeTrue();
			});

			it( "rejects a replayed response and a second response to the same request", function() {
				var req = pending();
				var b = build( { inResponseTo: req } );
				expect( ok( postBuilt( b.xml ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( postBuilt( b.xml ) ).toInclude( "already processed (replay)" );
				expect( post( { inResponseTo: req } ) ).toInclude( "already answered" );
			});

			it( "does not use up the request when the response is rejected", function() {
				var req = pending();
				expect( post( { inResponseTo: req, sign: "none" } ) ).toMatch( "^ERROR: " );
				expect( post( { inResponseTo: req, issuer: "https://evil.example" } ) ).toMatch( "^ERROR: " );
				expect( ok( post( { inResponseTo: req } ) ).SUCCESSFULLOGOUT ).toBeTrue();
			});

			it( "gives a pending request to exactly one of several concurrent responses", function() {
				expect( scene( "concurrent" ) ).toBe( "WINS:1" );
			});

			it( "rejects a changed RelayState (open redirect protection)", function() {
				var req = pending( rs: "/home.cfm" );
				expect( redirect( { inResponseTo: req, relayState: "https://evil.example/" } ) ).toInclude( "RelayState of the logout response does not match" );
				var req2 = pending( rs: "/home.cfm" );
				expect( post( opts: { inResponseTo: req2 }, form: { RelayState: "https://evil.example/" } ) ).toInclude( "RelayState of the logout response does not match" );
			});

			// ---- message parsing --------------------------------------------------------------------

			it( "rejects malformed messages", function() {
				expect( call( form: { SAMLResponse: "%%%not-base64%%%" } ) ).toInclude( "cannot be decoded" );
				expect( call( url: { SAMLResponse: "bm90LWRlZmxhdGU=" } ) ).toInclude( "cannot be decoded" );
				expect( postBuilt( "<samlp:LogoutResponse" ) ).toInclude( "not well-formed XML" );
				var xxe = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&x;</samlp:LogoutResponse>';
				expect( postBuilt( xxe ) ).toInclude( "contains a DOCTYPE" );
				var big = '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><!--' & repeatString( "x", 1200000 ) & '--></samlp:LogoutResponse>';
				expect( postBuilt( big ) ).toInclude( "larger than" );
			});

			it( "rejects duplicate, ambiguous and conflicting parameters", function() {
				var b = build( { inResponseTo: pending() } );
				expect( call( form: { SAMLResponse: b.post & "," & b.post } ) ).toInclude( "was sent more than once" );
				expect( call( form: { SAMLResponse: b.post }, url: { SAMLResponse: b.post } ) ).toInclude( "form field and as URL parameter" );
				expect( call( form: { SAMLResponse: b.post, SAMLRequest: b.post } ) ).toInclude( "only one SAML message is allowed" );
			});

			it( "fails without a SAMLResponse", function() {
				expect( call() ).toInclude( "there is no SAMLResponse in the request" );
			});

			// ---- configuration ----------------------------------------------------------------------

			it( "requires an SP Single Logout URL and an IdP certificate", function() {
				expect( post( opts: { inResponseTo: pending( sp: "lrp-sp-noslo" ) }, sp: "lrp-sp-noslo" ) ).toInclude( "has no Single Logout URL" );
				expect( post( opts: { inResponseTo: pending( idp: "lrp-idp-nocert" ) }, idp: "lrp-idp-nocert" ) ).toInclude( "has no signing certificate configured" );
			});

			it( "fails for unknown configurations", function() {
				expect( post( opts: { inResponseTo: pending() }, idp: "nope" ) ).toInclude( "there is no SAML IdP configuration [nope]" );
			});
		});
	}

	// ---- helpers ---------------------------------------------------------------------------------------

	/** registers a LogoutRequest as sent by this server, returns its ID */
	private string function pending( string rs = "", string type = "logout", string idp = "lrp-idp", string sp = "lrp-sp" ) {
		return scene( "pending", { type: arguments.type, rs: arguments.rs, cfg_idp: arguments.idp, cfg_sp: arguments.sp } );
	}

	private struct function build( struct opts = {} ) {
		var res = _internalRequest( template: template(), url: { case: "build" }, form: { opts: serializeJSON( arguments.opts ) } );
		return deserializeJSON( trim( res.filecontent ) );
	}

	private string function post( struct opts = {}, struct form = {}, string case = "", string idp = "lrp-idp", string sp = "lrp-sp" ) {
		var f = duplicate( arguments.form );
		f.SAMLResponse = build( arguments.opts ).post;
		return call( form: f, case: arguments.case, idp: arguments.idp, sp: arguments.sp );
	}

	private string function postBuilt( required string xml ) {
		return call( form: { SAMLResponse: toBase64( arguments.xml, "utf-8" ) } );
	}

	private string function redirect( struct opts = {} ) {
		if ( !structKeyExists( arguments.opts, "sign" ) ) arguments.opts.sign = "redirect";
		var b = build( arguments.opts );
		// URL encoded as signed: _internalRequest would send a raw base64 value with '+' or '/' unchanged
		var enc = createObject( "java", "java.net.URLEncoder" );
		var u = structNew( "ordered" );
		for ( var k in [ "SAMLResponse", "RelayState", "SigAlg", "Signature" ] ) {
			if ( structKeyExists( b.redirect, k ) ) u[ k ] = enc.encode( b.redirect[ k ], "UTF-8" );
		}
		return call( url: u );
	}

	private string function call( struct form = {}, struct url = {}, string case = "", string idp = "lrp-idp", string sp = "lrp-sp" ) {
		var u = duplicate( arguments.url );
		u[ "cfg_idp" ] = arguments.idp;
		u[ "cfg_sp" ] = arguments.sp;
		if ( len( arguments.case ) ) u[ "case" ] = arguments.case;
		return trim( _internalRequest( template: template(), form: arguments.form, url: u ).filecontent );
	}

	private string function scene( required string case, struct url = {} ) {
		var u = duplicate( arguments.url );
		u[ "case" ] = arguments.case;
		return trim( _internalRequest( template: template(), url: u ).filecontent );
	}

	private struct function ok( required string res ) {
		if ( left( arguments.res, 3 ) != "OK:" ) fail( arguments.res );
		return deserializeJSON( mid( arguments.res, 4 ) );
	}

	private string function template() {
		return getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLLogoutResponseProcess/index.cfm";
	}
}
