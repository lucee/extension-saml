component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	variables.SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";

	function run( testResults, testBox ) {

		describe( "SendSAMLLogoutResponse", function() {

			// ---- HTTP-POST ---------------------------------------------------------------------------

			it( "answers a validated LogoutRequest with a LogoutResponse (HTTP-POST)", function() {
				var r = send();
				expect( r.body ).toInclude( 'action="https://idp.lr/slo"' );
				expect( r.body ).toInclude( 'name="SAMLResponse"' );
				expect( r.body ).notToInclude( 'name="SAMLRequest"' );
				expect( r.body ).notToInclude( 'name="RelayState"' );
				var i = inspect( r );
				var root = xmlParse( i.xml ).xmlRoot;
				expect( root.xmlName ).toBe( "samlp:LogoutResponse" );
				expect( root.xmlNsURI ).toBe( "urn:oasis:names:tc:SAML:2.0:protocol" );
				expect( root.xmlAttributes.Version ).toBe( "2.0" );
				expect( root.xmlAttributes.Destination ).toBe( "https://idp.lr/slo" );
				expect( root.xmlAttributes.InResponseTo ).toBe( r.request.id );
				expect( reFind( "^[A-Za-z_][A-Za-z0-9_.-]{20,}$", root.xmlAttributes.ID ) ).toBe( 1 );
				expect( root.xmlAttributes.ID ).notToBe( r.request.id );
				expect( reFind( "^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$", root.xmlAttributes.IssueInstant ) ).toBe( 1 );
				expect( root[ "saml:Issuer" ].xmlText ).toBe( "lr-sp-entity" );
				expect( root[ "samlp:Status" ][ "samlp:StatusCode" ].xmlAttributes.Value ).toBe( SUCCESS );
				expect( i.signed ).toBeFalse();
			});

			it( "uses InResponseTo = ID of the request, not the SessionIndex", function() {
				var r = send();
				var root = xmlParse( inspect( r ).xml ).xmlRoot;
				expect( root.xmlAttributes.InResponseTo ).toBe( r.request.id );
				expect( inspect( r ).xml ).notToInclude( "sess-frank" );
			});

			it( "generates a new response ID every time", function() {
				var a = xmlParse( inspect( send() ).xml ).xmlRoot.xmlAttributes.ID;
				var b = xmlParse( inspect( send() ).xml ).xmlRoot.xmlAttributes.ID;
				expect( a ).notToBe( b );
			});

			it( "keeps the RelayState of the request", function() {
				var r = send( relayState: "/home.cfm?x=1&y=2" );
				expect( r.body ).toInclude( 'name="RelayState" value="/home.cfm?x=1&amp;y=2"' );
			});

			it( "escapes the RelayState and the endpoint in the HTML form", function() {
				// (no <script> here: Lucee's scriptProtect would already rewrite it in the form scope)
				var r = send( relayState: '"><b onmouseover=''alert(1)''>x</b>' );
				expect( r.body ).notToInclude( "<b onmouseover" );
				expect( r.body ).toInclude( 'value="&quot;&gt;&lt;b onmouseover=&##39;alert(1)&##39;&gt;x&lt;/b&gt;"' );
				var r2 = send( url: { idp: "lr-idp-respurl" } );
				expect( r2.body ).toInclude( 'action="https://idp.lr/slo-response?a=1&amp;b=2&##39;x"' );
			});

			it( "sends to the logoutResponseURL of the IdP when it is defined", function() {
				var r = send( url: { idp: "lr-idp-respurl" } );
				var root = xmlParse( inspect( r ).xml ).xmlRoot;
				expect( root.xmlAttributes.Destination ).toBe( "https://idp.lr/slo-response?a=1&b=2'x" );
			});

			it( "signs the response when the SP has logoutResponseSigned (verified with the SP certificate)", function() {
				var r = send( url: { sp: "lr-sp-signed" } );
				var i = inspect( r );
				expect( i.signed ).toBeTrue();
				expect( i.verified ).toBeTrue( "the signature must verify with the SP certificate" );
				expect( i.verifiedWithOtherCert ).toBeFalse( "the signature must not verify with another certificate" );
				// schema order: Issuer, Signature, Status
				expect( reFind( "</saml:Issuer><ds:Signature[\s\S]*</ds:Signature><samlp:Status>", i.xml ) ).toBeGT( 0 );
			});

			it( "accepts named arguments", function() {
				var r = send( url: { pre: "named" } );
				expect( r.body ).toInclude( 'name="SAMLResponse"' );
			});

			// ---- HTTP-Redirect -----------------------------------------------------------------------

			it( "redirects the LogoutResponse to the IdP (HTTP-Redirect, unsigned)", function() {
				var r = send( url: { idp: "lr-idp-redirect" } );
				expect( r.location ).toMatch( "^https://idp\.lr/slo\?realm=a&SAMLResponse=" );
				var i = inspect( r );
				var root = xmlParse( i.xml ).xmlRoot;
				expect( root.xmlName ).toBe( "samlp:LogoutResponse" );
				expect( root.xmlAttributes.InResponseTo ).toBe( r.request.id );
				expect( root.xmlAttributes.Destination ).toBe( "https://idp.lr/slo?realm=a" );
				expect( i.signed ).toBeFalse();
				expect( r.location ).notToInclude( "SigAlg=" );
				expect( i.xml ).notToInclude( "Signature" );
			});

			it( "signs the query string when the SP has logoutResponseSigned (verified with the SP certificate)", function() {
				var r = send( url: { idp: "lr-idp-redirect", sp: "lr-sp-signed" }, relayState: "/after?x=1" );
				var i = inspect( r );
				expect( i.signed ).toBeTrue();
				expect( i.sigAlg ).toBe( "http://www.w3.org/2001/04/xmldsig-more##rsa-sha256" );
				expect( i.verified ).toBeTrue( "the signature must verify with the SP certificate" );
				expect( i.verifiedWithOtherCert ).toBeFalse();
				expect( i.relayState ).toBe( "/after?x=1" );
				// the XML itself is not signed with this binding
				expect( i.xml ).notToInclude( "Signature" );
			});

			it( "keeps the RelayState of a request sent with the HTTP-Redirect binding", function() {
				var r = sendRedirectIn( relayState: "/rs?x=1" );
				expect( r.location ).toMatch( "^https://idp\.lr/slo\?realm=a&SAMLResponse=" );
				expect( inspect( r ).relayState ).toBe( "/rs?x=1" );
			});

			// ---- SessionIndex ------------------------------------------------------------------------

			it( "accepts any SessionIndex of the request", function() {
				var r = send( opts: { sessionIndexes: [ "sess-a", "sess-b" ] }, url: { si: "sess-b" } );
				expect( r.body ).toInclude( 'name="SAMLResponse"' );
			});

			it( "accepts an empty SessionIndex when the request has none", function() {
				var r = send( opts: { sessionIndexes: [] } );
				expect( r.body ).toInclude( 'name="SAMLResponse"' );
			});

			it( "rejects a SessionIndex when the request has none", function() {
				var r = send( opts: { sessionIndexes: [] }, url: { si: "sess-x" } );
				expect( r.body ).toInclude( "the request has no SessionIndex" );
				expect( r.body ).toInclude( "ANSWERED:false" );
			});

			it( "requires the SessionIndex when the request has one", function() {
				var r = send( url: { si: "" } );
				expect( r.body ).toInclude( "the argument [sessionIndex] is required" );
				expect( r.body ).toInclude( "ANSWERED:false" );
			});

			it( "rejects a SessionIndex that is not in the request, without showing it", function() {
				var r = send( url: { si: "secret-other-session" } );
				expect( r.body ).toInclude( "does not match a SessionIndex of the LogoutRequest" );
				expect( r.body ).notToInclude( "secret-other-session" );
				expect( r.body ).notToInclude( "sess-frank" );
				expect( r.body ).toInclude( "ANSWERED:false" );
			});

			// ---- context -----------------------------------------------------------------------------

			it( "fails without a validated LogoutRequest in the request", function() {
				var r = send( url: { pre: "nocontext" } );
				expect( r.body ).toInclude( "there is no validated LogoutRequest of IdP [lr-idp-post] / SP [lr-sp] in this request" );
			});

			it( "fails for another IdP or SP than the validated request", function() {
				expect( send( url: { sendIdp: "lr-idp-redirect" } ).body ).toInclude( "there is no validated LogoutRequest of IdP [lr-idp-redirect] / SP [lr-sp]" );
				expect( send( url: { sendSp: "lr-sp-signed" } ).body ).toInclude( "there is no validated LogoutRequest of IdP [lr-idp-post] / SP [lr-sp-signed]" );
			});

			it( "fails when the request was not valid (nothing is sent)", function() {
				var r = send( opts: { sign: "none" } );
				expect( r.body ).toInclude( "PROCESS-ERROR" );
				expect( r.body ).notToInclude( "SAMLResponse" );
			});

			it( "fails when the validated request expired", function() {
				var r = send( url: { pre: "expire" } );
				expect( r.body ).toInclude( "has expired and can no longer be answered" );
				expect( r.body ).toInclude( "ANSWERED:false" );
			});

			it( "answers a request only once", function() {
				var r = send( url: { pre: "answered" } );
				expect( r.body ).toInclude( "was already answered" );
			});

			it( "cannot answer a replayed request", function() {
				var b = build();
				var first = sendBuilt( b );
				expect( first.body ).toInclude( 'name="SAMLResponse"' );
				var second = sendBuilt( b );
				expect( second.body ).toInclude( "PROCESS-ERROR" );
				expect( second.body ).toInclude( "already processed (replay)" );
			});

			// ---- configuration -----------------------------------------------------------------------

			it( "fails for unknown IdP or SP names and empty names", function() {
				expect( send( url: { sendIdp: "no-such-idp" } ).body ).toInclude( "there is no SAML IdP configuration [no-such-idp]" );
				expect( send( url: { sendSp: "no-such-sp" } ).body ).toInclude( "there is no SAML SP configuration [no-such-sp]" );
				expect( send( url: { sendIdp: "" } ).body ).toInclude( "the argument [idp] (name of the IdP configuration) is required" );
				expect( send( url: { sendSp: "" } ).body ).toInclude( "the argument [sp] (name of the SP configuration) is required" );
			});

			it( "requires three or four arguments", function() {
				var res = _internalRequest( template: scene(), url: { case: "arity" } );
				expect( trim( res.filecontent ) ).toInclude( "ERROR:" );
				expect( trim( res.filecontent ) ).notToInclude( "no error" );
			});

			it( "fails when the IdP has no Single Logout URL", function() {
				var r = send( url: { idp: "lr-idp-noslo" } );
				expect( r.body ).toInclude( "the IdP [lr-idp-noslo] has no Single Logout URL" );
				expect( r.body ).toInclude( "ANSWERED:false" );
			});

			it( "sends nothing when the signing key cannot be loaded", function() {
				var r = send( url: { sp: "lr-sp-badkey" } );
				expect( r.body ).toInclude( "cannot load the signing key" );
				expect( r.body ).notToInclude( "wrong-password" );
				expect( r.body ).notToInclude( "SAMLResponse" );
				expect( r.body ).toInclude( "ANSWERED:false" );
				expect( r.location ).toBe( "" );
			});

			it( "rejects a logout response URL that is not an absolute http(s) URL", function() {
				var res = _internalRequest( template: getDirectoryFromPath( scene() ) & "unsafe/index.cfm" );
				expect( trim( res.filecontent ) ).toInclude( "ERROR:" );
				expect( trim( res.filecontent ) ).toInclude( "must be an absolute http(s) URL" );
			});

			// ---- status (Lucee extension: optional 4th argument) -------------------------------------

			it( "sends the status Responder when the application reports a failed logout", function() {
				var r = send( url: { status: "failure", statusMessage: "could not end the session" } );
				var root = xmlParse( inspect( r ).xml ).xmlRoot;
				expect( root[ "samlp:Status" ][ "samlp:StatusCode" ].xmlAttributes.Value ).toBe( "urn:oasis:names:tc:SAML:2.0:status:Responder" );
				expect( root[ "samlp:Status" ][ "samlp:StatusMessage" ].xmlText ).toBe( "could not end the session" );
				expect( root.xmlAttributes.InResponseTo ).toBe( r.request.id );
			});

			it( "sends Success for status success (same as without options)", function() {
				var root = xmlParse( inspect( send( url: { status: "success" } ) ).xml ).xmlRoot;
				expect( root[ "samlp:Status" ][ "samlp:StatusCode" ].xmlAttributes.Value ).toBe( SUCCESS );
				expect( structKeyExists( root[ "samlp:Status" ], "samlp:StatusMessage" ) ).toBeFalse();
			});

			it( "signs a failure response as well (verified with the SP certificate)", function() {
				var i = inspect( send( url: { sp: "lr-sp-signed", status: "failure" } ) );
				expect( i.verified ).toBeTrue();
			});

			it( "rejects an unknown status and sends nothing", function() {
				var r = send( url: { status: "maybe" } );
				expect( r.body ).toInclude( "invalid value [maybe] for the option [status], valid values are [success, failure]" );
				expect( r.body ).toInclude( "ANSWERED:false" );
			});

			it( "keeps the SAML login in the session when the logout failed", function() {
				var r = send( url: { pre: "login", status: "failure" } );
				expect( r.body ).toInclude( 'name="SAMLResponse"' );
				expect( r.body ).toInclude( "SAMLLOGIN:frank" );
			});

			// ---- sessions ----------------------------------------------------------------------------

			it( "still answers after the application invalidated the session", function() {
				var r = send( url: { pre: "invalidate" } );
				expect( r.body ).toInclude( 'name="SAMLResponse"' );
				expect( r.body ).toInclude( "SAMLLOGIN:GONE|APPUSER:GONE" );
			});

			it( "forgets the SAML login of the session when it is the one the IdP ended", function() {
				var r = send( url: { pre: "login" } );
				expect( r.body ).toInclude( 'name="SAMLResponse"' );
				expect( r.body ).toInclude( "SAMLLOGIN:GONE|APPUSER:logged-out" );
			});

			it( "keeps the login of another user and the application session data", function() {
				var r = send( url: { pre: "otherlogin" } );
				expect( r.body ).toInclude( 'name="SAMLResponse"' );
				expect( r.body ).toInclude( "SAMLLOGIN:grace|APPUSER:app-user" );
			});
		});
	}

	// ---- helpers ---------------------------------------------------------------------------------------

	/** builds a LogoutRequest signed as the IdP (in the SAMLLogoutRequestProcess scene, where the key is) */
	private struct function build( struct opts = {} ) {
		var res = _internalRequest(
			template: getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLLogoutRequestProcess/index.cfm",
			url: { case: "build" }, form: { opts: serializeJSON( arguments.opts ) } );
		return deserializeJSON( trim( res.filecontent ) );
	}

	/** sends a LogoutRequest with the HTTP-POST binding to the scene, which processes and answers it */
	private struct function send( struct opts = {}, struct url = {}, string relayState = "" ) {
		return sendBuilt( build( arguments.opts ), arguments.url, arguments.relayState );
	}

	private struct function sendBuilt( required struct built, struct url = {}, string relayState = "" ) {
		var f = { SAMLRequest: arguments.built.post };
		if ( len( arguments.relayState ) ) f.RelayState = arguments.relayState;
		return result( _internalRequest( template: scene(), form: f, url: arguments.url ), arguments.built );
	}

	/** sends a LogoutRequest with the HTTP-Redirect binding (signed query string) */
	private struct function sendRedirectIn( string relayState = "" ) {
		var opts = { sign: "redirect" };
		if ( len( arguments.relayState ) ) opts.relayState = arguments.relayState;
		var b = build( opts );
		// URL encoded as signed: _internalRequest would send a raw base64 value with '+' or '/' unchanged
		var enc = createObject( "java", "java.net.URLEncoder" );
		var u = structNew( "ordered" );
		for ( var k in [ "SAMLRequest", "RelayState", "SigAlg", "Signature" ] ) {
			if ( structKeyExists( b.redirect, k ) ) u[ k ] = enc.encode( b.redirect[ k ], "UTF-8" );
		}
		u[ "idp" ] = "lr-idp-redirect";
		return result( _internalRequest( template: scene(), url: u ), b );
	}

	private struct function result( required struct res, required struct built ) {
		var loc = "";
		if ( structKeyExists( arguments.res, "headers" ) && structKeyExists( arguments.res.headers, "Location" ) ) {
			loc = arguments.res.headers.Location;
			if ( isArray( loc ) ) loc = loc[ 1 ];
		}
		return { body: trim( arguments.res.filecontent ), location: loc, request: arguments.built };
	}

	/** decodes the sent LogoutResponse and verifies its signature in the scene */
	private struct function inspect( required struct r ) {
		var f = len( arguments.r.location ) ? { location: arguments.r.location } : { html: arguments.r.body };
		var res = _internalRequest( template: scene(), url: { case: "inspect" }, form: f );
		var out = trim( res.filecontent );
		if ( left( out, 1 ) != "{" ) fail( "inspect failed: " & out );
		return deserializeJSON( out );
	}

	private string function scene() {
		return getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLLogoutResponseSend/index.cfm";
	}
}
