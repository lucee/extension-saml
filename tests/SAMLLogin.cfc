component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	/**
	 * The whole SP initiated login: InitSAMLAuthRequest sends the browser to the IdP, the IdP answers the
	 * request it received, ProcessSAMLResponse validates the answer (SAMLResponse/login.cfm).
	 */
	function run( testResults, testBox ) {
		describe( "InitSAMLAuthRequest and ProcessSAMLResponse (login round trip)", function() {

			it( "redirects to the SSO URL of the IdP with an AuthnRequest and the RelayState", function() {
				var r = login( "/after-login.cfm" );
				expect( r.status ).toBe( 302 );
				expect( find( "https://idp.e2e/sso?", r.location ) ).toBe( 1 );
				expect( r.relayState ).toBe( "/after-login.cfm" );
				var root = xmlParse( r.xml ).xmlRoot;
				expect( root.xmlName ).toInclude( "AuthnRequest" );
				expect( root.xmlAttributes.Destination ).toBe( "https://idp.e2e/sso" );
				expect( root.xmlAttributes.AssertionConsumerServiceURL ).toBe( "http://localhost:8888/__e2e/acs.cfm" );
				expect( len( root.xmlAttributes.ID ) ).toBeGT( 10 );
			});

			it( "accepts the answer to the request and returns the RelayState that was sent", function() {
				var r = login( "/after-login.cfm" );
				var res = acs( r.id, r.relayState );
				expect( res ).toInclude( "AUTHENTICATED=true" );
				expect( res ).toInclude( "NAMEID=alice" );
				expect( res ).toInclude( "RELAYSTATE=[/after-login.cfm]" );
				// the request is used up
				expect( acs( r.id, r.relayState ) ).toInclude( "unknown, expired or was already used" );
			});

			it( "returns the RelayState sent, also when the IdP does not send it back", function() {
				var r = login( "/page.cfm?x=1" );
				expect( acs( r.id, "" ) ).toInclude( "RELAYSTATE=[/page.cfm?x=1]" );
			});

			it( "rejects an answer whose RelayState was changed", function() {
				var r = login( "/after-login.cfm" );
				var res = acs( r.id, "https://evil.example/" );
				expect( res ).toInclude( "REJECTED" );
				expect( res ).toInclude( "does not match the RelayState of the login request" );
			});

			it( "works without a RelayState", function() {
				var r = login( "" );
				expect( r.relayState ).toBe( "" );
				var res = acs( r.id, "" );
				expect( res ).toInclude( "AUTHENTICATED=true" );
				expect( res ).toInclude( "RELAYSTATE=[]" );
			});
		});
	}

	private string function page() {
		return getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLResponse/login.cfm";
	}

	/** InitSAMLAuthRequest: the redirect, its RelayState and the AuthnRequest (ID) it carries */
	private struct function login( required string relayState ) {
		var res = _internalRequest( template: page(), url: { scene: "init", rs: arguments.relayState } );
		var location = res.headers[ "Location" ] ?: "";
		var r = { status: res.status, location: location, relayState: param( location, "RelayState" ) };
		r.xml = trim( _internalRequest( template: page(), url: { scene: "decode", req: param( location, "SAMLRequest" ) } ).filecontent );
		r.id = xmlParse( r.xml ).xmlRoot.xmlAttributes.ID;
		return r;
	}

	private string function acs( required string reqId, required string relayState ) {
		var res = _internalRequest( template: page(), url: { scene: "acs", reqId: arguments.reqId, rs: arguments.relayState } );
		return trim( listRest( res.filecontent, ">" ) );
	}

	private string function param( required string location, required string name ) {
		var m = reFind( "[?&]#arguments.name#=([^&]*)", arguments.location, 1, true );
		return m.pos[ 1 ] ? urlDecode( mid( arguments.location, m.pos[ 2 ], m.len[ 2 ] ) ) : "";
	}
}
