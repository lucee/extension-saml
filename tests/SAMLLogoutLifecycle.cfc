/**
 * Login / logout lifecycle across requests of one browser session (session cookies passed on).
 * The SAML login stays in the session until the IdP confirms the logout, so an abandoned or repeated
 * logout can be retried, and an old logout transaction never removes a newer login.
 */
component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	variables.SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
	variables.RESPONDER = "urn:oasis:names:tc:SAML:2.0:status:Responder";

	function run( testResults, testBox ) {

		describe( "SAML login / logout lifecycle in one session", function() {

			it( "completes repeated login / logout cycles in the same session", function() {
				var b = browser();
				for ( var i = 1; i <= 3; i++ ) {
					expect( req( b, "login", { user: "alice", si: "s#i#" } ) ).toBe( "LOGGEDIN" );
					var lr = logout( b );
					expect( lr.sessionIndex ).toBe( "s#i#" );
					// the login stays until the IdP has answered
					expect( req( b, "state" ) ).toBe( "LOGIN:alice/s#i#|APPUSER:alice" );
					var r = ok( respond( b, lr.id ) );
					expect( r.SUCCESSFULLOGOUT ).toBeTrue();
					expect( req( b, "state" ) ).toBe( "LOGIN:NONE|APPUSER:alice" );
				}
			});

			it( "allows a new logout after an abandoned logout (the IdP never answered)", function() {
				var b = browser();
				req( b, "login", { user: "bob", si: "sb" } );
				var abandoned = logout( b );
				// the user comes back without completing the logout at the IdP and logs out again
				var lr = logout( b );
				expect( lr.id ).notToBe( abandoned.id );
				expect( lr.nameId ).toBe( "bob" );
				expect( lr.sessionIndex ).toBe( "sb" );
				expect( ok( respond( b, lr.id ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( req( b, "state" ) ).toBe( "LOGIN:NONE|APPUSER:bob" );
			});

			it( "handles a double submitted logout (two pending requests for the same login)", function() {
				var b = browser();
				req( b, "login", { user: "carol", si: "sc" } );
				var first = logout( b );
				var second = logout( b );
				expect( second.sessionIndex ).toBe( "sc" );
				// the browser follows the last one
				expect( ok( respond( b, second.id ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( req( b, "state" ) ).toBe( "LOGIN:NONE|APPUSER:carol" );
				// a late answer to the other one is still a valid, single use answer
				expect( ok( respond( b, first.id ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( respond( b, first.id ) ).toInclude( "is not a pending logout request" );
			});

			it( "does not let an old logout transaction remove a newer login (re-authentication)", function() {
				var b = browser();
				req( b, "login", { user: "dave", si: "old" } );
				var stale = logout( b );
				// logs in again before the IdP answered the first logout
				req( b, "login", { user: "dave", si: "new" } );
				expect( ok( respond( b, stale.id ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( req( b, "state" ) ).toBe( "LOGIN:dave/new|APPUSER:dave" );
				// and the new login can be logged out
				var lr = logout( b );
				expect( lr.sessionIndex ).toBe( "new" );
				expect( ok( respond( b, lr.id ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( req( b, "state" ) ).toBe( "LOGIN:NONE|APPUSER:dave" );
			});

			it( "does not let an old logout transaction remove the login of another user", function() {
				var b = browser();
				req( b, "login", { user: "erin", si: "se" } );
				var stale = logout( b );
				req( b, "login", { user: "frank", si: "se" } );
				expect( ok( respond( b, stale.id ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( req( b, "state" ) ).toBe( "LOGIN:frank/se|APPUSER:frank" );
			});

			it( "keeps the login when the IdP could not log out, so the logout can be retried", function() {
				var b = browser();
				req( b, "login", { user: "gina", si: "sg" } );
				var lr = logout( b );
				expect( ok( respond( b, lr.id, RESPONDER ) ).SUCCESSFULLOGOUT ).toBeFalse();
				expect( req( b, "state" ) ).toBe( "LOGIN:gina/sg|APPUSER:gina" );
				var retry = logout( b );
				expect( ok( respond( b, retry.id ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( req( b, "state" ) ).toBe( "LOGIN:NONE|APPUSER:gina" );
			});

			it( "keeps the login when the pending logout request expired", function() {
				var b = browser();
				req( b, "login", { user: "hank", si: "sh" } );
				var lr = logout( b, 1 );
				sleep( 2100 );
				expect( respond( b, lr.id ) ).toInclude( "is not a pending logout request" );
				expect( req( b, "state" ) ).toBe( "LOGIN:hank/sh|APPUSER:hank" );
				expect( logout( b ).sessionIndex ).toBe( "sh" );
			});

			it( "does not remove a newer login with a replayed LogoutResponse", function() {
				var b = browser();
				req( b, "login", { user: "ivy", si: "s1" } );
				var lr = logout( b );
				var msg = build( lr.id, SUCCESS );
				expect( ok( post( b, msg ) ).SUCCESSFULLOGOUT ).toBeTrue();
				req( b, "login", { user: "ivy", si: "s2" } );
				expect( post( b, msg ) ).toInclude( "already processed" );
				expect( req( b, "state" ) ).toBe( "LOGIN:ivy/s2|APPUSER:ivy" );
			});

			it( "does not change this session when the answer arrives in another session (no session cookie)", function() {
				var b = browser();
				req( b, "login", { user: "jack", si: "sj" } );
				var lr = logout( b );
				// e.g. a cross-site POST without the SameSite=Lax session cookie
				expect( ok( respond( browser(), lr.id ) ).SUCCESSFULLOGOUT ).toBeTrue();
				expect( req( b, "state" ) ).toBe( "LOGIN:jack/sj|APPUSER:jack" );
			});

			it( "still fails clearly when there never was a login in the session", function() {
				var b = browser();
				expect( req( b, "logout" ) ).toInclude( "ERROR: InitSAMLLogoutRequest: there is no SAML login" );
			});
		});
	}

	// ---- helpers: a "browser" keeps the session cookies between requests ------------------------

	private struct function browser() {
		return { cookies: {} };
	}

	private string function req( required struct b, required string case, struct url = {}, struct form = {} ) {
		var u = duplicate( arguments.url );
		u[ "case" ] = arguments.case;
		var res = _internalRequest( template: template(), url: u, form: arguments.form, cookies: arguments.b.cookies );
		if ( isStruct( res.cookies ) ) structAppend( arguments.b.cookies, res.cookies, true );
		return trim( res.filecontent );
	}

	/** InitSAMLLogoutRequest, returns the ID, NameID and SessionIndex of the LogoutRequest sent */
	private struct function logout( required struct b, numeric lifetime = 0 ) {
		var html = req( arguments.b, "logout", arguments.lifetime ? { lifetime: arguments.lifetime } : {} );
		var value = reFind( 'name="SAMLRequest" value="([^"]+)"', html, 1, true );
		if ( arrayLen( value.match ) != 2 ) fail( "no LogoutRequest sent: " & html );
		var root = xmlParse( charsetEncode( binaryDecode( value.match[ 2 ], "base64" ), "utf-8" ) ).xmlRoot;
		return {
			id: root.xmlAttributes.ID,
			nameId: root[ "saml:NameID" ].xmlText,
			sessionIndex: structKeyExists( root, "samlp:SessionIndex" ) ? root[ "samlp:SessionIndex" ].xmlText : ""
		};
	}

	private string function build( required string inResponseTo, string status = variables.SUCCESS ) {
		return trim( _internalRequest( template: template(), url: { case: "build" }, form: { inResponseTo: arguments.inResponseTo, status: arguments.status } ).filecontent );
	}

	private string function post( required struct b, required string samlResponse ) {
		return req( arguments.b, "respond", {}, { SAMLResponse: arguments.samlResponse } );
	}

	private string function respond( required struct b, required string inResponseTo, string status = variables.SUCCESS ) {
		return post( arguments.b, build( arguments.inResponseTo, arguments.status ) );
	}

	private struct function ok( required string res ) {
		if ( left( arguments.res, 3 ) != "OK:" ) fail( arguments.res );
		return deserializeJSON( mid( arguments.res, 4 ) );
	}

	private string function template() {
		return getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLLogoutLifecycle/index.cfm";
	}
}
