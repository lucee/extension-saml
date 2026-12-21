component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	/**
	 * SAMLResponse/index.cfm builds SAML responses signed with the test key (like an IdP does), feeds
	 * them to ProcessSAMLResponse() and prints one line per case.
	 */
	function beforeAll() {
		var res = _internalRequest( template: getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLResponse/index.cfm" );
		variables.results = {};
		for ( var line in listToArray( res.filecontent, chr( 10 ) ) ) {
			if ( !find( "->", line ) ) continue;
			results[ trim( listFirst( line, " " ) ) ] = trim( mid( line, find( "->", line ) + 2, len( line ) ) );
		}
	}

	function run( testResults, testBox ) {
		describe( "ProcessSAMLResponse", function() {

			it( "accepts a valid signed response and returns the user", function() {
				expect( results[ "1" ] ).toInclude( "AUTHENTICATED=true" );
				expect( results[ "1" ] ).toInclude( "NAMEID=alice" );
				expect( results[ "1" ] ).toInclude( "SESSIONINDEX=sess-123" );
				expect( results[ "1" ] ).toInclude( "RELAYSTATE=secure.cfm" );
				expect( results[ "1" ] ).toInclude( '"Role":["admin","user"]' );
				expect( results[ "1" ] ).toInclude( '"email":"alice@example.com"' );
			});

			it( "rejects a replayed response", function() {
				expect( results[ "2" ] ).toInclude( "already used" );
			});

			it( "rejects a response modified after signing", function() {
				expect( results[ "3" ] ).toInclude( "signature of [Assertion] is not valid" );
			});

			it( "rejects unsigned responses", function() {
				expect( results[ "4" ] ).toInclude( "not signed by the IdP" );
			});

			it( "requires a signed assertion when wantAssertionsSigned is enabled", function() {
				expect( results[ "5" ] ).toInclude( "Want Assertions Signed" );
			});

			it( "checks audience, issuer and destination", function() {
				expect( results[ "6" ] ).toInclude( "audience does not contain" );
				expect( results[ "7" ] ).toInclude( "issued by [https://evil.example]" );
				expect( results[ "8" ] ).toInclude( "addressed to [http://evil/acs.cfm]" );
			});

			it( "rejects expired assertions", function() {
				expect( results[ "9" ] ).toInclude( "REJECTED" );
			});

			it( "only accepts responses to requests this server sent", function() {
				expect( results[ "10" ] ).toInclude( "unknown, expired or was already used" );
				expect( results[ "11" ] ).toInclude( "IdP Initiated SSO" );
				expect( results[ "12" ] ).toInclude( "AUTHENTICATED=true" );
			});

			it( "returns AUTHENTICATED=false when the IdP did not authenticate the user", function() {
				expect( results[ "13" ] ).toInclude( "AUTHENTICATED=false" );
			});

			it( "accepts responses where response and assertion are signed", function() {
				expect( results[ "14" ] ).toInclude( "AUTHENTICATED=true" );
			});

			it( "rejects a replayed unsolicited (IdP initiated) response", function() {
				expect( results[ "15" ] ).toInclude( "AUTHENTICATED=true" );
				expect( results[ "16" ] ).toInclude( "REJECTED" );
				expect( results[ "16" ] ).toInclude( "already used (replay)" );
			});

			it( "rejects ambiguous and duplicated SAMLResponse parameters", function() {
				expect( results[ "17" ] ).toInclude( "was sent as form field and as URL parameter" );
				expect( results[ "18" ] ).toInclude( "was sent more than once" );
			});

			it( "rejects DOCTYPE / external entities and invalid base64", function() {
				expect( results[ "19" ] ).toInclude( "not well-formed XML or contains a DOCTYPE" );
				expect( results[ "19" ] ).notToInclude( "root:" );
				expect( results[ "20" ] ).toInclude( "REJECTED" );
			});

			it( "does not use up a request of another SP", function() {
				expect( results[ "21" ] ).toInclude( "unknown, expired or was already used" );
				expect( results[ "22" ] ).toInclude( "AUTHENTICATED=true" );
			});

			it( "rejects duplicate IDs (signature wrapping) and untrusted signatures", function() {
				expect( results[ "23" ] ).toInclude( "duplicate ID" );
				expect( results[ "24" ] ).toInclude( "REJECTED" );
				expect( results[ "24" ] ).notToInclude( "AUTHENTICATED=true" );
			});

			it( "rejects a RelayState sent more than once", function() {
				expect( results[ "25" ] ).toInclude( "[RelayState] was sent more than once" );
			});

			it( "accepts an encrypted assertion and returns the user", function() {
				for ( var n in [ "26", "27" ] ) {
					expect( results[ n ] ).toInclude( "AUTHENTICATED=true" );
					expect( results[ n ] ).toInclude( "NAMEID=alice" );
					expect( results[ n ] ).toInclude( "SESSIONINDEX=sess-123" );
					expect( results[ n ] ).toInclude( '"Role":["admin","user"]' );
				}
			});

			it( "rejects an assertion encrypted for another key", function() {
				expect( results[ "28" ] ).toInclude( "REJECTED" );
				expect( results[ "28" ] ).notToInclude( "AUTHENTICATED=true" );
			});

			it( "rejects a response with an encrypted and a plain assertion", function() {
				expect( results[ "29" ] ).toInclude( "an encrypted and a plain assertion" );
			});

			// the JDK (secure validation, Java 17+) or the extension's own strict check rejects them, the message names the algorithm either way
			it( "rejects SHA-1 signatures and digests like the logout messages do", function() {
				expect( results[ "30" ] ).toInclude( "REJECTED" );
				expect( results[ "30" ] ).toInclude( "rsa-sha1" );
				expect( results[ "31" ] ).toInclude( "REJECTED" );
				expect( results[ "31" ] ).toInclude( "xmldsig##sha1" );
			});

			it( "keeps requests in the cache when the SP uses requestStore cache (clusters)", function() {
				// the pending request is in the cache, not in memory of this node
				expect( results[ "32" ] ).toBe( "ADDED=1 MEMORY=NO" );
				expect( results[ "33" ] ).toInclude( "AUTHENTICATED=true" );
				// the request is used up (-1), the assertion ID is remembered for replay protection (+1)
				expect( results[ "34" ] ).toBe( "ADDED=1" );
				expect( results[ "35" ] ).toInclude( "unknown, expired or was already used" );
			});
		});
	}
}
