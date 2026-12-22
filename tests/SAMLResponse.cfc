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
				expect( results[ "1" ] ).toInclude( "RELAYSTATE=[secure.cfm]" );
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

			it( "returns the status of a failed login only from a signed response", function() {
				// unsigned: anybody could have sent it, nothing of the status is returned
				expect( results[ "13" ] ).toInclude( "STATUS=[] MESSAGE=[]" );
				expect( results[ "51" ] ).toInclude( "AUTHENTICATED=false" );
				expect( results[ "51" ] ).toInclude( "STATUS=[urn:oasis:names:tc:SAML:2.0:status:Responder]" );
				expect( results[ "51" ] ).toInclude( "RELAYSTATE=[/back.cfm]" );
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

			it( "rejects an assertion encrypted for another key with a generic message", function() {
				expect( results[ "28" ] ).toInclude( "REJECTED" );
				expect( results[ "28" ] ).toInclude( "the encrypted assertion cannot be decrypted" );
				expect( results[ "28" ] ).notToInclude( "AUTHENTICATED=true" );
			});

			it( "accepts AES-CBC only in a signed response and never RSA PKCS##1 v1.5", function() {
				expect( results[ "52" ] ).toInclude( "REJECTED" );
				expect( results[ "52" ] ).toInclude( "AES-CBC" );
				expect( results[ "53" ] ).toInclude( "REJECTED" );
				expect( results[ "53" ] ).toInclude( "[rsa-1_5]" );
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

			it( "returns the RelayState stored with the request, not the one in the response", function() {
				expect( results[ "36" ] ).toInclude( "REJECTED" );
				expect( results[ "36" ] ).toInclude( "does not match the RelayState of the login request" );
				expect( results[ "37" ] ).toInclude( "AUTHENTICATED=true" );
				expect( results[ "37" ] ).toInclude( "RELAYSTATE=[/home.cfm]" );
			});

			it( "returns the RelayState of an unsolicited response only if it is a relative URL", function() {
				expect( results[ "12" ] ).toInclude( "RELAYSTATE=[secure.cfm]" );
				for ( var n in [ "38", "39", "40", "41" ] ) {
					expect( results[ n ] ).toInclude( "AUTHENTICATED=true", n );
					expect( results[ n ] ).toInclude( "RELAYSTATE=[]", n );
				}
				expect( results[ "42" ] ).toInclude( "RELAYSTATE=[/home.cfm?a=b:c]" );
			});

			it( "requires an AudienceRestriction for this SP", function() {
				expect( results[ "43" ] ).toInclude( "no AudienceRestriction" );
				expect( results[ "44" ] ).toInclude( "no AudienceRestriction" );
			});

			it( "rejects assertions without expiry or valid for more than 24 hours", function() {
				expect( results[ "45" ] ).toInclude( "no NotOnOrAfter" );
				expect( results[ "46" ] ).toInclude( "more than 24 hours" );
			});

			it( "requires the Recipient of the bearer confirmation", function() {
				expect( results[ "47" ] ).toInclude( "no Recipient" );
			});

			it( "requires SAML version 2.0", function() {
				expect( results[ "48" ] ).toInclude( "unsupported SAML version [1.1]" );
			});

			it( "requires the Destination of a signed response", function() {
				expect( results[ "49" ] ).toInclude( "signed but has no Destination" );
				expect( results[ "50" ] ).toInclude( "AUTHENTICATED=true" );
			});
		});
	}
}
