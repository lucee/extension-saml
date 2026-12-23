component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	function run( testResults, testBox ) {
		describe( "InitSAMLLogoutRequest", function() {

			it( "builds a LogoutRequest with issuer, NameID and SessionIndex", function() {
				var x = xmlParse( call( "xml" ) );
				var root = x.xmlRoot;
				expect( root.xmlName ).toBe( "samlp:LogoutRequest" );
				expect( root.xmlAttributes.Destination ).toBe( "https://idp.slo/slo" );
				expect( root.xmlAttributes.Version ).toBe( "2.0" );
				expect( len( root.xmlAttributes.ID ) ).toBeGT( 0 );
				expect( root[ "saml:Issuer" ].xmlText ).toBe( "slo-sp-entity" );
				expect( root[ "saml:NameID" ].xmlText ).toBe( "alice" );
				expect( root[ "samlp:SessionIndex" ].xmlText ).toBe( "sess-123" );
			});

			it( "posts the request to the SLO URL of the IdP (POST binding)", function() {
				var html = call( "post" );
				expect( html ).toInclude( 'action="https://idp.slo/slo"' );
				expect( html ).toInclude( 'name="RelayState" value="bye.cfm"' );
				var xml = samlRequest( html );
				expect( xml ).toInclude( ">alice</saml:NameID>" );
				expect( xml ).toInclude( ">sess-123</samlp:SessionIndex>" );
				expect( xml ).notToInclude( "Signature" );
			});

			it( "signs the request when the SP has signRequests", function() {
				var xml = samlRequest( call( "post-signed" ) );
				expect( xml ).toInclude( "ds:Signature" );
				// signature right after the Issuer, as required by the schema
				expect( find( "</saml:Issuer><ds:Signature", xml ) ).toBeGT( 0 );
			});

			it( "logs out the login remembered in the session", function() {
				var xml = samlRequest( call( "session" ) );
				expect( xml ).toInclude( 'Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"' );
				expect( xml ).toInclude( ">bob</saml:NameID>" );
				expect( xml ).toInclude( ">sess-bob</samlp:SessionIndex>" );
			});

			it( "fails when there is no login to log out", function() {
				expect( call( "no-login" ) ).toInclude( "there is no SAML login" );
			});

			it( "fails when the IdP has no SLO URL", function() {
				expect( call( "no-slo-url" ) ).toInclude( "has no Single Logout URL" );
			});

			it( "adds the NameID qualifiers passed in the options", function() {
				var xml = samlRequest( call( "post-qualifiers" ) );
				expect( xml ).toInclude( 'NameQualifier="https://idp.slo/realm"' );
				expect( xml ).toInclude( 'SPNameQualifier="slo-sp-entity"' );
			});
		});

		describe( "GetSAMLLogoutRequest", function() {

			it( "returns a LogoutRequest for an explicit NameID and SessionIndex", function() {
				var root = xmlParse( call( "get-explicit" ) ).xmlRoot;
				expect( root.xmlName ).toBe( "samlp:LogoutRequest" );
				expect( root.xmlAttributes.Version ).toBe( "2.0" );
				expect( root.xmlAttributes.IssueInstant ).toMatch( "^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$" );
				expect( root.xmlAttributes.Reason ).toBe( "urn:oasis:names:tc:SAML:2.0:logout:user" );
				expect( root[ "saml:NameID" ].xmlText ).toBe( "carol" );
				expect( root[ "samlp:SessionIndex" ].xmlText ).toBe( "sess-carol" );
			});

			it( "uses the SAML protocol and assertion namespaces in schema order", function() {
				var root = xmlParse( call( "get-explicit" ) ).xmlRoot;
				expect( root.xmlNsURI ).toBe( "urn:oasis:names:tc:SAML:2.0:protocol" );
				var names = [];
				for ( var child in root.xmlChildren ) arrayAppend( names, child.xmlNsURI & "|" & child.xmlName );
				expect( names ).toBe( [
					"urn:oasis:names:tc:SAML:2.0:assertion|saml:Issuer",
					"urn:oasis:names:tc:SAML:2.0:assertion|saml:NameID",
					"urn:oasis:names:tc:SAML:2.0:protocol|samlp:SessionIndex"
				] );
			});

			it( "sets the Issuer to the SP entity id and the Destination to the IdP SLO URL", function() {
				var root = xmlParse( call( "get-explicit" ) ).xmlRoot;
				expect( root[ "saml:Issuer" ].xmlText ).toBe( "slo-sp-entity" );
				expect( root.xmlAttributes.Destination ).toBe( "https://idp.slo/slo" );
			});

			it( "generates a new, schema valid ID for every call", function() {
				var ids = listToArray( call( "get-ids" ) );
				expect( arrayLen( ids ) ).toBe( 3 );
				for ( var id in ids ) expect( id ).toMatch( "^_[0-9a-f]{40}$" );
				expect( ids[ 1 ] ).notToBe( ids[ 2 ] );
				expect( ids[ 2 ] ).notToBe( ids[ 3 ] );
				expect( ids[ 1 ] ).notToBe( ids[ 3 ] );
			});

			it( "adds NameID format and qualifiers", function() {
				var nid = xmlParse( call( "get-qualifiers" ) ).xmlRoot[ "saml:NameID" ];
				expect( nid.xmlAttributes.Format ).toBe( "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" );
				expect( nid.xmlAttributes.NameQualifier ).toBe( "https://idp.slo/realm" );
				expect( nid.xmlAttributes.SPNameQualifier ).toBe( "slo-sp-entity" );
				// no SessionIndex given and none remembered
				expect( structKeyExists( xmlParse( call( "get-qualifiers" ) ).xmlRoot, "samlp:SessionIndex" ) ).toBeFalse();
			});

			it( "uses the login remembered in the session and keeps it there", function() {
				var res = call( "get-session" );
				expect( res ).toInclude( "SESSION:KEPT" );
				var root = xmlParse( listFirst( res, chr( 10 ) ) ).xmlRoot;
				expect( root[ "saml:NameID" ].xmlText ).toBe( "dave" );
				expect( root[ "saml:NameID" ].xmlAttributes.Format ).toBe( "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" );
				expect( root[ "samlp:SessionIndex" ].xmlText ).toBe( "sess-dave" );
			});

			it( "works without session management when the user is passed explicitly", function() {
				var root = xmlParse( call( "explicit", "nosession" ) ).xmlRoot;
				expect( root[ "saml:NameID" ].xmlText ).toBe( "frank" );
				expect( root[ "samlp:SessionIndex" ].xmlText ).toBe( "sess-frank" );
				expect( root.xmlAttributes.Destination ).toBe( "https://idp.ns/slo" );
			});

			it( "fails without session management when no NameID is passed", function() {
				var res = call( "implicit", "nosession" );
				expect( res ).toInclude( "REJECTED:" );
				expect( res ).toInclude( "there is no SAML login" );
			});

			it( "signs the XML for the POST binding when the SP signs requests", function() {
				var res = call( "get-signed-post" );
				expect( res ).toInclude( "VALID:true" );
				var xml = listFirst( res, chr( 10 ) );
				expect( find( "</saml:Issuer><ds:Signature", xml ) ).toBeGT( 0 );
			});

			it( "does not sign the XML for the REDIRECT binding (the query string carries the signature)", function() {
				var xml = call( "get-signed-redirect" );
				expect( xml ).toInclude( "<samlp:LogoutRequest" );
				expect( xml ).notToInclude( "Signature" );
			});

			it( "escapes special characters", function() {
				var xml = call( "get-escape" );
				expect( xml ).notToInclude( '<b>' );
				var root = xmlParse( xml ).xmlRoot;
				expect( root[ "saml:NameID" ].xmlText ).toBe( 'a<b>&"c''d' );
				expect( root[ "samlp:SessionIndex" ].xmlText ).toBe( "x]]>y" );
			});

			it( "does not redirect, end the request, register the request or change the session", function() {
				var res = call( "get-no-side-effects" );
				expect( res ).toInclude( "CONTINUED" );
				expect( res ).toInclude( "REGISTERED:NO" );
				expect( res ).toInclude( "SESSION:KEPT" );
				expect( res ).toInclude( "STATUS:200" );
				// no Location header: "LOCATION:" is the last item and stays empty
				expect( right( res, 9 ) ).toBe( "LOCATION:" );
			});

			it( "fails for an unknown IdP", function() {
				var res = call( "get-unknown-idp" );
				expect( res ).toInclude( "REJECTED:" );
				expect( res ).toInclude( "[nope]" );
			});

			it( "fails for an unknown SP", function() {
				var res = call( "get-unknown-sp" );
				expect( res ).toInclude( "REJECTED:" );
				expect( res ).toInclude( "SP configuration [nope]" );
			});

			it( "fails when the idp or sp key is missing", function() {
				var res = call( "get-missing-idp" );
				expect( res ).toInclude( "REJECTED: GetSAMLLogoutRequest: the argument [options] requires the key [idp]" );
				res = call( "get-missing-sp" );
				expect( res ).toInclude( "REJECTED: GetSAMLLogoutRequest: the argument [options] requires the key [sp]" );
			});

			it( "fails for an invalid IdP configuration", function() {
				var res = call( "idp", "invalid" );
				expect( res ).toInclude( "REJECTED:" );
				expect( res ).toInclude( "[SOAP]" );
				expect( res ).toInclude( "sloBinding" );
			});

			it( "fails for an invalid SP configuration", function() {
				var res = call( "sp", "invalid" );
				expect( res ).toInclude( "REJECTED:" );
				expect( res ).toInclude( "acsURL" );
			});

			it( "fails when the IdP has no SLO URL", function() {
				expect( call( "get-no-slo-url" ) ).toInclude( "REJECTED: GetSAMLLogoutRequest: the IdP [slo-idp-nourl] has no Single Logout URL" );
			});

			it( "fails when there is no NameID and no remembered login", function() {
				expect( call( "get-no-login" ) ).toInclude( "REJECTED: GetSAMLLogoutRequest: there is no SAML login" );
			});
		});
	}

	private string function call( required string case, string folder = "" ) {
		var res = _internalRequest(
			template: getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLLogout/" & ( len( folder ) ? folder & "/" : "" ) & "index.cfm",
			url: { case: arguments.case }
		);
		return trim( res.filecontent );
	}

	private string function samlRequest( required string html ) {
		var value = reFind( 'name="SAMLRequest" value="([^"]+)"', html, 1, true );
		expect( arrayLen( value.match ) ).toBe( 2, "no SAMLRequest in: " & html );
		return charsetEncode( binaryDecode( value.match[ 2 ], "base64" ), "utf-8" );
	}
}
