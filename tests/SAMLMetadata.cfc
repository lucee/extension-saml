component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	variables.POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
	variables.REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

	function run( testResults, testBox ) {

		describe( "GenerateSAMLSPMetadata: SLO binding and signing certificate", function() {

			it( "advertises the configured SLO binding POST", function() {
				var md = metadata( "md-post" );
				var slo = nodes( md, "SingleLogoutService" );
				expect( arrayLen( slo ) ).toBe( 1 );
				expect( slo[ 1 ].xmlAttributes.Binding ).toBe( POST );
				expect( slo[ 1 ].xmlAttributes.Location ).toBe( "http://localhost:8888/__md/slo.cfm" );
			});

			it( "advertises the configured SLO binding REDIRECT without changing the ACS binding", function() {
				var md = metadata( "md-redirect" );
				var slo = nodes( md, "SingleLogoutService" );
				expect( arrayLen( slo ) ).toBe( 1 );
				expect( slo[ 1 ].xmlAttributes.Binding ).toBe( REDIRECT );
				var acs = nodes( md, "AssertionConsumerService" );
				expect( acs[ 1 ].xmlAttributes.Binding ).toBe( POST );
				expect( acs[ 1 ].xmlAttributes.Location ).toBe( "http://localhost:8888/__md/acs.cfm" );
			});

			it( "advertises the SLO binding of inline options", function() {
				var slo = nodes( xmlParse( call( "", "inline" ) ), "SingleLogoutService" );
				expect( slo[ 1 ].xmlAttributes.Binding ).toBe( REDIRECT );
				expect( slo[ 1 ].xmlAttributes.Location ).toBe( "https://app.md/slo.cfm" );
			});

			it( "has no SingleLogoutService without an SLO URL", function() {
				expect( arrayLen( nodes( metadata( "md-noslo" ), "SingleLogoutService" ) ) ).toBe( 0 );
			});

			it( "has no signing certificate when the SP signs nothing", function() {
				var md = metadata( "md-post" );
				expect( arrayLen( nodes( md, "KeyDescriptor" ) ) ).toBe( 0 );
				expect( nodes( md, "SPSSODescriptor" )[ 1 ].xmlAttributes.AuthnRequestsSigned ).toBe( "false" );
				// with a keystore: only the encryption certificate (encrypted assertions are decrypted with it)
				md = metadata( "md-keystore-only" );
				var kd = nodes( md, "KeyDescriptor" );
				expect( arrayLen( kd ) ).toBe( 1 );
				expect( kd[ 1 ].xmlAttributes.use ).toBe( "encryption" );
				expect( nodes( md, "SPSSODescriptor" )[ 1 ].xmlAttributes.AuthnRequestsSigned ).toBe( "false" );
			});

			it( "publishes the encryption certificate with the supported algorithms", function() {
				var md = metadata( "md-signrequests" );
				var enc = xmlSearch( md, "//*[local-name()='KeyDescriptor'][@use='encryption']" );
				expect( arrayLen( enc ) ).toBe( 1 );
				var cert = xmlSearch( md, "//*[local-name()='KeyDescriptor'][@use='encryption']//*[local-name()='X509Certificate']" );
				expect( cert[ 1 ].xmlText ).toBe( call( "", "pem" ) );
				var algs = [];
				for ( var em in xmlSearch( md, "//*[local-name()='KeyDescriptor'][@use='encryption']/*[local-name()='EncryptionMethod']" ) ) arrayAppend( algs, em.xmlAttributes.Algorithm );
				expect( algs ).toInclude( "http://www.w3.org/2009/xmlenc11##aes256-gcm" );
				expect( algs ).toInclude( "http://www.w3.org/2009/xmlenc11##rsa-oaep" );
				expect( arrayToList( algs ) ).notToInclude( "cbc" );
				expect( arrayToList( algs ) ).notToInclude( "rsa-1_5" );
			});

			it( "signs the metadata when signMetadata is enabled", function() {
				var r = call( "md-signmetadata", "verify" );
				expect( r ).toBe( "FIRST=Signature VALID=true" );
				expect( call( "md-signmetadata", "verify", "https://evil.example/sp" ) ).toInclude( "not valid" );
				expect( arrayLen( nodes( metadata( "md-post" ), "Signature" ) ) ).toBe( 0 );
			});

			it( "requires a keystore for signMetadata", function() {
				expect( call( "", "inline-signmetadata" ) ).toInclude( "[signKeystorePath] is required when [signMetadata] is true" );
			});

			it( "adds the signing certificate when the SP signs requests", function() {
				var md = metadata( "md-signrequests" );
				expect( nodes( md, "SPSSODescriptor" )[ 1 ].xmlAttributes.AuthnRequestsSigned ).toBe( "true" );
				var kd = xmlSearch( md, "//*[local-name()='KeyDescriptor'][@use='signing']" );
				expect( arrayLen( kd ) ).toBe( 1 );
				var cert = xmlSearch( md, "//*[local-name()='KeyDescriptor'][@use='signing']//*[local-name()='X509Certificate']" );
				expect( arrayLen( cert ) ).toBe( 1 );
				expect( cert[ 1 ].xmlText ).toBe( call( "", "pem" ) );
			});

			it( "adds the signing certificate when the SP signs logout responses", function() {
				var md = metadata( "md-logoutsigned" );
				expect( nodes( md, "SPSSODescriptor" )[ 1 ].xmlAttributes.AuthnRequestsSigned ).toBe( "false" );
				expect( arrayLen( xmlSearch( md, "//*[local-name()='KeyDescriptor'][@use='signing']" ) ) ).toBe( 1 );
			});

			it( "puts the KeyDescriptor first (schema order) and exposes no key material", function() {
				var md = call( "md-signrequests" );
				expect( find( "md:KeyDescriptor", md ) ).toBeLT( find( "md:SingleLogoutService", md ) );
				expect( find( "md:SingleLogoutService", md ) ).toBeLT( find( "md:AssertionConsumerService", md ) );
				expect( md ).notToInclude( "PRIVATE" );
				expect( md ).notToInclude( "changeit" );
				expect( md ).notToInclude( "sp-test.p12" );
			});

			it( "fails clearly for a wrong keystore password or alias, without the password", function() {
				var r = call( "md-badpassword" );
				expect( r ).toInclude( "ERROR:" );
				expect( r ).toInclude( "cannot load the signing key" );
				expect( r ).notToInclude( "secret-wrong-pw" );
				var r2 = call( "md-badalias" );
				expect( r2 ).toInclude( "ERROR:" );
				expect( r2 ).toInclude( "no-such-alias" );
			});

			it( "does not reuse the key cached for another configuration with the right password", function() {
				call( "md-signrequests" ); // loads and caches the key of sp-test.p12
				expect( call( "md-badpassword" ) ).toInclude( "cannot load the signing key" );
			});

			it( "fails for an unknown SP", function() {
				expect( call( "md-nope" ) ).toInclude( "there is no SAML SP configuration [md-nope]" );
			});
		});
	}

	private string function call( required string sp, string scene = "", string tamper = "" ) {
		var res = _internalRequest( template: getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLMetadata/index.cfm", url: { sp: arguments.sp, scene: arguments.scene, tamper: arguments.tamper } );
		return trim( res.filecontent );
	}

	private any function metadata( required string sp ) {
		var md = call( arguments.sp );
		if ( left( md, 6 ) == "ERROR:" ) fail( md );
		return xmlParse( md );
	}

	private array function nodes( required any doc, required string localName ) {
		return xmlSearch( arguments.doc, "//*[local-name()='#arguments.localName#']" );
	}
}
