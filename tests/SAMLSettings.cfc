component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	function run( testResults, testBox ) {

		describe( "SAML settings from Application.cfc (this.security.samlsettings)", function() {

			it( "builds an AuthnRequest from the IdP and SP configuration", function() {
				var xml = xmlParse( callScene( "authRequest" ) );
				var req = xml.xmlRoot;
				expect( req.xmlName ).toBe( "samlp:AuthnRequest" );
				expect( req.xmlAttributes.Version ).toBe( "2.0" );
				expect( req.xmlAttributes.Destination ).toBe( "https://idp.example.com/sso" );
				expect( req.xmlAttributes.AssertionConsumerServiceURL ).toBe( "https://app.example.com/acs.cfm" );
				expect( req.xmlAttributes.ProtocolBinding ).toBe( "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" );
				expect( left( req.xmlAttributes.ID, 1 ) ).toBe( "_" );
				expect( req.xmlAttributes.IssueInstant ).toMatch( "^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$" );
				expect( req[ "saml:Issuer" ].xmlText ).toBe( "https://app.example.com/sp" );
			});

			it( "generates a new ID for every request", function() {
				var id1 = xmlParse( callScene( "authRequest" ) ).xmlRoot.xmlAttributes.ID;
				var id2 = xmlParse( callScene( "authRequest" ) ).xmlRoot.xmlAttributes.ID;
				expect( id1 ).notToBe( id2 );
			});

			it( "accepts the configuration names as plain strings and applies defaults", function() {
				var req = xmlParse( callScene( "authRequestStringNames" ) ).xmlRoot;
				expect( req.xmlAttributes.Destination ).toBe( "https://idp2.example.com/sso" );
				// acsBinding defaults to POST
				expect( req.xmlAttributes.ProtocolBinding ).toBe( "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" );
			});

			it( "looks up configuration names case insensitive", function() {
				var req = xmlParse( callScene( "authRequest", { idp: "TestIdP", sp: "TESTSP" } ) ).xmlRoot;
				expect( req.xmlAttributes.Destination ).toBe( "https://idp.example.com/sso" );
			});

			it( "fails for an unknown IdP and lists the available ones", function() {
				var res = callScene( "authRequest", { idp: "nope" } );
				expect( res ).toInclude( "ERROR:" );
				expect( res ).toInclude( "[nope]" );
				expect( res ).toInclude( "testidp" );
			});

			it( "fails for an unknown SP", function() {
				var res = callScene( "authRequest", { sp: "nope" } );
				expect( res ).toInclude( "ERROR:" );
				expect( res ).toInclude( "SP configuration [nope]" );
			});

			it( "generates the metadata of a configured SP", function() {
				var ed = xmlParse( callScene( "metadataFromSP" ) ).xmlRoot;
				expect( ed.xmlAttributes.entityID ).toBe( "https://app.example.com/sp" );
				var spsso = ed[ "md:SPSSODescriptor" ];
				expect( spsso.xmlAttributes.AuthnRequestsSigned ).toBe( "true" );
				expect( spsso.xmlAttributes.WantAssertionsSigned ).toBe( "true" );
				expect( spsso[ "md:SingleLogoutService" ].xmlAttributes.Location ).toBe( "https://app.example.com/slo.cfm" );
				expect( spsso[ "md:SingleLogoutService" ].xmlAttributes.Binding ).toBe( "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" );
			});
		});

		describe( "SAML settings validation", function() {
			var cases = {
				binding: "invalid value [SOAP] for setting [ssoBinding]",
				missingEntityId: "the setting [entityId] is required",
				badUrl: "must be an absolute http(s) URL",
				duplicate: "multiple SAML IdP configurations with the name [TESTIDP]",
				keystoreRequired: "[signKeystorePath] is required when [signRequests] is true",
				badCert: "does not contain a valid X.509 certificate",
				encryptWithoutCert: "[encryptCertificate] is required when [encryptRequests] is true",
				requestStore: "invalid value [memcached] for setting [requestStore]"
			};
			loop collection=cases key="local.name" value="local.expected" {
				it( title="rejects invalid settings: #name#", data={ name: name, expected: expected }, body=function( data ) {
					var res = callScene( "invalid", { case: data.name } );
					expect( res ).toInclude( "ERROR:" );
					expect( res ).toInclude( data.expected );
				});
			}
		});

		describe( "GenerateSAMLSPMetadata with inline options", function() {

			it( "generates metadata from inline SP options", function() {
				var md = GenerateSAMLSPMetadata( {
					entityid: "https://app.example.com/sp",
					acsurl: "https://app.example.com/acs.cfm",
					slourl: "https://app.example.com/slo.cfm"
				} );
				var ed = xmlParse( md ).xmlRoot;
				expect( ed.xmlName ).toBe( "md:EntityDescriptor" );
				expect( ed.xmlAttributes.entityID ).toBe( "https://app.example.com/sp" );
				var spsso = ed[ "md:SPSSODescriptor" ];
				expect( spsso.xmlAttributes.protocolSupportEnumeration ).toBe( "urn:oasis:names:tc:SAML:2.0:protocol" );
				expect( spsso.xmlAttributes.AuthnRequestsSigned ).toBe( "false" );
				var acs = spsso[ "md:AssertionConsumerService" ];
				expect( acs.xmlAttributes.Location ).toBe( "https://app.example.com/acs.cfm" );
				expect( acs.xmlAttributes.Binding ).toBe( "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" );
			});

			it( "omits SingleLogoutService without slourl and honours acsbinding", function() {
				var md = GenerateSAMLSPMetadata( {
					entityid: "https://app.example.com/sp",
					acsurl: "https://app.example.com/acs.cfm",
					acsbinding: "redirect"
				} );
				var spsso = xmlParse( md ).xmlRoot[ "md:SPSSODescriptor" ];
				expect( structKeyExists( spsso, "md:SingleLogoutService" ) ).toBeFalse();
				expect( spsso[ "md:AssertionConsumerService" ].xmlAttributes.Binding ).toBe( "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" );
			});

			it( "requires acsurl", function() {
				expect( function() {
					GenerateSAMLSPMetadata( { entityid: "https://app.example.com/sp" } );
				}).toThrow( regex="acsURL" );
			});
		});
	}

	private string function callScene( required string scene, struct params = {} ) {
		var urlArgs = duplicate( params );
		urlArgs.scene = scene;
		var res = _internalRequest(
			template: getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLSettings/index.cfm",
			url: urlArgs
		);
		return trim( res.filecontent );
	}
}
