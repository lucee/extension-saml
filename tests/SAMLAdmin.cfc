component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	function beforeAll() {
		variables.api = new org.lucee.extension.saml.SAMLAdmin( request.SERVERADMINPASSWORD );
		variables.cert = trim( reReplace( fileRead( getDirectoryFromPath( getCurrentTemplatePath() ) & "SAMLSettings/idp-test.pem" ), "-----[^-]+-----|\s", "", "all" ) );
		variables.metadata = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig##" entityID="https://idp.test/realm">'
			& '<md:IDPSSODescriptor WantAuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
			& '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>#cert#</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
			& '<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test/slo"/>'
			& '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.test/soap"/>'
			& '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test/sso-post"/>'
			& '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/>'
			& '</md:IDPSSODescriptor></md:EntityDescriptor>';
		cleanup();
	}

	function afterAll() {
		cleanup();
	}

	private function cleanup() {
		for ( var n in [ "testadminidp", "testadminidp2", "testadminmanual" ] ) try { api.deleteIdpMetadata( n ); } catch ( any e ) {}
		for ( var n in [ "testadminsp", "testadminsp2" ] ) try { api.deleteSpMetadata( n ); } catch ( any e ) {}
	}

	function run( testResults, testBox ) {

		describe( "SAMLAdmin (server level configurations)", function() {

			it( "requires the server admin password", function() {
				expect( function() { new org.lucee.extension.saml.SAMLAdmin( "wrong-password-#createUUID()#" ); } ).toThrow();
			});

			it( "imports an IdP from metadata XML", function() {
				var idp = api.addIdpMetadata( alias: "testadminidp", rawxml: metadata, description: "test" );
				expect( idp.configType ).toBe( "rawxml" );
				expect( idp.entityID ).toBe( "https://idp.test/realm" );
				// HTTP-Redirect is preferred, SOAP is ignored
				expect( idp.ssoURL ).toBe( "https://idp.test/sso" );
				expect( idp.ssoBinding ).toBe( "REDIRECT" );
				expect( idp.sloURL ).toBe( "https://idp.test/slo" );
				expect( idp.sloBinding ).toBe( "POST" );
				expect( idp.signRequests ).toBeTrue();
				expect( idp.signCertificate ).toBe( cert );
			});

			it( "rejects duplicate names (case insensitive)", function() {
				expect( function() { api.addIdpMetadata( alias: "TESTADMINIDP", rawxml: metadata ); } ).toThrow( regex="already exists" );
			});

			it( "rejects metadata without IdP", function() {
				expect( function() { api.addIdpMetadata( alias: "testadminidp2", rawxml: "<foo/>" ); } ).toThrow( regex="identity provider definition" );
			});

			it( "defines and validates a manual IdP", function() {
				expect( function() { api.addIdpMetadata( alias: "testadminmanual", entityid: "https://idp.manual" ); } ).toThrow( regex="ssoURL" );
				var idp = api.addIdpMetadata( alias: "testadminmanual", entityid: "https://idp.manual", ssourl: "https://idp.manual/sso", ssobinding: "post" );
				expect( idp.configType ).toBe( "manual" );
				expect( idp.ssoBinding ).toBe( "POST" );
			});

			it( "modifies and renames an IdP keeping the other values", function() {
				var idp = api.modifyIdpMetadata( oldalias: "testadminmanual", newalias: "testadminidp2", description: "renamed" );
				expect( idp.name ).toBe( "testadminidp2" );
				expect( idp.description ).toBe( "renamed" );
				expect( idp.ssoURL ).toBe( "https://idp.manual/sso" );
				expect( function() { api.getIdpMetadata( "testadminmanual" ); } ).toThrow();
			});

			it( "manages SP configurations", function() {
				var sp = api.addSpMetadata( alias: "testadminsp", entityid: "https://sp.test", acsurl: "https://sp.test/acs.cfm", idpinitiatedsso: true );
				expect( sp.acsBinding ).toBe( "POST" );
				expect( sp.wantAssertionsSigned ).toBeTrue();
				expect( sp.idpInitiatedSSO ).toBeTrue();

				expect( function() { api.addSpMetadata( alias: "testadminsp2", entityid: "https://sp.test", acsurl: "https://sp.test/acs.cfm", signrequests: true ); } )
					.toThrow( regex="signKeystorePath" );

				sp = api.modifySpMetadata( oldalias: "testadminsp", newalias: "testadminsp", acsbinding: "redirect", requeststore: "redis" );
				expect( sp.acsBinding ).toBe( "REDIRECT" );
				expect( sp.requestStore ).toBe( "redis" );
				expect( sp.entityId ).toBe( "https://sp.test" );
			});

			it( "makes server level configurations available to the runtime functions", function() {
				var req = xmlParse( GetSAMLAuthRequest( { idp: { name: "testadminidp" }, sp: { name: "testadminsp" } } ) ).xmlRoot;
				expect( req.xmlAttributes.Destination ).toBe( "https://idp.test/sso" );
				expect( req.xmlAttributes.AssertionConsumerServiceURL ).toBe( "https://sp.test/acs.cfm" );

				var md = xmlParse( api.exportSpMetadata( "testadminsp" ) ).xmlRoot;
				expect( md.xmlAttributes.entityID ).toBe( "https://sp.test" );
			});

			it( "deletes configurations", function() {
				api.deleteSpMetadata( "testadminsp" );
				expect( function() { api.getSpMetadata( "testadminsp" ); } ).toThrow();
				api.deleteIdpMetadata( "testadminidp2" );
				expect( arrayFind( api.listIdpMetadata().map( function( e ) { return e.name; } ), "testadminidp2" ) ).toBe( 0 );
			});
		});
	}
}
