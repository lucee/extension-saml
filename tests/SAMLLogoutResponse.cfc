component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	variables.NS_P = "urn:oasis:names:tc:SAML:2.0:protocol";
	variables.NS_A = "urn:oasis:names:tc:SAML:2.0:assertion";
	variables.SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
	variables.RESPONDER = "urn:oasis:names:tc:SAML:2.0:status:Responder";

	function run( testResults, testBox ) {

		describe( "IsSAMLLogoutResponse", function() {

			// ---- recognized ------------------------------------------------------------------

			it( "detects a LogoutResponse sent with the HTTP-POST binding", function() {
				expect( check( form: { SAMLResponse: post( logoutResponse() ) } ) ).toBe( "true" );
			});

			it( "detects a LogoutResponse sent with the HTTP-Redirect binding", function() {
				expect( check( url: { SAMLResponse: redirect( logoutResponse() ), RelayState: "/bye.cfm" } ) ).toBe( "true" );
			});

			it( "does not depend on the namespace prefix", function() {
				expect( check( form: { SAMLResponse: post( logoutResponse( prefix: "p2" ) ) } ) ).toBe( "true" );
			});

			it( "accepts the protocol namespace as default namespace", function() {
				var xml = '<LogoutResponse xmlns="#NS_P#" ID="_lr1" Version="2.0" IssueInstant="#now_()#">'
					& '<Issuer xmlns="#NS_A#">https://idp.lr/realm</Issuer>'
					& '<Status><StatusCode Value="#SUCCESS#"/></Status></LogoutResponse>';
				expect( check( form: { SAMLResponse: post( xml ) } ) ).toBe( "true" );
			});

			it( "detects a LogoutResponse with a success status", function() {
				expect( check( url: { SAMLResponse: redirect( logoutResponse( status: SUCCESS ) ) } ) ).toBe( "true" );
			});

			it( "detects a LogoutResponse with a failure status (still a LogoutResponse)", function() {
				expect( check( url: { SAMLResponse: redirect( logoutResponse( status: RESPONDER ) ) } ) ).toBe( "true" );
			});

			it( "detects an unsigned LogoutResponse without validating it", function() {
				// no signature, unknown issuer, unknown InResponseTo: only the type is detected
				var xml = logoutResponse( issuer: "https://not-configured.example" );
				expect( xml ).notToInclude( "Signature" );
				expect( check( form: { SAMLResponse: post( xml ) } ) ).toBe( "true" );
			});

			it( "returns the same result on repeated calls", function() {
				expect( check( form: { SAMLResponse: post( logoutResponse() ) }, case: "repeat" ) ).toBe( "true,true,true" );
				expect( check( case: "repeat" ) ).toBe( "false,false,false" );
			});

			// ---- not recognized --------------------------------------------------------------

			it( "returns false without a SAMLResponse parameter", function() {
				expect( check() ).toBe( "false" );
			});

			it( "returns false for an empty SAMLResponse parameter", function() {
				expect( check( form: { SAMLResponse: "" } ) ).toBe( "false" );
				expect( check( url: { SAMLResponse: "   " } ) ).toBe( "false" );
			});

			it( "returns false for invalid base64", function() {
				expect( check( form: { SAMLResponse: "%%%%not*base64%%%%" } ) ).toBe( "false" );
				expect( check( url: { SAMLResponse: "%%%%not*base64%%%%" } ) ).toBe( "false" );
			});

			it( "returns false for data that is not DEFLATE compressed (HTTP-Redirect)", function() {
				// plain base64 is valid for POST, but not for the Redirect binding
				expect( check( url: { SAMLResponse: post( logoutResponse() ) } ) ).toBe( "false" );
			});

			it( "returns false for malformed XML", function() {
				expect( check( form: { SAMLResponse: post( '<samlp:LogoutResponse xmlns:samlp="#NS_P#" ID="_x"' ) } ) ).toBe( "false" );
				expect( check( form: { SAMLResponse: post( "just some text" ) } ) ).toBe( "false" );
			});

			it( "returns false for an authentication response", function() {
				var xml = '<samlp:Response xmlns:samlp="#NS_P#" xmlns:saml="#NS_A#" ID="_r1" Version="2.0" IssueInstant="#now_()#">'
					& '<saml:Issuer>https://idp.lr/realm</saml:Issuer><samlp:Status><samlp:StatusCode Value="#SUCCESS#"/></samlp:Status></samlp:Response>';
				expect( check( form: { SAMLResponse: post( xml ) } ) ).toBe( "false" );
			});

			it( "returns false for a LogoutRequest", function() {
				var xml = '<samlp:LogoutRequest xmlns:samlp="#NS_P#" xmlns:saml="#NS_A#" ID="_q1" Version="2.0" IssueInstant="#now_()#">'
					& '<saml:Issuer>https://idp.lr/realm</saml:Issuer><saml:NameID>alice</saml:NameID></samlp:LogoutRequest>';
				// in the parameter where a LogoutRequest belongs, and in SAMLResponse
				expect( check( url: { SAMLRequest: redirect( xml ) } ) ).toBe( "false" );
				expect( check( url: { SAMLResponse: redirect( xml ) } ) ).toBe( "false" );
			});

			it( "returns false for an AuthnRequest", function() {
				var xml = '<samlp:AuthnRequest xmlns:samlp="#NS_P#" xmlns:saml="#NS_A#" ID="_a1" Version="2.0" IssueInstant="#now_()#">'
					& '<saml:Issuer>lr-sp-entity</saml:Issuer></samlp:AuthnRequest>';
				expect( check( form: { SAMLResponse: post( xml ) } ) ).toBe( "false" );
			});

			it( "returns false for a LogoutResponse element in another namespace", function() {
				expect( check( form: { SAMLResponse: post( logoutResponse( ns: "urn:oasis:names:tc:SAML:1.0:protocol" ) ) } ) ).toBe( "false" );
				expect( check( form: { SAMLResponse: post( '<LogoutResponse ID="_x" Version="2.0"/>' ) } ) ).toBe( "false" );
			});

			it( "returns false for a LogoutResponse nested in another root element", function() {
				expect( check( form: { SAMLResponse: post( "<wrapper>" & logoutResponse() & "</wrapper>" ) } ) ).toBe( "false" );
				var xml = '<samlp:Response xmlns:samlp="#NS_P#" ID="_r2" Version="2.0" IssueInstant="#now_()#">' & logoutResponse() & '</samlp:Response>';
				expect( check( form: { SAMLResponse: post( xml ) } ) ).toBe( "false" );
			});

			it( "returns false for duplicate or ambiguous SAMLResponse parameters", function() {
				var lr = post( logoutResponse() );
				// Lucee joins a parameter sent twice with a comma
				expect( check( form: { SAMLResponse: lr & "," & lr } ) ).toBe( "false" );
				expect( check( url: { SAMLResponse: redirect( logoutResponse() ) & "," & redirect( logoutResponse() ) } ) ).toBe( "false" );
				// as form field (POST) and URL parameter (Redirect) at the same time
				expect( check( form: { SAMLResponse: lr }, url: { SAMLResponse: redirect( logoutResponse() ) } ) ).toBe( "false" );
			});

			it( "returns false for XML with a DOCTYPE (external entities, entity expansion)", function() {
				var xxe = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
					& logoutResponse( issuer: "&e;" );
				expect( check( form: { SAMLResponse: post( xxe ) } ) ).toBe( "false" );
				var laughs = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
					& logoutResponse( issuer: "&c;" );
				expect( check( url: { SAMLResponse: redirect( laughs ) } ) ).toBe( "false" );
			});

			it( "returns false for oversized messages and decompression bombs", function() {
				var padding = "<!--" & repeatString( "x", 1200000 ) & "-->";
				// HTTP-POST: the encoded parameter is too long
				expect( check( form: { SAMLResponse: post( logoutResponse( extra: padding ) ) } ) ).toBe( "false" );
				// HTTP-Redirect: a few KB compressed, more than 1 MB inflated
				var bomb = redirect( logoutResponse( extra: padding ) );
				expect( len( bomb ) ).toBeLT( 100000 );
				expect( check( url: { SAMLResponse: bomb } ) ).toBe( "false" );
			});

			it( "returns false for an unrelated request", function() {
				expect( check( url: { foo: "bar" }, form: { name: "value" } ) ).toBe( "false" );
			});

			// ---- no side effects -------------------------------------------------------------

			it( "does not change the session, the pending requests or the request parameter", function() {
				var res = check( form: { SAMLResponse: post( logoutResponse() ) }, case: "side-effects" );
				expect( res ).toBe( "RESULT:true|SESSION:KEPT|PENDING:KEPT|PARAM:UNCHANGED" );
			});
		});
	}

	// ---- helpers ---------------------------------------------------------------------------------

	private string function logoutResponse( string prefix = "samlp", string ns = NS_P, string status = SUCCESS, string issuer = "https://idp.lr/realm", string extra = "" ) {
		var p = arguments.prefix;
		return '<#p#:LogoutResponse xmlns:#p#="#arguments.ns#" xmlns:saml="#NS_A#" ID="_lr#replace( createUUID(), "-", "", "all" )#" Version="2.0"'
			& ' IssueInstant="#now_()#" Destination="http://localhost:8888/__lr/slo.cfm" InResponseTo="_req123">'
			& '<saml:Issuer>#arguments.issuer#</saml:Issuer>'
			& '<#p#:Status><#p#:StatusCode Value="#arguments.status#"/></#p#:Status>'
			& arguments.extra
			& '</#p#:LogoutResponse>';
	}

	private string function now_() {
		return dateTimeFormat( dateConvert( "local2utc", now() ), "yyyy-mm-dd'T'HH:nn:ss'Z'" );
	}

	// HTTP-POST binding: base64
	private string function post( required string xml ) {
		return toBase64( arguments.xml, "utf-8" );
	}

	// HTTP-Redirect binding: raw DEFLATE + base64
	private string function redirect( required string xml ) {
		return createObject( "java", "org.lucee.extension.saml.message.SAMLEncoding", "org.lucee.saml.extension" ).deflateBase64( arguments.xml );
	}

	private string function check( struct form = {}, struct url = {}, string case = "" ) {
		var urlArgs = duplicate( arguments.url );
		if ( len( arguments.case ) ) urlArgs.case = arguments.case;
		var res = _internalRequest(
			template: getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLLogoutResponse/index.cfm",
			form: arguments.form,
			url: urlArgs
		);
		return trim( res.filecontent );
	}
}
