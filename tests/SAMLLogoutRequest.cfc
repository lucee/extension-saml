component extends="org.lucee.cfml.test.LuceeTestCase" labels="saml" {

	variables.NS_P = "urn:oasis:names:tc:SAML:2.0:protocol";
	variables.NS_A = "urn:oasis:names:tc:SAML:2.0:assertion";
	variables.SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";

	function run( testResults, testBox ) {

		describe( "IsSAMLLogoutRequest", function() {

			// ---- recognized ------------------------------------------------------------------

			it( "detects a LogoutRequest sent with the HTTP-POST binding", function() {
				expect( check( form: { SAMLRequest: post( logoutRequest() ) } ) ).toBe( "true" );
			});

			it( "detects a LogoutRequest sent with the HTTP-Redirect binding", function() {
				expect( check( url: { SAMLRequest: redirect( logoutRequest() ), RelayState: "/home.cfm" } ) ).toBe( "true" );
			});

			it( "does not depend on the namespace prefix", function() {
				expect( check( form: { SAMLRequest: post( logoutRequest( prefix: "lo" ) ) } ) ).toBe( "true" );
			});

			it( "accepts the protocol namespace as default namespace", function() {
				var xml = '<LogoutRequest xmlns="#NS_P#" ID="_lq1" Version="2.0" IssueInstant="#now_()#">'
					& '<Issuer xmlns="#NS_A#">https://idp.lq/realm</Issuer>'
					& '<NameID xmlns="#NS_A#">frank</NameID></LogoutRequest>';
				expect( check( url: { SAMLRequest: redirect( xml ) } ) ).toBe( "true" );
			});

			it( "detects a LogoutRequest with NameID and SessionIndex", function() {
				var xml = logoutRequest( sessionIndex: "sess-42" );
				expect( xml ).toInclude( "SessionIndex" );
				expect( check( form: { SAMLRequest: post( xml ) } ) ).toBe( "true" );
			});

			it( "detects a LogoutRequest without the optional SessionIndex", function() {
				var xml = logoutRequest( sessionIndex: "" );
				expect( xml ).notToInclude( "SessionIndex" );
				expect( check( url: { SAMLRequest: redirect( xml ) } ) ).toBe( "true" );
			});

			it( "detects an unsigned LogoutRequest from an unknown issuer without validating it", function() {
				var xml = logoutRequest( issuer: "https://not-configured.example" );
				expect( xml ).notToInclude( "Signature" );
				expect( check( form: { SAMLRequest: post( xml ) } ) ).toBe( "true" );
			});

			it( "detects a signed LogoutRequest (built by GetSAMLLogoutRequest with a signing SP)", function() {
				var xml = check( url: { sp: "lq-sp-signed" }, case: "generate" );
				expect( xml ).toInclude( "SignatureValue" );
				expect( check( form: { SAMLRequest: post( xml ) } ) ).toBe( "true" );
			});

			it( "detects the XML of GetSAMLLogoutRequest sent with either binding", function() {
				var xml = check( url: { sp: "lq-sp" }, case: "generate" );
				expect( xml ).toInclude( "LogoutRequest" );
				expect( check( form: { SAMLRequest: post( xml ) } ) ).toBe( "true" );
				expect( check( url: { SAMLRequest: redirect( xml ) } ) ).toBe( "true" );
			});

			it( "returns the same result on repeated calls", function() {
				expect( check( form: { SAMLRequest: post( logoutRequest() ) }, case: "repeat" ) ).toBe( "true,true,true" );
				expect( check( case: "repeat" ) ).toBe( "false,false,false" );
			});

			// ---- not recognized --------------------------------------------------------------

			it( "returns false without a SAMLRequest parameter", function() {
				expect( check() ).toBe( "false" );
			});

			it( "returns false for an empty SAMLRequest parameter", function() {
				expect( check( form: { SAMLRequest: "" } ) ).toBe( "false" );
				expect( check( url: { SAMLRequest: "  " } ) ).toBe( "false" );
			});

			it( "returns false for invalid base64", function() {
				expect( check( form: { SAMLRequest: "***no base64***" } ) ).toBe( "false" );
				expect( check( url: { SAMLRequest: "***no base64***" } ) ).toBe( "false" );
			});

			it( "returns false for invalid compressed data (HTTP-Redirect)", function() {
				// plain base64 is valid for POST, but not DEFLATE data
				expect( check( url: { SAMLRequest: post( logoutRequest() ) } ) ).toBe( "false" );
				expect( check( url: { SAMLRequest: toBase64( "not deflated at all", "utf-8" ) } ) ).toBe( "false" );
			});

			it( "returns false for malformed XML", function() {
				expect( check( form: { SAMLRequest: post( '<samlp:LogoutRequest xmlns:samlp="#NS_P#" ID="_x">' ) } ) ).toBe( "false" );
				expect( check( form: { SAMLRequest: post( "plain text" ) } ) ).toBe( "false" );
			});

			it( "returns false for an AuthnRequest", function() {
				var xml = '<samlp:AuthnRequest xmlns:samlp="#NS_P#" xmlns:saml="#NS_A#" ID="_a1" Version="2.0" IssueInstant="#now_()#">'
					& '<saml:Issuer>lq-sp-entity</saml:Issuer></samlp:AuthnRequest>';
				expect( check( url: { SAMLRequest: redirect( xml ) } ) ).toBe( "false" );
			});

			it( "returns false for an authentication response", function() {
				var xml = '<samlp:Response xmlns:samlp="#NS_P#" xmlns:saml="#NS_A#" ID="_r1" Version="2.0" IssueInstant="#now_()#">'
					& '<saml:Issuer>https://idp.lq/realm</saml:Issuer><samlp:Status><samlp:StatusCode Value="#SUCCESS#"/></samlp:Status></samlp:Response>';
				expect( check( form: { SAMLRequest: post( xml ) } ) ).toBe( "false" );
			});

			it( "returns false for a LogoutResponse", function() {
				expect( check( form: { SAMLRequest: post( logoutResponse() ) } ) ).toBe( "false" );
			});

			it( "returns false for a LogoutRequest element in another namespace or without namespace", function() {
				expect( check( form: { SAMLRequest: post( logoutRequest( ns: "urn:oasis:names:tc:SAML:1.0:protocol" ) ) } ) ).toBe( "false" );
				expect( check( form: { SAMLRequest: post( '<LogoutRequest ID="_x" Version="2.0"><NameID>frank</NameID></LogoutRequest>' ) } ) ).toBe( "false" );
			});

			it( "returns false for a LogoutRequest nested in another root element", function() {
				expect( check( form: { SAMLRequest: post( "<envelope>" & logoutRequest() & "</envelope>" ) } ) ).toBe( "false" );
				var xml = '<samlp:LogoutResponse xmlns:samlp="#NS_P#" ID="_r2" Version="2.0" IssueInstant="#now_()#">' & logoutRequest() & '</samlp:LogoutResponse>';
				expect( check( url: { SAMLRequest: redirect( xml ) } ) ).toBe( "false" );
			});

			it( "returns false for a LogoutRequest in the SAMLResponse parameter", function() {
				expect( check( form: { SAMLResponse: post( logoutRequest() ) } ) ).toBe( "false" );
				expect( check( url: { SAMLResponse: redirect( logoutRequest() ) } ) ).toBe( "false" );
			});

			it( "returns false for duplicate or ambiguous SAMLRequest parameters", function() {
				var lq = post( logoutRequest() );
				// Lucee joins a parameter sent twice with a comma
				expect( check( form: { SAMLRequest: lq & "," & lq } ) ).toBe( "false" );
				expect( check( url: { SAMLRequest: redirect( logoutRequest() ) & "," & redirect( logoutRequest() ) } ) ).toBe( "false" );
				// as form field (POST) and URL parameter (Redirect) at the same time
				expect( check( form: { SAMLRequest: lq }, url: { SAMLRequest: redirect( logoutRequest() ) } ) ).toBe( "false" );
			});

			it( "returns false for both detectors when SAMLRequest and SAMLResponse are sent together", function() {
				expect( check( form: { SAMLRequest: post( logoutRequest() ), SAMLResponse: post( logoutResponse() ) }, case: "both" ) )
					.toBe( "REQUEST:false|RESPONSE:false" );
				expect( check( url: { SAMLRequest: redirect( logoutRequest() ) }, form: { SAMLResponse: post( logoutResponse() ) }, case: "both" ) )
					.toBe( "REQUEST:false|RESPONSE:false" );
			});

			it( "returns false for XML with a DOCTYPE (external entities, entity expansion)", function() {
				var xxe = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>' & logoutRequest( nameId: "&e;" );
				expect( check( form: { SAMLRequest: post( xxe ) } ) ).toBe( "false" );
				var dtd = '<?xml version="1.0"?><!DOCTYPE r SYSTEM "http://127.0.0.1:1/x.dtd">' & logoutRequest();
				expect( check( url: { SAMLRequest: redirect( dtd ) } ) ).toBe( "false" );
				var laughs = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
					& logoutRequest( nameId: "&c;" );
				expect( check( url: { SAMLRequest: redirect( laughs ) } ) ).toBe( "false" );
			});

			it( "returns false for oversized messages and decompression bombs", function() {
				var padding = "<!--" & repeatString( "x", 1200000 ) & "-->";
				expect( check( form: { SAMLRequest: post( logoutRequest( extra: padding ) ) } ) ).toBe( "false" );
				var bomb = redirect( logoutRequest( extra: padding ) );
				expect( len( bomb ) ).toBeLT( 100000 );
				expect( check( url: { SAMLRequest: bomb } ) ).toBe( "false" );
			});

			it( "returns false for an unrelated request", function() {
				expect( check( url: { page: "2" }, form: { q: "search" } ) ).toBe( "false" );
			});

			// ---- regression and side effects -------------------------------------------------

			it( "leaves IsSAMLLogoutResponse working on its own parameter", function() {
				expect( check( form: { SAMLResponse: post( logoutResponse() ) }, case: "both" ) ).toBe( "REQUEST:false|RESPONSE:true" );
				expect( check( url: { SAMLRequest: redirect( logoutRequest() ) }, case: "both" ) ).toBe( "REQUEST:true|RESPONSE:false" );
			});

			it( "does not change the session, the pending requests or the request parameter", function() {
				var res = check( form: { SAMLRequest: post( logoutRequest() ) }, case: "side-effects" );
				expect( res ).toBe( "RESULT:true|SESSION:KEPT|PENDING:KEPT|PARAM:UNCHANGED" );
			});
		});
	}

	// ---- helpers ---------------------------------------------------------------------------------

	private string function logoutRequest( string prefix = "samlp", string ns = NS_P, string issuer = "https://idp.lq/realm",
			string nameId = "frank", string sessionIndex = "sess-frank", string extra = "" ) {
		var p = arguments.prefix;
		return '<#p#:LogoutRequest xmlns:#p#="#arguments.ns#" xmlns:saml="#NS_A#" ID="_lq#replace( createUUID(), "-", "", "all" )#" Version="2.0"'
			& ' IssueInstant="#now_()#" Destination="http://localhost:8888/__lq/slo.cfm">'
			& '<saml:Issuer>#arguments.issuer#</saml:Issuer>'
			& '<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">#arguments.nameId#</saml:NameID>'
			& ( len( arguments.sessionIndex ) ? '<#p#:SessionIndex>#arguments.sessionIndex#</#p#:SessionIndex>' : '' )
			& arguments.extra
			& '</#p#:LogoutRequest>';
	}

	private string function logoutResponse() {
		return '<samlp:LogoutResponse xmlns:samlp="#NS_P#" xmlns:saml="#NS_A#" ID="_lr#replace( createUUID(), "-", "", "all" )#" Version="2.0"'
			& ' IssueInstant="#now_()#" InResponseTo="_req1"><saml:Issuer>https://idp.lq/realm</saml:Issuer>'
			& '<samlp:Status><samlp:StatusCode Value="#SUCCESS#"/></samlp:Status></samlp:LogoutResponse>';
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
			template: getDirectoryFromPath( contractPath( getCurrentTemplatePath() ) ) & "SAMLLogoutRequest/index.cfm",
			form: arguments.form,
			url: urlArgs
		);
		return trim( res.filecontent );
	}
}
