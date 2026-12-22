<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	include "_builder.cfm";

	id = run( "1 valid signed assertion           " );
	run( "2 replay of the same response       ", { reqId: id, reuse: true } );
	run( "3 NameID changed after signing      ", { tamper: "admin" } );
	run( "4 unsigned response                 ", { signAssertion: false } );
	run( "5 only response signed (wantAssertionsSigned)", { signAssertion: false, signResponse: true } );
	run( "6 wrong audience                    ", { audience: "other-app" } );
	run( "7 wrong issuer                      ", { issuer: "https://evil.example" } );
	run( "8 wrong destination                 ", { destination: "http://evil/acs.cfm" } );
	run( "9 expired assertion                 ", { validMinutes: -10 } );
	run( "10 unknown request (not sent by us) ", { reqId: "_never-sent", reuse: true } );
	run( "11 unsolicited, IdP-initiated off   ", {}, "e2e-sp", false );
	run( "12 unsolicited, IdP-initiated on    ", {}, "e2e-sp-unsolicited", false );
	run( "13 IdP status AuthnFailed           ", { status: "urn:oasis:names:tc:SAML:2.0:status:Responder" } );
	run( "14 response + assertion signed      ", { signResponse: true } );

	// IdP initiated: the same response twice (no request to use up, the assertion ID must be remembered)
	unsolicited = buildResponse( {} );
	run( "15 unsolicited response             ", { xml: unsolicited }, "e2e-sp-unsolicited", false );
	run( "16 unsolicited response replayed    ", { xml: unsolicited }, "e2e-sp-unsolicited", false );
	run( "17 form field and URL parameter     ", { alsoUrl: true } );
	run( "18 SAMLResponse sent twice          ", { payload: toBase64( buildResponse( {} ), "utf-8" ) & "," & toBase64( buildResponse( {} ), "utf-8" ) } );
	run( "19 DOCTYPE / external entity        ", { payload: toBase64( '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&x;</samlp:Response>', "utf-8" ) } );
	run( "20 invalid base64                   ", { payload: "%%%not-base64%%%" } );
	// a response to a request of another SP must not use that request up
	otherReq = "_req" & replace( createUUID(), "-", "", "all" );
	run( "21 request of another SP            ", { reqId: otherReq, registerFor: "e2e-sp-unsolicited" } );
	run( "22 same request, right SP           ", { reqId: otherReq, reuse: true }, "e2e-sp-unsolicited" );
	run( "23 duplicate ID (wrapping)          ", { duplicateId: true } );
	run( "24 signed with an untrusted key     ", { untrusted: true } );
	run( "25 RelayState sent twice            ", { relayState: [ "/a", "/b" ] } );
	// encrypted assertions (decrypted with the key of the SP keystore)
	run( "26 encrypted assertion aes128-gcm   ", { encrypt: "gcm" } );
	run( "27 encrypted, aes256-cbc, resp signed", { encrypt: "cbc", signResponse: true } );
	run( "28 encrypted for another key        ", { encrypt: "gcm", encryptForUntrusted: true } );
	run( "29 encrypted and plain assertion    ", { encrypt: "gcm", replaceFrom: "</samlp:Status>",
		replaceTo: '</samlp:Status><saml:Assertion ID="_plain" Version="2.0" IssueInstant="2020-01-01T00:00:00Z"><saml:Issuer>https://idp.e2e/realm</saml:Issuer></saml:Assertion>' } );
	// login responses are checked as strictly as logout messages: no SHA-1
	run( "30 SHA-1 signature algorithm        ", { replaceFrom: "http://www.w3.org/2001/04/xmldsig-more##rsa-sha256", replaceTo: "http://www.w3.org/2000/09/xmldsig##rsa-sha1" } );
	run( "31 SHA-1 digest algorithm           ", { replaceFrom: "http://www.w3.org/2001/04/xmlenc##sha256", replaceTo: "http://www.w3.org/2000/09/xmldsig##sha1" } );

	// requestStore "cache": the request is kept in the cache (not in memory of this node), so any node of a cluster can answer it
	cacheSp = createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() ).getSP( "e2e-sp-cache" );
	cacheReq = "_req" & replace( createUUID(), "-", "", "all" );
	// entries are counted relative to the start: remembered assertion IDs of earlier runs can still be in the cache
	cacheBase = cacheCount( "samlrequests" );
	store.of( cacheSp ).put( cacheReq, "e2e-idp", "e2e-sp-cache", 600 );
	cachedAfterPut = cacheCount( "samlrequests" ) - cacheBase;
	inMemory = !isNull( store.consume( cacheReq ) );
	writeOutput( "32 cache store registered           -> ADDED=#cachedAfterPut# MEMORY=#inMemory ? 'YES' : 'NO'#" & chr( 10 ) );
	run( "33 response via cache store         ", { reqId: cacheReq, reuse: true, relayState: "" }, "e2e-sp-cache" );
	writeOutput( "34 after the login                  -> ADDED=#cacheCount( 'samlrequests' ) - cacheBase#" & chr( 10 ) );
	run( "35 same request again (cache store) ", { reqId: cacheReq, reuse: true, relayState: "" }, "e2e-sp-cache" );

	// RelayState: the value stored with the request is returned, never the one in the response
	run( "36 RelayState changed on the way    ", { storedRelayState: "/home.cfm", relayState: "https://evil.example/" } );
	run( "37 RelayState not returned by IdP   ", { storedRelayState: "/home.cfm", relayState: "" } );
	// unsolicited: only a relative URL is returned
	for ( rs in [ [ "38", "https://evil.example/" ], [ "39", "//evil.example/x" ], [ "40", "javascript:alert(1)" ], [ "41", "/\evil.example" ], [ "42", "/home.cfm?a=b:c" ] ] ) {
		run( "#rs[ 1 ]# unsolicited RelayState #rs[ 2 ]#", { relayState: rs[ 2 ] }, "e2e-sp-unsolicited", false );
	}

	// required by the web browser SSO profile
	run( "43 no AudienceRestriction           ", { audienceRestriction: false } );
	run( "44 no AudienceRestriction, unsolicited", { audienceRestriction: false }, "e2e-sp-unsolicited", false );
	run( "45 no expiry (NotOnOrAfter)         ", { expiry: false } );
	run( "46 valid for two days               ", { validMinutes: 2 * 24 * 60 } );
	run( "47 bearer without Recipient         ", { recipient: "" } );
	run( "48 SAML version 1.1                 ", { version: "1.1" } );
	run( "49 signed response, no Destination  ", { destination: "", signResponse: true } );
	run( "50 unsigned response, no Destination", { destination: "" } );

	// failure status: only returned from a signed response
	run( "51 IdP status, response signed      ", { status: "urn:oasis:names:tc:SAML:2.0:status:Responder", signResponse: true, storedRelayState: "/back.cfm", relayState: "" } );

	// encryption: no RSA PKCS#1 v1.5, AES-CBC only with a signed response
	run( "52 encrypted aes256-cbc, resp unsigned", { encrypt: "cbc" } );
	run( "53 encrypted key with rsa-1_5       ", { encrypt: "gcm", keyTransport: "rsa15" } );
</cfscript>
