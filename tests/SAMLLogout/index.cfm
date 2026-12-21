<cfscript>
	setting showdebugoutput=false;
	B = "org.lucee.saml.extension";
	param name="url.case" default="";

	switch ( url.case ) {
		// LogoutRequest XML as built by the builder
		case "xml":
			content reset=true type="text/plain";
			settings = createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() );
			doc = createObject( "java", "org.lucee.extension.saml.message.LogoutRequestBuilder", B )
				.build( settings.getIdP( "slo-idp-redirect" ), settings.getSP( "slo-sp" ), "alice", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", "sess-123" );
			writeOutput( createObject( "java", "org.lucee.extension.saml.util.XMLUtil", B ).toString( doc, false, false ) );
			break;

		// explicit nameId, POST binding: the auto-posted form is the output
		case "post":
			InitSAMLLogoutRequest({ idp: { name: "slo-idp-post" }, sp: { name: "slo-sp" }, nameId: "alice", sessionIndex: "sess-123", relayState: "bye.cfm" });
			break;

		// signed POST
		case "post-signed":
			InitSAMLLogoutRequest({ idp: "slo-idp-post", sp: "slo-sp-signed", nameId: "alice" });
			break;

		// login remembered in the session (as ProcessSAMLResponse does)
		case "session":
			createObject( "java", "org.lucee.extension.saml.message.SessionStore", B )
				.put( getPageContext(), "slo-idp-post", "slo-sp", "bob", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", "sess-bob" );
			InitSAMLLogoutRequest({ idp: "slo-idp-post", sp: "slo-sp" });
			break;

		// errors
		case "no-login":
			content reset=true type="text/plain";
			try { InitSAMLLogoutRequest({ idp: "slo-idp-redirect", sp: "slo-sp" }); }
			catch ( any e ) { writeOutput( "REJECTED: " & e.message ); }
			break;
		case "no-slo-url":
			content reset=true type="text/plain";
			try { InitSAMLLogoutRequest({ idp: "slo-idp-nourl", sp: "slo-sp", nameId: "alice" }); }
			catch ( any e ) { writeOutput( "REJECTED: " & e.message ); }
			break;

		// InitSAMLLogoutRequest passes the NameID qualifiers through the shared builder
		case "post-qualifiers":
			InitSAMLLogoutRequest({ idp: "slo-idp-post", sp: "slo-sp", nameId: "alice", nameIdQualifier: "https://idp.slo/realm", spNameIdQualifier: "slo-sp-entity" });
			break;

		// ---- GetSAMLLogoutRequest ----------------------------------------------------------------
		case "get-explicit":
			content reset=true type="text/plain";
			writeOutput( GetSAMLLogoutRequest({ idp: { name: "slo-idp-redirect" }, sp: { name: "slo-sp" }, nameId: "carol", sessionIndex: "sess-carol" }) );
			break;

		case "get-qualifiers":
			content reset=true type="text/plain";
			writeOutput( GetSAMLLogoutRequest({
				idp: "slo-idp-redirect", sp: "slo-sp", nameId: "carol",
				nameIdFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
				nameIdQualifier: "https://idp.slo/realm", spNameIdQualifier: "slo-sp-entity"
			}) );
			break;

		// login remembered by ProcessSAMLResponse; the function must not remove it
		case "get-session":
			content reset=true type="text/plain";
			sessionStore = createObject( "java", "org.lucee.extension.saml.message.SessionStore", B );
			sessionStore.put( getPageContext(), "slo-idp-redirect", "slo-sp", "dave", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", "sess-dave" );
			xml = GetSAMLLogoutRequest({ idp: "SLO-IDP-REDIRECT", sp: "Slo-Sp" });
			writeOutput( xml & chr( 10 ) & "SESSION:" & ( isNull( sessionStore.get( getPageContext(), "slo-idp-redirect", "slo-sp" ) ) ? "GONE" : "KEPT" ) );
			break;

		case "get-ids":
			content reset=true type="text/plain";
			ids = [];
			loop times=3 {
				arrayAppend( ids, xmlParse( GetSAMLLogoutRequest({ idp: "slo-idp-redirect", sp: "slo-sp", nameId: "carol" }) ).xmlRoot.xmlAttributes.ID );
			}
			writeOutput( arrayToList( ids ) );
			break;

		// POST binding + signing SP: enveloped signature, verified with the SP certificate
		case "get-signed-post":
			content reset=true type="text/plain";
			xml = GetSAMLLogoutRequest({ idp: "slo-idp-post", sp: "slo-sp-signed", nameId: "carol" });
			spCfg = createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() ).getSP( "slo-sp-signed" );
			cert = createObject( "java", "org.lucee.extension.saml.util.KeystoreUtil", B ).getSigningKey( spCfg ).certificate;
			dom = createObject( "java", "org.lucee.extension.saml.util.XMLUtil", B ).newDocumentBuilderFactory().newDocumentBuilder()
				.parse( createObject( "java", "org.xml.sax.InputSource" ).init( createObject( "java", "java.io.StringReader" ).init( xml ) ) );
			root = dom.getDocumentElement();
			root.setIdAttribute( "ID", true );
			valid = createObject( "java", "org.lucee.extension.saml.message.SignatureUtil", B ).verifyEnveloped( root, cert, true );
			writeOutput( xml & chr( 10 ) & "VALID:" & valid );
			break;

		// REDIRECT binding: the signature belongs to the query string, the XML stays unsigned
		case "get-signed-redirect":
			content reset=true type="text/plain";
			writeOutput( GetSAMLLogoutRequest({ idp: "slo-idp-redirect", sp: "slo-sp-signed", nameId: "carol" }) );
			break;

		case "get-escape":
			content reset=true type="text/plain";
			writeOutput( GetSAMLLogoutRequest({ idp: "slo-idp-redirect", sp: "slo-sp", nameId: 'a<b>&"c''d', sessionIndex: "x]]>y" }) );
			break;

		// no redirect, no abort, the request id is not registered, the session login stays
		case "get-no-side-effects":
			content reset=true type="text/plain";
			sessionStore = createObject( "java", "org.lucee.extension.saml.message.SessionStore", B );
			sessionStore.put( getPageContext(), "slo-idp-post", "slo-sp", "erin", "", "sess-erin" );
			xml = GetSAMLLogoutRequest({ idp: "slo-idp-post", sp: "slo-sp", relayState: "ignored.cfm" });
			id = xmlParse( xml ).xmlRoot.xmlAttributes.ID;
			registered = createObject( "java", "org.lucee.extension.saml.message.RequestStore", B ).consume( id );
			writeOutput( "CONTINUED"
				& "|REGISTERED:" & ( isNull( registered ) ? "NO" : "YES" )
				& "|SESSION:" & ( isNull( sessionStore.get( getPageContext(), "slo-idp-post", "slo-sp" ) ) ? "GONE" : "KEPT" )
				& "|STATUS:" & getPageContext().getResponse().getStatus()
				& "|LOCATION:" & ( getPageContext().getResponse().getHeader( "Location" ) ?: "" ) );
			break;

		// errors
		case "get-unknown-idp":
		case "get-unknown-sp":
		case "get-missing-idp":
		case "get-missing-sp":
		case "get-no-slo-url":
		case "get-no-login":
			content reset=true type="text/plain";
			opts = {
				"get-unknown-idp": { idp: "nope", sp: "slo-sp", nameId: "carol" },
				"get-unknown-sp":  { idp: "slo-idp-redirect", sp: "nope", nameId: "carol" },
				"get-missing-idp": { sp: "slo-sp", nameId: "carol" },
				"get-missing-sp":  { idp: { name: "slo-idp-redirect" }, nameId: "carol" },
				"get-no-slo-url":  { idp: "slo-idp-nourl", sp: "slo-sp", nameId: "carol" },
				"get-no-login":    { idp: "slo-idp-redirect", sp: "slo-sp" }
			};
			try { writeOutput( "ACCEPTED: " & GetSAMLLogoutRequest( opts[ url.case ] ) ); }
			catch ( any e ) { writeOutput( "REJECTED: " & e.message ); }
			break;
	}
</cfscript>
