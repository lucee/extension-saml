<cfscript>
	setting showdebugoutput=false;
	B = "org.lucee.saml.extension";
	param name="url.case" default="";
	FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

	function iso( required date d ) { return dateTimeFormat( dateConvert( "local2utc", arguments.d ), "yyyy-mm-dd'T'HH:nn:ss'Z'" ); }
	function sessionStore() { return createObject( "java", "org.lucee.extension.saml.message.SessionStore", B ); }

	switch ( url.case ) {
		// what ProcessSAMLResponse does after a successful login (SessionStore.put), plus the application's own flag
		case "login":
			content reset=true type="text/plain";
			sessionStore().put( getPageContext(), "lc-idp", "lc-sp", url.user, FORMAT, url.si );
			session.appUser = url.user;
			writeOutput( "LOGGEDIN" );
			break;

		case "state":
			content reset=true type="text/plain";
			login = sessionStore().get( getPageContext(), "lc-idp", "lc-sp" );
			writeOutput( "LOGIN:" & ( isNull( login ) ? "NONE" : login.NAMEID & "/" & login.SESSIONINDEX ) & "|APPUSER:" & ( session.appUser ?: "NONE" ) );
			break;

		// SP initiated logout of the login remembered in the session (POST binding: the form is the output)
		case "logout":
			try {
				opts = { idp: "lc-idp", sp: "lc-sp" };
				if ( len( url.lifetime ?: "" ) ) opts.lifetime = url.lifetime;
				InitSAMLLogoutRequest( opts );
			}
			catch ( any e ) {
				content reset=true type="text/plain";
				writeOutput( "ERROR: " & e.message );
			}
			break;

		// a LogoutResponse of the IdP for form.inResponseTo, signed (HTTP-POST) with the IdP key
		case "build":
			content reset=true type="text/plain";
			settings = createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() );
			key = createObject( "java", "org.lucee.extension.saml.util.KeystoreUtil", B ).getSigningKey( settings.getSP( "lc-signer" ) );
			xmlUtil = createObject( "java", "org.lucee.extension.saml.util.XMLUtil", B );
			xml = '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
				& ' ID="_lc#replace( createUUID(), "-", "", "all" )#" Version="2.0" IssueInstant="#iso( now() )#"'
				& ' Destination="#xmlFormat( "http://localhost:8888/__lc/slo.cfm" )#" InResponseTo="#xmlFormat( form.inResponseTo )#">'
				& '<saml:Issuer>https://idp.lc/realm</saml:Issuer>'
				& '<samlp:Status><samlp:StatusCode Value="#xmlFormat( form.status )#"/></samlp:Status>'
				& '</samlp:LogoutResponse>';
			doc = xmlUtil.newDocumentBuilderFactory().newDocumentBuilder().parse(
				createObject( "java", "org.xml.sax.InputSource" ).init( createObject( "java", "java.io.StringReader" ).init( xml ) ) );
			root = doc.getDocumentElement();
			root.setIdAttribute( "ID", true );
			createObject( "java", "org.lucee.extension.saml.message.SignatureUtil", B ).signEnveloped( root, root.getFirstChild(), key );
			writeOutput( toBase64( xmlUtil.toString( doc, false, false ), "utf-8" ) );
			break;

		// the SLO URL of the SP receiving the LogoutResponse
		case "respond":
			content reset=true type="text/plain";
			try {
				writeOutput( "OK:" & serializeJSON( ProcessSAMLResponse( "lc-idp", "lc-sp" ) ) );
			}
			catch ( any e ) {
				writeOutput( "ERROR: " & e.message );
			}
			break;
	}
</cfscript>
