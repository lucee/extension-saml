<cfscript>
	setting showdebugoutput=false;
	B = "org.lucee.saml.extension";
	PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
	param name="url.case" default="send";
	param name="url.idp" default="lr-idp-post";
	param name="url.sp" default="lr-sp";
	param name="url.sendIdp" default=url.idp;
	param name="url.sendSp" default=url.sp;
	param name="url.si" default="__result__";
	param name="url.pre" default="";

	function context() {
		return createObject( "java", "org.lucee.extension.saml.message.LogoutRequestContext", B ).find( getPageContext(), url.idp, url.sp );
	}

	/**
	 * validates the incoming LogoutRequest, runs the "local logout" (url.pre) and answers it. A sent
	 * response ends the request (the form or the redirect is the output); errors are returned as text.
	 */
	function send() {
		var sessionStore = createObject( "java", "org.lucee.extension.saml.message.SessionStore", B );
		if ( url.pre == "login" || url.pre == "otherlogin" ) {
			sessionStore.put( getPageContext(), url.idp, url.sp, url.pre == "login" ? "frank" : "grace", PERSISTENT, "sess-frank" );
			session.appUser = "app-user";
			request.reportLogin = true;
		}
		var res = "";
		if ( url.pre != "nocontext" ) {
			try {
				res = ProcessSAMLLogoutRequest( url.idp, url.sp );
			}
			catch ( any e ) {
				return "PROCESS-ERROR: " & e.message;
			}
		}
		// the local logout of the application, before the IdP is told it succeeded
		if ( url.pre == "invalidate" ) {
			sessionInvalidate();
			request.reportLogin = true;
		}
		if ( url.pre == "login" && isStruct( res ) && res.CURRENTSESSION ) session.appUser = "logged-out";
		if ( url.pre == "expire" ) {
			var f = context().getClass().getField( "expires" );
			f.setAccessible( true );
			f.setLong( context(), javacast( "long", 0 ) );
		}
		if ( url.pre == "answered" ) context().markAnswered();

		var si = url.si == "__result__" ? ( isStruct( res ) ? res.SESSIONINDEX : "" ) : url.si;
		try {
			if ( len( url.status ?: "" ) ) SendSAMLLogoutResponse( si, url.sendIdp, url.sendSp, { status: url.status, statusMessage: url.statusMessage ?: "" } );
			else if ( url.pre == "named" ) SendSAMLLogoutResponse( sp: url.sendSp, idp: url.sendIdp, sessionIndex: si );
			else SendSAMLLogoutResponse( si, url.sendIdp, url.sendSp );
			return "NOT SENT";
		}
		catch ( any e ) {
			var c = context();
			return "ERROR: " & e.message & "|ANSWERED:" & ( isNull( c ) ? "NONE" : c.isAnswered() );
		}
	}

	/** decodes and verifies a sent LogoutResponse (form.html: POST output, form.location: redirect URL) */
	function inspect() {
		var enc = createObject( "java", "org.lucee.extension.saml.message.SAMLEncoding", B );
		var sigUtil = createObject( "java", "org.lucee.extension.saml.message.SignatureUtil", B );
		var cf = createObject( "java", "java.security.cert.CertificateFactory" ).getInstance( "X.509" );
		var spCert = cf.generateCertificate( createObject( "java", "java.io.FileInputStream" ).init( expandPath( "../SAMLSettings/idp-test.pem" ) ) );
		var result = { xml: "", relayState: "", signed: false, verified: false, verifiedWithOtherCert: false, sigAlg: "" };
		// a certificate of another key: a correct verification must fail with it
		var otherCert = createObject( "java", "org.lucee.extension.saml.util.KeystoreUtil", B ).getSigningKey(
			createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() ).getSP( "lr-untrusted" ) ).certificate;

		if ( len( form.html ?: "" ) ) {
			var m = reFind( 'name="SAMLResponse" value="([^"]+)"', form.html, 1, true );
			result.xml = charsetEncode( binaryDecode( m.match[ 2 ], "base64" ), "utf-8" );
			var doc = createObject( "java", "org.lucee.extension.saml.util.XMLUtil", B ).newDocumentBuilderFactory().newDocumentBuilder().parse(
				createObject( "java", "org.xml.sax.InputSource" ).init( createObject( "java", "java.io.StringReader" ).init( result.xml ) ) );
			var root = doc.getDocumentElement();
			root.setIdAttribute( "ID", true );
			result.signed = find( "Signature", result.xml ) > 0;
			if ( result.signed ) {
				result.verified = sigUtil.verifyEnveloped( root, spCert, true );
				try { result.verifiedWithOtherCert = sigUtil.verifyEnveloped( root, otherCert, true ); } catch ( any e ) { result.verifiedWithOtherCert = false; }
			}
		}
		else {
			var query = listRest( form.location, "?" );
			var raw = sigUtil.rawRedirectParams( query );
			result.xml = enc.inflateBase64( urlDecode( raw.get( "SAMLResponse" ) ) );
			result.relayState = isNull( raw.get( "RelayState" ) ) ? "" : urlDecode( raw.get( "RelayState" ) );
			result.signed = !isNull( raw.get( "Signature" ) );
			if ( result.signed ) {
				result.sigAlg = urlDecode( raw.get( "SigAlg" ) );
				try { sigUtil.verifyRedirect( "SAMLResponse", raw, spCert ); result.verified = true; } catch ( any e ) { result.verified = false; }
				try { sigUtil.verifyRedirect( "SAMLResponse", raw, otherCert ); result.verifiedWithOtherCert = true; } catch ( any e ) { result.verifiedWithOtherCert = false; }
			}
		}
		return serializeJSON( result );
	}

	switch ( url.case ) {
		case "inspect":
			content reset=true type="text/plain";
			writeOutput( inspect() );
			break;
		case "arity":
			content reset=true type="text/plain";
			try {
				evaluate( 'SendSAMLLogoutResponse( "x", "lr-idp-post" )' );
				writeOutput( "no error" );
			}
			catch ( any e ) {
				writeOutput( "ERROR: " & e.message );
			}
			break;
		default:
			out = send();
			content reset=true type="text/plain";
			writeOutput( out );
	}
</cfscript>
