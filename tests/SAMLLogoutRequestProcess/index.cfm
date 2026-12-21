<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	B = "org.lucee.saml.extension";
	param name="url.case" default="";
	param name="url.cfg_idp" default="lp-idp";
	param name="url.cfg_sp" default="lp-sp";

	function iso( required date d ) { return dateTimeFormat( dateConvert( "local2utc", arguments.d ), "yyyy-mm-dd'T'HH:nn:ss'Z'" ); }

	function process() {
		try {
			return "OK:" & serializeJSON( ProcessSAMLLogoutRequest( url.cfg_idp, url.cfg_sp ) );
		}
		catch ( any e ) {
			return "ERROR: " & e.message;
		}
	}

	/** builds a LogoutRequest as an IdP would and signs it, see the options below */
	function buildMessage( required struct o ) {
		var settings = createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() );
		var key = createObject( "java", "org.lucee.extension.saml.util.KeystoreUtil", B ).getSigningKey( settings.getSP( o.key ?: "lp-signer" ) );
		var enc = createObject( "java", "org.lucee.extension.saml.message.SAMLEncoding", B );
		var sigUtil = createObject( "java", "org.lucee.extension.saml.message.SignatureUtil", B );
		var xmlUtil = createObject( "java", "org.lucee.extension.saml.util.XMLUtil", B );
		var id = ""; var ns = ""; var p = ""; var issueInstant = ""; var subject = ""; var si = ""; var xml = ""; var result = {}; var signMode = "";
		var doc = ""; var root = ""; var deflated = ""; var rs = ""; var alg = ""; var q = ""; var signer = "";
		for ( var attempt = 1; attempt <= 20; attempt++ ) {
			id = o.id ?: "_lq" & replace( createUUID(), "-", "", "all" );
			ns = o.ns ?: "urn:oasis:names:tc:SAML:2.0:protocol";
			p = o.prefix ?: "samlp";
			issueInstant = o.issueInstantRaw ?: iso( dateAdd( "n", -( o.ageMinutes ?: 0 ), now() ) );
			subject = o.subjectXml ?: "";
			if ( !structKeyExists( o, "subjectXml" ) && len( o.nameId ?: "frank" ) ) {
				subject = '<saml:NameID'
					& ( len( o.nameQualifier ?: "" ) ? ' NameQualifier="#o.nameQualifier#"' : '' )
					& ( len( o.spNameQualifier ?: "" ) ? ' SPNameQualifier="#o.spNameQualifier#"' : '' )
					& ( len( o.nameIdFormat ?: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" ) ? ' Format="#o.nameIdFormat ?: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'#"' : '' )
					& '>#o.nameId ?: "frank"#</saml:NameID>';
			}
			for ( si in ( o.sessionIndexes ?: [ "sess-frank" ] ) ) subject &= '<#p#:SessionIndex>#si#</#p#:SessionIndex>';

			xml = '<#p#:#o.root ?: "LogoutRequest"# xmlns:#p#="#ns#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
				& ( len( o.noId ?: "" ) ? '' : ' ID="#id#"' )
				& ' Version="#o.version ?: "2.0"#" IssueInstant="#issueInstant#"'
				& ( len( o.destination ?: "http://localhost:8888/__lp/slo.cfm" ) ? ' Destination="#o.destination ?: "http://localhost:8888/__lp/slo.cfm"#"' : '' )
				& ( structKeyExists( o, "notOnOrAfterMinutes" ) ? ' NotOnOrAfter="#iso( dateAdd( 'n', o.notOnOrAfterMinutes, now() ) )#"' : '' )
				& '>'
				& ( len( o.issuer ?: "https://idp.lp/realm" ) ? '<saml:Issuer>#o.issuer ?: "https://idp.lp/realm"#</saml:Issuer>' : '' )
				& subject
				& '</#p#:#o.root ?: "LogoutRequest"#>';

			result = { id: id, xml: xml, post: "", redirect: {} };
			signMode = o.sign ?: "post";

			if ( signMode == "post" ) {
				doc = xmlUtil.newDocumentBuilderFactory().newDocumentBuilder().parse(
					createObject( "java", "org.xml.sax.InputSource" ).init( createObject( "java", "java.io.StringReader" ).init( xml ) ) );
				root = doc.getDocumentElement();
				root.setIdAttribute( "ID", true );
				sigUtil.signEnveloped( root, root.getFirstChild(), key );
				result.xml = xmlUtil.toString( doc, false, false );
				result.post = toBase64( result.xml, "utf-8" );
				return result;
			}

			if ( signMode == "none" ) {
				result.post = toBase64( xml, "utf-8" );
				return result;
			}

			// HTTP-Redirect: query string signature over the URL encoded values
			deflated = enc.deflateBase64( xml );
			// _internalRequest leaves values with only these characters unencoded, the signature would not match
			if ( reFind( "^[A-Za-z0-9/*._-]*$", deflated ) ) continue;
			result.redirect[ "SAMLRequest" ] = deflated;
			if ( signMode == "redirect" ) {
				rs = o.relayState ?: "";
				alg = o.sigAlg ?: "http://www.w3.org/2001/04/xmldsig-more##rsa-sha256";
				q = "SAMLRequest=" & enc.urlEncode( deflated ) & ( len( rs ) ? "&RelayState=" & enc.urlEncode( rs ) : "" ) & "&SigAlg=" & enc.urlEncode( alg );
				signer = createObject( "java", "java.security.Signature" ).getInstance( o.jca ?: "SHA256withRSA" );
				signer.initSign( key.privateKey );
				signer.update( charsetDecode( q, "utf-8" ) );
				if ( len( rs ) ) result.redirect[ "RelayState" ] = rs;
				result.redirect[ "SigAlg" ] = alg;
				result.redirect[ "Signature" ] = binaryEncode( signer.sign(), "base64" );
			}
			return result;
		}
		return {};
	}

	switch ( url.case ) {

		// builds a LogoutRequest as an IdP would and signs it (form.opts: JSON)
		case "build":
			writeOutput( serializeJSON( buildMessage( deserializeJSON( form.opts ) ) ) );
			break;

		// positional arguments (default) and named arguments
		case "named":
			try {
				writeOutput( "OK:" & serializeJSON( ProcessSAMLLogoutRequest( sp: url.cfg_sp, idp: url.cfg_idp ) ) );
			}
			catch ( any e ) {
				writeOutput( "ERROR: " & e.message );
			}
			break;

		// the same message twice in one request
		case "twice":
			writeOutput( left( process(), 3 ) & "|" & process() );
			break;

		// wrong number of arguments (compiled at runtime, Lucee checks the argument count when compiling)
		case "arity":
			try {
				evaluate( 'ProcessSAMLLogoutRequest( "lp-idp" )' );
				writeOutput( "no error" );
			}
			catch ( any e ) {
				writeOutput( "ERROR: " & e.message );
			}
			break;

		// IsSAMLLogoutRequest detects the message, ProcessSAMLLogoutRequest validates it
		case "detect":
			writeOutput( "DETECTED:" & IsSAMLLogoutRequest() & "|" & process() );
			break;

		// a login of url.login (SessionIndex url.si) is remembered in the session before the request is processed
		case "session":
			sessionStore = createObject( "java", "org.lucee.extension.saml.message.SessionStore", B );
			sessionStore.put( getPageContext(), "lp-idp", "lp-sp", url.login, url.fmt ?: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", url.si );
			session.appUser = url.login;
			res = process();
			login = sessionStore.get( getPageContext(), "lp-idp", "lp-sp" );
			writeOutput( res
				& "|SAMLLOGIN:" & ( isNull( login ) ? "GONE" : login.NAMEID )
				& "|APPUSER:" & ( session.appUser ?: "GONE" ) );
			break;

		// the validated request kept for the LogoutResponse
		case "context":
			res = process();
			ctx = createObject( "java", "org.lucee.extension.saml.message.LogoutRequestContext", B ).get( getPageContext(), "LP-IDP", "lp-sp" );
			if ( isNull( ctx ) ) {
				writeOutput( res & "|CONTEXT:NONE" );
			}
			else {
				writeOutput( res & "|CONTEXT:" & serializeJSON( {
					requestId: ctx.requestId, idp: ctx.idp, sp: ctx.sp, nameId: ctx.nameId,
					sessionIndexes: arrayToList( ctx.sessionIndexes.toArray(), ";" ), relayState: ctx.relayState,
					binding: ctx.binding.name(), expiresInSeconds: int( ( ctx.expires - createObject( "java", "java.lang.System" ).currentTimeMillis() ) / 1000 )
				} ) );
			}
			break;

		// replay registration from parallel threads: exactly one wins
		case "concurrent":
			store = createObject( "java", "org.lucee.extension.saml.message.RequestStore", B );
			msgId = "_conc" & replace( createUUID(), "-", "", "all" );
			variables.wins = createObject( "java", "java.util.concurrent.atomic.AtomicInteger" ).init( 0 );
			names = [];
			loop from=1 to=10 index="i" {
				arrayAppend( names, "t#i#" );
				thread name="t#i#" action="run" msgId=msgId {
					if ( store.registerReceived( "logout", "lp-idp", "lp-sp", attributes.msgId, 60 ) ) variables.wins.incrementAndGet();
				}
			}
			thread action="join" name=arrayToList( names );
			writeOutput( "WINS:" & variables.wins.get() );
			break;

		default:
			writeOutput( process() );
	}
</cfscript>
