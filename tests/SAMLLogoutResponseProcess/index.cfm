<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	B = "org.lucee.saml.extension";
	param name="url.case" default="";
	param name="url.cfg_idp" default="lrp-idp";
	param name="url.cfg_sp" default="lrp-sp";

	function iso( required date d ) { return dateTimeFormat( dateConvert( "local2utc", arguments.d ), "yyyy-mm-dd'T'HH:nn:ss'Z'" ); }
	function store() { return createObject( "java", "org.lucee.extension.saml.message.RequestStore", B ); }

	function process() {
		try {
			return "OK:" & serializeJSON( ProcessSAMLResponse( url.cfg_idp, url.cfg_sp ) );
		}
		catch ( any e ) {
			return "ERROR: " & e.message;
		}
	}

	/** builds a LogoutResponse as the IdP would and signs it (o.sign: post, redirect, none) */
	function buildMessage( required struct o ) {
		var settings = createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() );
		var key = createObject( "java", "org.lucee.extension.saml.util.KeystoreUtil", B ).getSigningKey( settings.getSP( o.key ?: "lrp-signer" ) );
		var enc = createObject( "java", "org.lucee.extension.saml.message.SAMLEncoding", B );
		var sigUtil = createObject( "java", "org.lucee.extension.saml.message.SignatureUtil", B );
		var xmlUtil = createObject( "java", "org.lucee.extension.saml.util.XMLUtil", B );
		var id = ""; var xml = ""; var status = ""; var result = {}; var doc = ""; var root = ""; var deflated = ""; var rs = ""; var alg = ""; var q = ""; var signer = "";
		var signMode = o.sign ?: "post";
		for ( var attempt = 1; attempt <= 20; attempt++ ) {
			id = o.id ?: "_lr" & replace( createUUID(), "-", "", "all" );
			status = '<samlp:StatusCode Value="#o.status ?: "urn:oasis:names:tc:SAML:2.0:status:Success"#"'
				& ( len( o.nestedStatus ?: "" ) ? '><samlp:StatusCode Value="#o.nestedStatus#"/></samlp:StatusCode>' : '/>' )
				& ( len( o.statusMessage ?: "" ) ? '<samlp:StatusMessage>#o.statusMessage#</samlp:StatusMessage>' : '' );
			xml = '<samlp:#o.root ?: "LogoutResponse"# xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
				& ( len( o.noId ?: "" ) ? '' : ' ID="#id#"' )
				& ' Version="#o.version ?: "2.0"#" IssueInstant="#o.issueInstantRaw ?: iso( dateAdd( "n", -( o.ageMinutes ?: 0 ), now() ) )#"'
				& ( len( o.destination ?: "http://localhost:8888/__lrp/slo.cfm" ) ? ' Destination="#o.destination ?: "http://localhost:8888/__lrp/slo.cfm"#"' : '' )
				& ( len( o.inResponseTo ?: "" ) ? ' InResponseTo="#o.inResponseTo#"' : '' )
				& '>'
				& ( len( o.issuer ?: "https://idp.lrp/realm" ) ? '<saml:Issuer>#o.issuer ?: "https://idp.lrp/realm"#</saml:Issuer>' : '' )
				& ( o.statusXml ?: '<samlp:Status>#status#</samlp:Status>' )
				& ( o.extraXml ?: "" )
				& '</samlp:#o.root ?: "LogoutResponse"#>';
			result = { id: id, xml: xml, post: "", redirect: {} };

			if ( signMode == "post" ) {
				doc = xmlUtil.newDocumentBuilderFactory().newDocumentBuilder().parse(
					createObject( "java", "org.xml.sax.InputSource" ).init( createObject( "java", "java.io.StringReader" ).init( xml ) ) );
				root = doc.getDocumentElement();
				root.setIdAttribute( "ID", true );
				sigUtil.signEnveloped( root, root.getFirstChild(), key );
				result.xml = xmlUtil.toString( doc, false, false );
				if ( len( o.tamperFrom ?: "" ) ) result.xml = replace( result.xml, o.tamperFrom, o.tamperTo );
				result.post = toBase64( result.xml, "utf-8" );
				return result;
			}
			if ( signMode == "none" ) {
				result.post = toBase64( xml, "utf-8" );
				return result;
			}
			deflated = enc.deflateBase64( xml );
			// _internalRequest leaves values with only these characters unencoded, the signature would not match
			if ( reFind( "^[A-Za-z0-9/*._-]*$", deflated ) ) continue;
			result.redirect[ "SAMLResponse" ] = deflated;
			if ( signMode == "redirect" ) {
				rs = o.relayState ?: "";
				alg = o.sigAlg ?: "http://www.w3.org/2001/04/xmldsig-more##rsa-sha256";
				q = "SAMLResponse=" & enc.urlEncode( deflated ) & ( len( rs ) ? "&RelayState=" & enc.urlEncode( rs ) : "" ) & "&SigAlg=" & enc.urlEncode( alg );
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
		// a LogoutRequest this server sent (as InitSAMLLogoutRequest does): url.type, url.rs
		case "pending":
			reqId = "_req" & replace( createUUID(), "-", "", "all" );
			store().put( url.type ?: "logout", reqId, url.cfg_idp, url.cfg_sp, 600, url.rs ?: "" );
			writeOutput( reqId );
			break;
		case "build":
			writeOutput( serializeJSON( buildMessage( deserializeJSON( form.opts ) ) ) );
			break;
		case "detect":
			writeOutput( "DETECTED:" & IsSAMLLogoutResponse() & "|" & process() );
			break;
		// a pending request used up by parallel threads: exactly one gets it
		case "concurrent":
			reqId = "_conc" & replace( createUUID(), "-", "", "all" );
			store().put( "logout", reqId, "lrp-idp", "lrp-sp", 600 );
			variables.wins = createObject( "java", "java.util.concurrent.atomic.AtomicInteger" ).init( 0 );
			names = [];
			loop from=1 to=10 index="i" {
				arrayAppend( names, "t#i#" );
				thread name="t#i#" action="run" reqId=reqId {
					if ( !isNull( store().consume( attributes.reqId, "logout", "lrp-idp", "lrp-sp" ) ) ) variables.wins.incrementAndGet();
				}
			}
			thread action="join" name=arrayToList( names );
			writeOutput( "WINS:" & variables.wins.get() );
			break;
		default:
			writeOutput( process() );
	}
</cfscript>
