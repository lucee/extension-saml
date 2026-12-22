<cfscript>
	// shared by index.cfm and login.cfm: builds SAML responses like an IdP and runs ProcessSAMLResponse
	B = "org.lucee.saml.extension";
	store = createObject( "java", "org.lucee.extension.saml.message.RequestStore", B );
	sigUtil = createObject( "java", "org.lucee.extension.saml.message.SignatureUtil", B );
	xmlUtil = createObject( "java", "org.lucee.extension.saml.util.XMLUtil", B );
	spCfg = createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() ).getSP( "e2e-sp" );
	key = createObject( "java", "org.lucee.extension.saml.util.KeystoreUtil", B ).getSigningKey( spCfg );
	untrustedKey = createObject( "java", "org.lucee.extension.saml.util.KeystoreUtil", B ).getSigningKey(
		createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() ).getSP( "e2e-untrusted" ) );

	function iso( d ) { return dateTimeFormat( dateConvert( "local2utc", d ), "yyyy-mm-dd'T'HH:nn:ss'Z'" ); }

	/** builds a SAML Response like Keycloak does, signs the assertion (and optionally the response) */
	function buildResponse( struct o = {} ) {
		var reqId = o.reqId ?: "";
		var now = now();
		var aid = "_a" & replace( createUUID(), "-", "", "all" );
		var rid = "_r" & replace( createUUID(), "-", "", "all" );
		var destination = o.destination ?: "http://localhost:8888/__e2e/acs.cfm";
		var recipient = o.recipient ?: "http://localhost:8888/__e2e/acs.cfm";
		var expiry = iso( dateAdd( 'n', o.validMinutes ?: 5, now ) );
		var x = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="#rid#" Version="#o.version ?: '2.0'#" IssueInstant="#iso(now)#"'
			& ( len( destination ) ? ' Destination="#destination#"' : '' )
			& ( len( reqId ) ? ' InResponseTo="#reqId#"' : '' ) & '>'
			& '<saml:Issuer>https://idp.e2e/realm</saml:Issuer>'
			& '<samlp:Status><samlp:StatusCode Value="#o.status ?: 'urn:oasis:names:tc:SAML:2.0:status:Success'#"/></samlp:Status>'
			& '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="#aid#" Version="2.0" IssueInstant="#iso(now)#">'
			& '<saml:Issuer>#o.issuer ?: "https://idp.e2e/realm"#</saml:Issuer>'
			& '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">alice</saml:NameID>'
			& '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData'
			& ( len( recipient ) ? ' Recipient="#recipient#"' : '' )
			& ( ( o.expiry ?: true ) ? ' NotOnOrAfter="#expiry#"' : '' )
			& ( len( reqId ) ? ' InResponseTo="#reqId#"' : '' ) & '/></saml:SubjectConfirmation></saml:Subject>'
			& '<saml:Conditions NotBefore="#iso( dateAdd( 'n', -1, now ) )#"' & ( ( o.expiry ?: true ) ? ' NotOnOrAfter="#expiry#"' : '' ) & '>'
			& ( ( o.audienceRestriction ?: true ) ? '<saml:AudienceRestriction><saml:Audience>#o.audience ?: "e2e-sp-entity"#</saml:Audience></saml:AudienceRestriction>' : '' )
			& '</saml:Conditions>'
			& '<saml:AuthnStatement AuthnInstant="#iso(now)#" SessionIndex="sess-123"/>'
			& '<saml:AttributeStatement>'
			& '<saml:Attribute Name="email"><saml:AttributeValue>alice@example.com</saml:AttributeValue></saml:Attribute>'
			& '<saml:Attribute Name="Role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute>'
			& '<saml:Attribute Name="Role"><saml:AttributeValue>user</saml:AttributeValue></saml:Attribute>'
			& '</saml:AttributeStatement></saml:Assertion></samlp:Response>';

		var dbf = createObject( "java", "javax.xml.parsers.DocumentBuilderFactory" ).newInstance();
		dbf.setNamespaceAware( true );
		var doc = dbf.newDocumentBuilder().parse( createObject( "java", "org.xml.sax.InputSource" ).init( createObject( "java", "java.io.StringReader" ).init( x ) ) );
		var resp = doc.getDocumentElement();
		resp.setIdAttribute( "ID", true );
		var assertion = resp.getElementsByTagNameNS( "urn:oasis:names:tc:SAML:2.0:assertion", "Assertion" ).item( 0 );
		assertion.setIdAttribute( "ID", true );
		var k = ( o.untrusted ?: false ) ? untrustedKey : key;
		if ( o.signAssertion ?: true ) sigUtil.signEnveloped( assertion, assertion.getElementsByTagNameNS( "urn:oasis:names:tc:SAML:2.0:assertion", "Issuer" ).item( 0 ), k );
		// like an IdP that encrypts for the SP: the signed assertion becomes an EncryptedAssertion (the response signature covers it)
		if ( len( o.encrypt ?: "" ) ) encryptAssertion( dbf, doc, assertion, o.encrypt, ( o.encryptForUntrusted ?: false ) ? untrustedKey.certificate : key.certificate, o.keyTransport ?: "oaep" );
		if ( o.signResponse ?: false ) sigUtil.signEnveloped( resp, resp.getElementsByTagNameNS( "urn:oasis:names:tc:SAML:2.0:assertion", "Issuer" ).item( 0 ), k );
		var out = xmlUtil.toString( doc, false, false );
		if ( len( o.tamper ?: "" ) ) out = replace( out, ">alice<", ">" & o.tamper & "<" );
		// relabel an algorithm of the (SHA-256) signature, e.g. to SHA-1
		if ( len( o.replaceFrom ?: "" ) ) {
			if ( !find( o.replaceFrom, out ) ) throw( message="test setup: [#o.replaceFrom#] not found in the response" );
			out = replace( out, o.replaceFrom, o.replaceTo );
		}
		// signature wrapping: a second element with the ID of the response
		if ( o.duplicateId ?: false ) out = replace( out, "</samlp:Response>", '<samlp:Extensions><saml:Assertion ID="#rid#"/></samlp:Extensions></samlp:Response>' );
		return out;
	}

	/**
	 * XML Encryption of the assertion (SAML core 6.2): random AES key, the key encrypted with RSA-OAEP for
	 * the certificate of the SP. mode "gcm" = aes128-gcm (xmlenc11), "cbc" = aes256-cbc (xmlenc)
	 */
	function encryptAssertion( dbf, doc, assertion, string mode, cert, string keyTransport = "oaep" ) {
		var single = dbf.newDocumentBuilder().newDocument();
		single.appendChild( single.importNode( assertion, true ) );
		var plain = charsetDecode( xmlUtil.toString( single, false, false ), "utf-8" );

		var Cipher = createObject( "java", "javax.crypto.Cipher" );
		var kg = createObject( "java", "javax.crypto.KeyGenerator" ).getInstance( "AES" );
		var data = "";
		var alg = "";
		if ( mode == "gcm" ) {
			kg.init( 128 );
			var sk = kg.generateKey();
			var iv = binaryDecode( left( hash( createUUID(), "SHA-256" ), 24 ), "hex" ); // 12 bytes
			var c = Cipher.getInstance( "AES/GCM/NoPadding" );
			c.init( 1, sk, createObject( "java", "javax.crypto.spec.GCMParameterSpec" ).init( 128, iv ) );
			alg = "http://www.w3.org/2009/xmlenc11##aes128-gcm";
		}
		else {
			kg.init( 256 );
			var sk = kg.generateKey();
			var iv = binaryDecode( left( hash( createUUID(), "SHA-256" ), 32 ), "hex" ); // 16 bytes
			var c = Cipher.getInstance( "AES/CBC/PKCS5Padding" );
			c.init( 1, sk, createObject( "java", "javax.crypto.spec.IvParameterSpec" ).init( iv ) );
			alg = "http://www.w3.org/2001/04/xmlenc##aes256-cbc";
		}
		// IV first, then the ciphertext (with the GCM tag at the end)
		data = binaryDecode( binaryEncode( iv, "hex" ) & binaryEncode( c.doFinal( plain ), "hex" ), "hex" );

		// rsa15: RSA PKCS#1 v1.5, which the SP must refuse
		var rsa = Cipher.getInstance( keyTransport == "rsa15" ? "RSA/ECB/PKCS1Padding" : "RSA/ECB/OAEPWithSHA-1AndMGF1Padding" );
		rsa.init( 1, cert.getPublicKey() );
		var wrapped = rsa.doFinal( sk.getEncoded() );

		var x = '<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
			& '<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc##" Type="http://www.w3.org/2001/04/xmlenc##Element">'
			& '<xenc:EncryptionMethod Algorithm="#alg#"/>'
			& '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig##"><xenc:EncryptedKey>'
			& '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc###keyTransport == "rsa15" ? "rsa-1_5" : "rsa-oaep-mgf1p"#"/>'
			& '<xenc:CipherData><xenc:CipherValue>#toBase64( wrapped )#</xenc:CipherValue></xenc:CipherData>'
			& '</xenc:EncryptedKey></ds:KeyInfo>'
			& '<xenc:CipherData><xenc:CipherValue>#toBase64( data )#</xenc:CipherValue></xenc:CipherData>'
			& '</xenc:EncryptedData></saml:EncryptedAssertion>';
		var encDoc = dbf.newDocumentBuilder().parse( createObject( "java", "org.xml.sax.InputSource" ).init( createObject( "java", "java.io.StringReader" ).init( x ) ) );
		assertion.getParentNode().replaceChild( doc.importNode( encDoc.getDocumentElement(), true ), assertion );
	}

	function run( label, struct o = {}, sp = "e2e-sp", boolean registerRequest = true ) {
		var reqId = "";
		if ( registerRequest ) {
			reqId = o.reqId ?: "_req" & replace( createUUID(), "-", "", "all" );
			// like InitSAMLAuthRequest: the RelayState is stored with the request
			if ( !( o.reuse ?: false ) ) store.put( "authn", reqId, "e2e-idp", o.registerFor ?: sp, 600, o.storedRelayState ?: "secure.cfm" );
		}
		o.reqId = reqId;
		structDelete( form, "SAMLResponse" );
		structDelete( url, "SAMLResponse" );
		form.SAMLResponse = o.payload ?: toBase64( o.xml ?: buildResponse( o ), "utf-8" );
		form.RelayState = o.relayState ?: "secure.cfm";
		if ( o.alsoUrl ?: false ) url.SAMLResponse = form.SAMLResponse;
		try {
			var r = ProcessSAMLResponse( "e2e-idp", sp );
			writeOutput( "#label# -> AUTHENTICATED=#r.AUTHENTICATED#"
				& ( r.AUTHENTICATED ? " NAMEID=#r.NAMEID# SESSIONINDEX=#r.SESSIONINDEX# RELAYSTATE=[#r.RELAYSTATE#] ATTRIBUTES=#serializeJSON( r.ATTRIBUTES )#"
					: " STATUS=[#r.STATUSCODE#] MESSAGE=[#r.STATUSMESSAGE ?: ''#] RELAYSTATE=[#r.RELAYSTATE#]" ) & chr( 10 ) );
		}
		catch ( any e ) {
			writeOutput( "#label# -> REJECTED: #e.message#" & chr( 10 ) );
		}
		return reqId;
	}
</cfscript>
