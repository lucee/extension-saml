<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	param name="url.scene" default="";
	try {
		switch ( url.scene ) {
			case "inline":
				writeOutput( GenerateSAMLSPMetadata( { entityid: "https://app.md/sp", acsurl: "https://app.md/acs.cfm", slourl: "https://app.md/slo.cfm", slobinding: "REDIRECT" } ) );
				break;
			case "inline-signmetadata":
				// signMetadata without a keystore is a configuration error
				writeOutput( GenerateSAMLSPMetadata( { entityid: "https://app.md/sp", acsurl: "https://app.md/acs.cfm", signMetadata: true } ) );
				break;
			case "verify":
				// the signature of the signed metadata, verified with the certificate of the SP keystore
				B = "org.lucee.saml.extension";
				spCfg = createObject( "java", "org.lucee.extension.saml.config.SAMLSettings", B ).load( getPageContext() ).getSP( url.sp );
				cert = createObject( "java", "org.lucee.extension.saml.util.KeystoreUtil", B ).getSigningKey( spCfg ).certificate;
				md = GenerateSAMLSPMetadata( { sp: { name: url.sp } } );
				if ( len( url.tamper ?: "" ) ) md = replace( md, "md-sp-entity", url.tamper );
				dbf = createObject( "java", "javax.xml.parsers.DocumentBuilderFactory" ).newInstance();
				dbf.setNamespaceAware( true );
				root = dbf.newDocumentBuilder().parse( createObject( "java", "org.xml.sax.InputSource" ).init( createObject( "java", "java.io.StringReader" ).init( md ) ) ).getDocumentElement();
				root.setIdAttribute( "ID", true );
				first = root.getFirstChild();
				writeOutput( "FIRST=#first.getLocalName()# VALID=" & createObject( "java", "org.lucee.extension.saml.message.SignatureUtil", B ).verifyEnveloped( root, cert, true ) );
				break;
			case "pem":
				// the certificate of the SP keystore (sp-test.p12 / testsp), base64 without header and line breaks
				writeOutput( reReplace( reReplace( fileRead( expandPath( "../SAMLSettings/idp-test.pem" ) ), "-----[A-Z ]+-----", "", "all" ), "\s", "", "all" ) );
				break;
			default:
				writeOutput( GenerateSAMLSPMetadata( { sp: { name: url.sp } } ) );
		}
	}
	catch ( any e ) {
		writeOutput( "ERROR: " & e.message );
	}
</cfscript>
