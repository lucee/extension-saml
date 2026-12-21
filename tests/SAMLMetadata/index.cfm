<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	param name="url.scene" default="";
	try {
		switch ( url.scene ) {
			case "inline":
				writeOutput( GenerateSAMLSPMetadata( { entityid: "https://app.md/sp", acsurl: "https://app.md/acs.cfm", slourl: "https://app.md/slo.cfm", slobinding: "REDIRECT" } ) );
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
