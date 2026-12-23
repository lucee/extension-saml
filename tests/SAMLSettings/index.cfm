<cfscript>
	setting showdebugoutput=false;
	param name="url.scene" default="authRequest";
	try {
		switch ( url.scene ) {
			case "authRequest":
				result = GetSAMLAuthRequest( { idp: { name: url.idp ?: "testidp" }, sp: { name: url.sp ?: "testsp" } } );
				break;
			case "authRequestStringNames":
				result = GetSAMLAuthRequest( { idp: "minimalidp", sp: "minimalsp" } );
				break;
			case "metadataFromSP":
				result = GenerateSAMLSPMetadata( { sp: { name: url.sp ?: "testsp" } } );
				break;
			case "invalid":
				result = GetSAMLAuthRequest( { idp: { name: "minimalidp" }, sp: { name: "minimalsp" } } );
				break;
			default:
				throw "unknown scene [#url.scene#]";
		}
	}
	catch ( any e ) {
		result = "ERROR: " & e.message;
	}
	content reset=true type="text/plain";
	writeOutput( result );
</cfscript>
