<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	param name="url.case" default="";
	try {
		switch ( url.case ) {
			// without session management the user must be passed explicitly
			case "explicit":
				writeOutput( GetSAMLLogoutRequest({ idp: "ns-idp", sp: "ns-sp", nameId: "frank", sessionIndex: "sess-frank" }) );
				break;
			case "implicit":
				writeOutput( "ACCEPTED: " & GetSAMLLogoutRequest({ idp: "ns-idp", sp: "ns-sp" }) );
				break;
		}
	}
	catch ( any e ) {
		writeOutput( "REJECTED: " & e.message );
	}
</cfscript>
