<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	try {
		SendSAMLLogoutResponse( "", "unsafe-idp", "unsafe-sp" );
		writeOutput( "NOT SENT" );
	}
	catch ( any e ) {
		writeOutput( "ERROR: " & e.message );
	}
</cfscript>
