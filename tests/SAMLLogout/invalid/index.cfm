<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	try {
		writeOutput( "ACCEPTED: " & GetSAMLLogoutRequest({ idp: "bad-idp", sp: "bad-sp", nameId: "carol" }) );
	}
	catch ( any e ) {
		writeOutput( "REJECTED: " & e.message );
	}
</cfscript>
