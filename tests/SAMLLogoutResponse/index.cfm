<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	B = "org.lucee.saml.extension";
	param name="url.case" default="";

	switch ( url.case ) {
		// three calls on the same request must agree
		case "repeat":
			writeOutput( IsSAMLLogoutResponse() & "," & IsSAMLLogoutResponse() & "," & IsSAMLLogoutResponse() );
			break;

		// a remembered login, a pending logout request and the request parameter stay as they are
		case "side-effects":
			sessionStore = createObject( "java", "org.lucee.extension.saml.message.SessionStore", B );
			requestStore = createObject( "java", "org.lucee.extension.saml.message.RequestStore", B );
			sessionStore.put( getPageContext(), "lr-idp", "lr-sp", "grace", "", "sess-grace" );
			pendingId = "_pending" & replace( createUUID(), "-", "", "all" );
			requestStore.put( requestStore.TYPE_LOGOUT, pendingId, "lr-idp", "lr-sp", 600 );
			before = form.SAMLResponse;

			result = IsSAMLLogoutResponse();

			writeOutput( "RESULT:" & result
				& "|SESSION:" & ( isNull( sessionStore.get( getPageContext(), "lr-idp", "lr-sp" ) ) ? "GONE" : "KEPT" )
				& "|PENDING:" & ( isNull( requestStore.consume( pendingId ) ) ? "CONSUMED" : "KEPT" )
				& "|PARAM:" & ( form.SAMLResponse == before ? "UNCHANGED" : "CHANGED" ) );
			break;

		default:
			try {
				writeOutput( IsSAMLLogoutResponse() );
			}
			catch ( any e ) {
				writeOutput( "ERROR: " & e.message );
			}
	}
</cfscript>
