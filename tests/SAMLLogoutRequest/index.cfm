<cfscript>
	setting showdebugoutput=false;
	content reset=true type="text/plain";
	B = "org.lucee.saml.extension";
	param name="url.case" default="";

	switch ( url.case ) {
		// three calls on the same request must agree
		case "repeat":
			writeOutput( IsSAMLLogoutRequest() & "," & IsSAMLLogoutRequest() & "," & IsSAMLLogoutRequest() );
			break;

		// both detectors on the same request
		case "both":
			writeOutput( "REQUEST:" & IsSAMLLogoutRequest() & "|RESPONSE:" & IsSAMLLogoutResponse() );
			break;

		// XML built by GetSAMLLogoutRequest (url.sp selects the unsigned or the signing SP)
		case "generate":
			writeOutput( GetSAMLLogoutRequest({ idp: "lq-idp", sp: url.sp, nameId: "erin", sessionIndex: "sess-erin" }) );
			break;

		// a remembered login, a pending logout request and the request parameter stay as they are
		case "side-effects":
			sessionStore = createObject( "java", "org.lucee.extension.saml.message.SessionStore", B );
			requestStore = createObject( "java", "org.lucee.extension.saml.message.RequestStore", B );
			sessionStore.put( getPageContext(), "lq-idp", "lq-sp", "grace", "", "sess-grace" );
			pendingId = "_pending" & replace( createUUID(), "-", "", "all" );
			requestStore.put( requestStore.TYPE_LOGOUT, pendingId, "lq-idp", "lq-sp", 600 );
			before = form.SAMLRequest;

			result = IsSAMLLogoutRequest();

			writeOutput( "RESULT:" & result
				& "|SESSION:" & ( isNull( sessionStore.get( getPageContext(), "lq-idp", "lq-sp" ) ) ? "GONE" : "KEPT" )
				& "|PENDING:" & ( isNull( requestStore.consume( pendingId ) ) ? "CONSUMED" : "KEPT" )
				& "|PARAM:" & ( form.SAMLRequest == before ? "UNCHANGED" : "CHANGED" ) );
			break;

		default:
			try {
				writeOutput( IsSAMLLogoutRequest() );
			}
			catch ( any e ) {
				writeOutput( "ERROR: " & e.message );
			}
	}
</cfscript>
