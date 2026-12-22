<cfscript>
	// login round trip: InitSAMLAuthRequest (scene init), the AuthnRequest it sent (scene decode) and the
	// answer of the IdP to exactly that request (scene acs)
	setting showdebugoutput=false;
	param name="url.scene" default="";
	switch ( url.scene ) {
		case "init":
			InitSAMLAuthRequest( { idp: { name: "e2e-idp" }, sp: { name: "e2e-sp" }, relayState: url.rs ?: "" } );
			break;
		case "decode":
			// HTTP-Redirect binding: base64 of the raw DEFLATE data
			content reset=true type="text/plain";
			inflater = createObject( "java", "java.util.zip.Inflater" ).init( true );
			// a "+" of the base64 can arrive as space (internal request)
			inflater.setInput( toBinary( replace( url.req, " ", "+", "all" ) ) );
			buf = createObject( "java", "java.lang.reflect.Array" ).newInstance( createObject( "java", "java.lang.Byte" ).TYPE, 65536 );
			n = inflater.inflate( buf );
			writeOutput( createObject( "java", "java.lang.String" ).init( buf, 0, n, "UTF-8" ) );
			break;
		case "acs":
			content reset=true type="text/plain";
			include "_builder.cfm";
			// the request was stored by InitSAMLAuthRequest: answer it, do not register a new one
			run( "LOGIN", { reqId: url.reqId, reuse: true, relayState: url.rs ?: "" } );
			break;
	}
</cfscript>
