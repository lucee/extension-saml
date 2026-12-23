component {
	this.name = "saml-metadata-test";

	variables.keystore = expandPath( "../SAMLSettings/sp-test.p12" );
	variables.base = { entityId: "md-sp-entity", acsURL: "http://localhost:8888/__md/acs.cfm", sloURL: "http://localhost:8888/__md/slo.cfm" };

	this.security.samlsettings = {
		idp: { name: "md-idp", entityID: "https://idp.md/realm", ssoURL: "https://idp.md/sso" },
		sp: [
			sp( { name: "md-post", sloBinding: "POST" } ),
			sp( { name: "md-redirect", sloBinding: "REDIRECT", acsBinding: "POST" } ),
			sp( { name: "md-noslo", sloURL: "" } ),
			sp( { name: "md-signrequests", signRequests: true, signkeystorepath: keystore, signkeystorepassword: "changeit", signkeystorealias: "testsp" } ),
			sp( { name: "md-logoutsigned", logoutResponseSigned: true, signkeystorepath: keystore, signkeystorepassword: "changeit", signkeystorealias: "testsp" } ),
			// keystore configured, but nothing is signed: only the encryption certificate is advertised
			sp( { name: "md-keystore-only", signkeystorepath: keystore, signkeystorepassword: "changeit", signkeystorealias: "testsp" } ),
			sp( { name: "md-signmetadata", signMetadata: true, signkeystorepath: keystore, signkeystorepassword: "changeit", signkeystorealias: "testsp" } ),
			sp( { name: "md-badpassword", signRequests: true, signkeystorepath: keystore, signkeystorepassword: "secret-wrong-pw", signkeystorealias: "testsp" } ),
			sp( { name: "md-badalias", signRequests: true, signkeystorepath: keystore, signkeystorepassword: "changeit", signkeystorealias: "no-such-alias" } )
		]
	};

	private struct function sp( required struct s ) {
		var r = duplicate( variables.base );
		structAppend( r, arguments.s, true );
		if ( !len( r.sloURL ) ) structDelete( r, "sloURL" );
		return r;
	}
}
