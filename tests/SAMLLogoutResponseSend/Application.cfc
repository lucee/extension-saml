component {
	this.name = "saml-send-logout-response-test";
	this.sessionManagement = true;

	// the IdP is the one the SAMLLogoutRequestProcess scene signs as (entity id, key of idp-test.pem),
	// the SPs share its Single Logout URL, so the LogoutRequests built there are valid here
	variables.cert = expandPath( "../SAMLSettings/idp-test.pem" );
	variables.slo = "http://localhost:8888/__lp/slo.cfm";
	variables.keystore = expandPath( "../SAMLSettings/sp-test.p12" );

	this.security.samlsettings = {
		idp: [
			{ name: "lr-idp-post", entityID: "https://idp.lp/realm", ssoURL: "https://idp.lr/sso", sloURL: "https://idp.lr/slo", sloBinding: "POST", signcertificate: cert },
			{ name: "lr-idp-redirect", entityID: "https://idp.lp/realm", ssoURL: "https://idp.lr/sso", sloURL: "https://idp.lr/slo?realm=a", sloBinding: "REDIRECT", signcertificate: cert },
			{ name: "lr-idp-respurl", entityID: "https://idp.lp/realm", ssoURL: "https://idp.lr/sso", sloURL: "https://idp.lr/slo", sloBinding: "POST",
				logoutResponseURL: "https://idp.lr/slo-response?a=1&b=2'x", signcertificate: cert },
			{ name: "lr-idp-noslo", entityID: "https://idp.lp/realm", ssoURL: "https://idp.lr/sso", signcertificate: cert }
		],
		sp: [
			{ name: "lr-sp", entityId: "lr-sp-entity", acsURL: "http://localhost:8888/__lp/acs.cfm", sloURL: slo },
			{ name: "lr-sp-signed", entityId: "lr-sp-entity", acsURL: "http://localhost:8888/__lp/acs.cfm", sloURL: slo, logoutResponseSigned: true,
				signkeystorepath: keystore, signkeystorepassword: "changeit", signkeystorealias: "testsp" },
			// keystore exists, but the password is wrong: the key cannot be loaded when signing
			{ name: "lr-sp-badkey", entityId: "lr-sp-entity", acsURL: "http://localhost:8888/__lp/acs.cfm", sloURL: slo, logoutResponseSigned: true,
				signkeystorepath: keystore, signkeystorepassword: "wrong-password", signkeystorealias: "testsp" },
			// only used by the tests: a certificate that must not verify the responses
			{ name: "lr-untrusted", entityId: "untrusted", acsURL: "http://localhost:8888/__lp/acs.cfm",
				signkeystorepath: expandPath( "../SAMLLogoutRequestProcess/untrusted.p12" ), signkeystorepassword: "changeit", signkeystorealias: "untrusted" }
		]
	};

	/** SendSAMLLogoutResponse ends the request with an abort; report what the session holds afterwards */
	function onAbort( targetPage ) {
		if ( structKeyExists( request, "reportLogin" ) ) {
			var login = createObject( "java", "org.lucee.extension.saml.message.SessionStore", "org.lucee.saml.extension" ).get( getPageContext(), url.idp, url.sp );
			writeOutput( "<!--SAMLLOGIN:" & ( isNull( login ) ? "GONE" : login.NAMEID ) & "|APPUSER:" & ( session.appUser ?: "GONE" ) & "-->" );
		}
	}
}
