component {
	this.name = "saml-logout-lifecycle-test";
	this.sessionManagement = true;
	this.sessionTimeout = createTimeSpan( 0, 0, 10, 0 );

	variables.slo = "http://localhost:8888/__lc/slo.cfm";

	this.security.samlsettings = {
		idp: [
			// the IdP signs with the key of sp-test.p12 (certificate idp-test.pem)
			{ name: "lc-idp", entityID: "https://idp.lc/realm", ssoURL: "https://idp.lc/sso", sloURL: "https://idp.lc/slo", sloBinding: "POST",
				signcertificate: expandPath( "../SAMLSettings/idp-test.pem" ) }
		],
		sp: [
			{ name: "lc-sp", entityId: "lc-sp-entity", acsURL: "http://localhost:8888/__lc/acs.cfm", sloURL: slo },
			// only used by the tests to sign as the IdP
			{ name: "lc-signer", entityId: "signer", acsURL: "http://localhost:8888/__lc/acs.cfm",
				signkeystorepath: expandPath( "../SAMLSettings/sp-test.p12" ), signkeystorepassword: "changeit", signkeystorealias: "testsp" }
		]
	};
}
