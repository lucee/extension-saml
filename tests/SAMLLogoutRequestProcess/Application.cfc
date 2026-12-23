component {
	this.name = "saml-process-logout-request-test";
	this.sessionManagement = true;
	this.security.samlsettings = {
		idp: [
			{ name: "lp-idp", entityID: "https://idp.lp/realm", ssoURL: "https://idp.lp/sso", sloURL: "https://idp.lp/slo",
				signcertificate: expandPath( "../SAMLSettings/idp-test.pem" ) },
			{ name: "lp-idp-nocert", entityID: "https://idp.lp/realm", ssoURL: "https://idp.lp/sso", sloURL: "https://idp.lp/slo" }
		],
		sp: [
			{ name: "lp-sp", entityId: "lp-sp-entity", acsURL: "http://localhost:8888/__lp/acs.cfm", sloURL: "http://localhost:8888/__lp/slo.cfm", sloBinding: "POST" },
			{ name: "lp-sp-noslo", entityId: "lp-sp-entity", acsURL: "http://localhost:8888/__lp/acs.cfm" },
			// only used by the tests to sign messages as the IdP (key of idp-test.pem) and with an untrusted key
			{ name: "lp-signer", entityId: "signer", acsURL: "http://localhost:8888/__lp/acs.cfm", signrequests: true,
				signkeystorepath: expandPath( "../SAMLSettings/sp-test.p12" ), signkeystorepassword: "changeit", signkeystorealias: "testsp" },
			{ name: "lp-untrusted", entityId: "untrusted", acsURL: "http://localhost:8888/__lp/acs.cfm", signrequests: true,
				signkeystorepath: expandPath( "./untrusted.p12" ), signkeystorepassword: "changeit", signkeystorealias: "untrusted" }
		]
	};
}
