component {
	this.name = "saml-logout-test";
	this.sessionManagement = true;
	this.security.samlsettings = {
		idp: [
			{ name: "slo-idp-post", entityID: "https://idp.slo/realm", ssoURL: "https://idp.slo/sso", sloURL: "https://idp.slo/slo", sloBinding: "POST" },
			{ name: "slo-idp-redirect", entityID: "https://idp.slo/realm", ssoURL: "https://idp.slo/sso", sloURL: "https://idp.slo/slo", sloBinding: "REDIRECT" },
			{ name: "slo-idp-nourl", entityID: "https://idp.slo/realm", ssoURL: "https://idp.slo/sso" }
		],
		sp: [
			{ name: "slo-sp", entityId: "slo-sp-entity", acsURL: "http://localhost:8888/__slo/acs.cfm", sloURL: "http://localhost:8888/__slo/slo.cfm" },
			{ name: "slo-sp-signed", entityId: "slo-sp-entity", acsURL: "http://localhost:8888/__slo/acs.cfm", signrequests: true,
				signkeystorepath: expandPath( "../SAMLSettings/sp-test.p12" ), signkeystorepassword: "changeit", signkeystorealias: "testsp" }
		]
	};
}
