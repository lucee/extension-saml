component {
	this.name = "saml-is-logout-request-test";
	this.sessionManagement = true;
	this.security.samlsettings = {
		idp: { name: "lq-idp", entityID: "https://idp.lq/realm", ssoURL: "https://idp.lq/sso", sloURL: "https://idp.lq/slo", sloBinding: "POST" },
		sp: [
			{ name: "lq-sp", entityId: "lq-sp-entity", acsURL: "http://localhost:8888/__lq/acs.cfm", sloURL: "http://localhost:8888/__lq/slo.cfm" },
			{ name: "lq-sp-signed", entityId: "lq-sp-entity", acsURL: "http://localhost:8888/__lq/acs.cfm", sloURL: "http://localhost:8888/__lq/slo.cfm",
				signrequests: true, signkeystorepath: expandPath( "../SAMLSettings/sp-test.p12" ), signkeystorepassword: "changeit", signkeystorealias: "testsp" }
		]
	};
}
