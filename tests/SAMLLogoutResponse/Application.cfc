component {
	this.name = "saml-is-logout-response-test";
	this.sessionManagement = true;
	this.security.samlsettings = {
		idp: { name: "lr-idp", entityID: "https://idp.lr/realm", ssoURL: "https://idp.lr/sso", sloURL: "https://idp.lr/slo" },
		sp: { name: "lr-sp", entityId: "lr-sp-entity", acsURL: "http://localhost:8888/__lr/acs.cfm", sloURL: "http://localhost:8888/__lr/slo.cfm" }
	};
}
