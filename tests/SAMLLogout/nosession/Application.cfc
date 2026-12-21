component {
	this.name = "saml-logout-nosession-test";
	this.sessionManagement = false;
	this.security.samlsettings = {
		idp: { name: "ns-idp", entityID: "https://idp.ns/realm", ssoURL: "https://idp.ns/sso", sloURL: "https://idp.ns/slo" },
		sp: { name: "ns-sp", entityId: "ns-sp-entity", acsURL: "http://localhost:8888/__ns/acs.cfm" }
	};
}
