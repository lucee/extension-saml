component {
	this.name = "saml-send-logout-response-unsafe-test";

	// the logout response URL must be an absolute http(s) URL, anything else is rejected
	this.security.samlsettings = {
		idp: { name: "unsafe-idp", entityID: "https://idp.lp/realm", ssoURL: "https://idp.lr/sso", sloURL: "https://idp.lr/slo",
			logoutResponseURL: "javascript:alert(document.cookie)" },
		sp: { name: "unsafe-sp", entityId: "lr-sp-entity", acsURL: "http://localhost:8888/__lp/acs.cfm", sloURL: "http://localhost:8888/__lp/slo.cfm" }
	};
}
