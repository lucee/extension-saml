component {
	this.name = "saml-logout-invalid-test";

	// invalid configurations must be rejected, not ignored
	variables.idp = { name: "bad-idp", entityID: "https://idp.bad/realm", ssoURL: "https://idp.bad/sso", sloURL: "https://idp.bad/slo" };
	variables.sp = { name: "bad-sp", entityId: "bad-sp-entity", acsURL: "http://localhost:8888/__bad/acs.cfm" };

	if ( ( url.case ?: "" ) == "idp" ) variables.idp.sloBinding = "SOAP"; // not a supported binding
	else variables.sp.acsURL = "not a url"; // must be an absolute http(s) URL

	this.security.samlsettings = { idp: variables.idp, sp: variables.sp };
}
