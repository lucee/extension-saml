component {
	this.name = "saml-e2e-test";
	// requestStore "cache" of the SP e2e-sp-cache uses the default object cache of the application
	this.cache.connections[ "samlrequests" ] = { class: "lucee.runtime.cache.ram.RamCache", storage: false, custom: { timeToIdleSeconds: 0, timeToLiveSeconds: 0 }, default: "" };
	this.cache.object = "samlrequests";
	this.security.samlsettings = {
		idp: [{ name: "e2e-idp", entityID: "https://idp.e2e/realm", ssoURL: "https://idp.e2e/sso", signcertificate: expandPath( "../SAMLSettings/idp-test.pem" ) }],
		sp: [
			{ name: "e2e-sp", entityId: "e2e-sp-entity", acsURL: "http://localhost:8888/__e2e/acs.cfm", wantassertionssigned: true,
				signkeystorepath: expandPath( "../SAMLSettings/sp-test.p12" ), signkeystorepassword: "changeit", signkeystorealias: "testsp" },
			{ name: "e2e-sp-unsolicited", entityId: "e2e-sp-entity", acsURL: "http://localhost:8888/__e2e/acs.cfm", idpinitiatedsso: true },
			// pending requests and received assertion IDs in a cache all cluster nodes share
			{ name: "e2e-sp-cache", entityId: "e2e-sp-entity", acsURL: "http://localhost:8888/__e2e/acs.cfm", requestStore: "cache" },
			// only used by the test: a key the IdP configuration does not trust
			{ name: "e2e-untrusted", entityId: "untrusted", acsURL: "http://localhost:8888/__e2e/acs.cfm",
				signkeystorepath: expandPath( "../SAMLLogoutRequestProcess/untrusted.p12" ), signkeystorepassword: "changeit", signkeystorealias: "untrusted" }
		]
	};
}
