component {
	this.name = "saml-process-logout-response-test";

	variables.cert = expandPath( "../SAMLSettings/idp-test.pem" );
	variables.slo = "http://localhost:8888/__lrp/slo.cfm";

	this.security.samlsettings = {
		idp: [
			// the IdP signs with the key of sp-test.p12 (certificate idp-test.pem)
			{ name: "lrp-idp", entityID: "https://idp.lrp/realm", ssoURL: "https://idp.lrp/sso", sloURL: "https://idp.lrp/slo", signcertificate: cert },
			{ name: "lrp-idp-nocert", entityID: "https://idp.lrp/realm", ssoURL: "https://idp.lrp/sso", sloURL: "https://idp.lrp/slo" }
		],
		sp: [
			{ name: "lrp-sp", entityId: "lrp-sp-entity", acsURL: "http://localhost:8888/__lrp/acs.cfm", sloURL: slo },
			{ name: "lrp-sp-other", entityId: "lrp-sp-other", acsURL: "http://localhost:8888/__lrp/acs.cfm", sloURL: slo },
			{ name: "lrp-sp-noslo", entityId: "lrp-sp-entity", acsURL: "http://localhost:8888/__lrp/acs.cfm" },
			// only used by the tests to sign as the IdP, and with a key the IdP configuration does not trust
			{ name: "lrp-signer", entityId: "signer", acsURL: "http://localhost:8888/__lrp/acs.cfm",
				signkeystorepath: expandPath( "../SAMLSettings/sp-test.p12" ), signkeystorepassword: "changeit", signkeystorealias: "testsp" },
			{ name: "lrp-untrusted", entityId: "untrusted", acsURL: "http://localhost:8888/__lrp/acs.cfm",
				signkeystorepath: expandPath( "../SAMLLogoutRequestProcess/untrusted.p12" ), signkeystorepassword: "changeit", signkeystorealias: "untrusted" }
		]
	};
}
