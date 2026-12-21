component {
	this.name = "saml-settings-test";

	// SAML settings
	this.security.samlsettings = {
		idp: [
			{
				name: "testidp",
				description: "test identity provider",
				entityID: "https://idp.example.com/metadata",
				ssoURL: "https://idp.example.com/sso",
				sloURL: "https://idp.example.com/slo",
				ssoBinding: "POST",
				sloBinding: "REDIRECT",
				signMessage: true,
				encryptrequests: false,
				signcertificate: expandPath( "./idp-test.pem" )
			},
			{
				// minimal definition, defaults apply
				name: "minimalidp",
				entityID: "https://idp2.example.com",
				ssoURL: "https://idp2.example.com/sso"
			}
		],
		sp: [
			{
				name: "testsp",
				entityId: "https://app.example.com/sp",
				acsURL: "https://app.example.com/acs.cfm",
				sloURL: "https://app.example.com/slo.cfm",
				acsbinding: "POST",
				slobinding: "REDIRECT",
				signrequests: true,
				wantassertionssigned: true,
				logoutresponsesigned: false,
				signkeystorepath: expandPath( "./sp-test.p12" ),
				signkeystorepassword: "changeit",
				signkeystorealias: "testsp",
				requeststore: "default"
			},
			{
				name: "minimalsp",
				entityId: "https://app2.example.com/sp",
				acsURL: "https://app2.example.com/acs.cfm"
			}
		]
	};

	// a scene can replace the settings to test validation
	if ( structKeyExists( url, "scene" ) && url.scene == "invalid" ) {
		this.name = "saml-settings-test-invalid-" & url.case;
		switch ( url.case ) {
			case "binding":
				this.security.samlsettings.idp[ 2 ].ssoBinding = "SOAP";
				break;
			case "missingEntityId":
				structDelete( this.security.samlsettings.sp[ 2 ], "entityId" );
				break;
			case "badUrl":
				this.security.samlsettings.sp[ 2 ].acsURL = "acs.cfm";
				break;
			case "duplicate":
				this.security.samlsettings.idp[ 2 ].name = "TESTIDP";
				break;
			case "keystoreRequired":
				this.security.samlsettings.sp[ 2 ].signrequests = true;
				break;
			case "badCert":
				this.security.samlsettings.idp[ 2 ].signcertificate = "-----BEGIN CERTIFICATE-----#chr(10)#bm90IGEgY2VydA==#chr(10)#-----END CERTIFICATE-----";
				break;
			case "encryptWithoutCert":
				this.security.samlsettings.idp[ 2 ].encryptrequests = true;
				break;
			case "requestStore":
				this.security.samlsettings.sp[ 2 ].requeststore = "memcached";
				break;
		}
	}
}
