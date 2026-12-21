component extends="lucee.admin.plugin.Plugin" {

	public void function init( struct lang, struct app ) {}

	private function newSAMLAdminApi() {
		return new org.lucee.extension.saml.SAMLAdmin( session[ "password" & request.adminType ], request.adminType );
	}

	public function save( struct lang, struct app, struct req ) {
		var r = arguments.req;
		try {
			var args = {
				alias: trim( r.name ?: "" ),
				description: r.description ?: "",
				refreshinterval: r.refreshinterval ?: "1,0,0,0"
			};
			if ( !len( args.alias ) ) throw( message="Name is required" );

			switch ( r.configtype ?: "url" ) {
				case "url":
					if ( !len( trim( r.url ?: "" ) ) ) throw( message="SAML URL is required" );
					args.url = trim( r.url );
					break;
				case "rawxml":
					if ( !len( trim( r.rawxml ?: "" ) ) ) throw( message="the SAML definition (metadata XML) is required" );
					args.rawxml = r.rawxml;
					break;
				case "file":
					if ( len( trim( r.metadatafile ?: "" ) ) && fileExists( r.metadatafile ) ) {
						args.file = r.metadatafile;
					}
					else if ( len( r.oldname ?: "" ) ) {
						// editing without a new upload: re-use the stored metadata
						var current = newSAMLAdminApi().getIdpMetadata( r.oldname );
						if ( !len( current.metadataXML ?: "" ) ) throw( message="select a metadata XML file to upload" );
						args.rawxml = current.metadataXML;
						args.configtype = "file";
					}
					else throw( message="select a metadata XML file to upload" );
					break;
				default: // manual
					args.entityid = r.entityid ?: "";
					args.ssourl = r.ssourl ?: "";
					args.ssobinding = r.ssobinding ?: "REDIRECT";
					args.slourl = r.slourl ?: "";
					args.slobinding = r.slobinding ?: "REDIRECT";
					args.signcertificate = r.signcertificate ?: "";
					args.encryptcertificate = r.encryptcertificate ?: "";
			}
			// options available for every type
			args.logoutresponseurl = r.logoutresponseurl ?: "";
			args.signrequests = structKeyExists( r, "signrequests" );
			args.encryptrequests = structKeyExists( r, "encryptrequests" );
			if ( ( r.configtype ?: "url" ) != "manual" && !len( r.oldname ?: "" ) ) {
				// first import: an unchecked option keeps the value from the metadata (e.g. WantAuthnRequestsSigned)
				if ( !args.signrequests ) structDelete( args, "signrequests" );
				if ( !args.encryptrequests ) structDelete( args, "encryptrequests" );
			}

			if ( len( r.oldname ?: "" ) ) {
				args.oldalias = r.oldname;
				newSAMLAdminApi().replaceIdpMetadata( argumentCollection=args );
			}
			else {
				newSAMLAdminApi().addIdpMetadata( argumentCollection=args );
			}
			return "redirect:overview&msg=saved&item=" & urlEncodedFormat( args.alias );
		}
		catch ( any e ) {
			r.error = e.message;
			return "edit";
		}
	}

	public function delete( struct lang, struct app, struct req ) {
		try {
			newSAMLAdminApi().deleteIdpMetadata( arguments.req.name );
			return "redirect:overview&msg=deleted&item=" & urlEncodedFormat( arguments.req.name );
		}
		catch ( any e ) {
			arguments.req.error = e.message;
			return "overview";
		}
	}

	public function refresh( struct lang, struct app, struct req ) {
		try {
			newSAMLAdminApi().refreshIdpMetadata( arguments.req.name );
			return "redirect:overview&msg=refreshed&item=" & urlEncodedFormat( arguments.req.name );
		}
		catch ( any e ) {
			arguments.req.error = e.message;
			return "overview";
		}
	}
}
