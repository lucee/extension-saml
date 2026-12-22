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
				description: r.description ?: ""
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
					// only a file uploaded with this form, never a path on the server named in the request
					var uploaded = uploadedMetadata();
					if ( len( uploaded ) ) {
						args.rawxml = uploaded;
						args.configtype = "file";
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
			if ( ( r.configtype ?: "url" ) != "manual" && !len( r.oldname ?: "" ) ) {
				// first import: an unchecked option keeps the value from the metadata (e.g. WantAuthnRequestsSigned)
				if ( !args.signrequests ) structDelete( args, "signrequests" );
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

	/**
	 * content of the metadata file uploaded in the form field [metadatafile], "" if no file was chosen
	 */
	private string function uploadedMetadata() {
		if ( !len( form.metadatafile ?: "" ) ) return "";
		var dir = getTempDirectory() & "lucee-saml-upload-" & createUUID();
		directoryCreate( dir );
		try {
			var up = fileUpload( dir, "metadatafile", "", "makeunique" );
			if ( !( up.fileWasSaved ?: false ) ) return "";
			var path = up.serverDirectory & "/" & up.serverFile;
			if ( getFileInfo( path ).size > 1024 * 1024 ) throw( message="the metadata XML file is larger than 1 MB" );
			return fileRead( path, "utf-8" );
		}
		finally {
			directoryDelete( dir, true );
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
