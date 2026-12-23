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
				idpinitiatedsso: structKeyExists( r, "idpinitiatedsso" ),
				entityid: r.entityid ?: "",
				acsurl: r.acsurl ?: "",
				acsbinding: r.acsbinding ?: "POST",
				slourl: r.slourl ?: "",
				slobinding: r.slobinding ?: "REDIRECT",
				signrequests: structKeyExists( r, "signrequests" ),
				wantassertionssigned: structKeyExists( r, "wantassertionssigned" ),
				logoutresponsesigned: structKeyExists( r, "logoutresponsesigned" ),
				signmetadata: structKeyExists( r, "signmetadata" ),
				signkeystorepath: r.signkeystorepath ?: "",
				signkeystorealias: r.signkeystorealias ?: "",
				requeststore: r.requeststore ?: "default"
			};
			if ( !len( args.alias ) ) throw( message="Name is required" );
			// the password is never sent to the browser, an empty field keeps the stored one
			if ( len( r.signkeystorepassword ?: "" ) ) args.signkeystorepassword = r.signkeystorepassword;

			if ( len( r.oldname ?: "" ) ) {
				args.oldalias = r.oldname;
				args.newalias = args.alias;
				structDelete( args, "alias" );
				newSAMLAdminApi().modifySpMetadata( argumentCollection=args );
			}
			else {
				newSAMLAdminApi().addSpMetadata( argumentCollection=args );
			}
			return "redirect:overview&msg=saved&item=" & urlEncodedFormat( r.name );
		}
		catch ( any e ) {
			r.error = e.message;
			return "edit";
		}
	}

	public function delete( struct lang, struct app, struct req ) {
		try {
			newSAMLAdminApi().deleteSpMetadata( arguments.req.name );
			return "redirect:overview&msg=deleted&item=" & urlEncodedFormat( arguments.req.name );
		}
		catch ( any e ) {
			arguments.req.error = e.message;
			return "overview";
		}
	}

	/**
	 * downloads the SP metadata XML (to register the SP with the IdP)
	 */
	public function metadata( struct lang, struct app, struct req ) {
		var xml = newSAMLAdminApi().exportSpMetadata( arguments.req.name );
		header name="Content-Disposition" value="attachment; filename=""#reReplace( arguments.req.name, '[^\w.-]', '_', 'all' )#-sp-metadata.xml""";
		content reset=true type="application/xml; charset=utf-8";
		writeOutput( xml );
		abort;
	}
}
