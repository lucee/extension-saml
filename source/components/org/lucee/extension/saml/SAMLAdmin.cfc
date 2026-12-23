/**
 * Server level SAML configuration API, used by the Lucee Administrator (Security > IDP
 * Configuration / SP Configuration): addIdpMetadata, addSpMetadata, ...
 *
 * The configurations are stored in {lucee-config-dir}/saml/saml-config.json and are available to
 * every application (InitSAMLAuthRequest, ProcessSAMLResponse, ... by name). An Application.cfc
 * configuration with the same name (this.security.samlsettings) takes precedence.
 *
 *     admin = new org.lucee.extension.saml.SAMLAdmin( "server-admin-password" );
 *     admin.addIdpMetadata( alias: "keycloak", url: "http://localhost:8080/realms/lucee/protocol/saml/descriptor" );
 */
component accessors=false {

	variables.BUNDLE = "org.lucee.saml.extension";
	variables.IMPORT_TYPES = "url,rawxml,file,manual";

	/**
	 * @adminPassword Lucee server administrator password
	 */
	public function init( required string adminPassword, string adminType = "server" ) {
		admin action="connect" type=arguments.adminType password=arguments.adminPassword;
		variables.support = createObject( "java", "org.lucee.extension.saml.admin.AdminSupport", BUNDLE );
		variables.configFile = support.getConfigFile( getPageContext() );
		return this;
	}

	// =============================================================================================
	// IdP
	// =============================================================================================

	/**
	 * Adds an identity provider. Define it by importing metadata (url, file or rawxml) or manually
	 * (entityid + ssourl, ...). Values passed explicitly override values read from the metadata.
	 *
	 * refreshinterval and encryptrequests are stored for compatibility, they have no effect: the
	 * metadata is refreshed with refreshIdpMetadata() and requests are not encrypted.
	 */
	public struct function addIdpMetadata(
		required string alias,
		string url = "",
		string file = "",
		string rawxml = "",
		string description = "",
		string entityid = "",
		string ssourl = "",
		string ssobinding = "",
		string slourl = "",
		string slobinding = "",
		string logoutresponseurl = "",
		boolean signrequests,
		boolean encryptrequests,
		string signcertificate = "",
		string encryptcertificate = "",
		string refreshinterval = "1,0,0,0"
	) {
		lock name="lucee-saml-admin-config" type="exclusive" timeout=10 {
			var data = readConfig();
			if ( !isNull( findIndex( data.idp, alias ) ) ) throw( type="saml", message="an IdP configuration with the name [#alias#] already exists" );
			var idp = buildIdp( arguments );
			arrayAppend( data.idp, idp );
			writeConfig( data );
			return idp;
		}
	}

	/**
	 * Changes an identity provider (rename with oldalias/newalias). Arguments that are not passed keep
	 * their current value.
	 */
	public struct function modifyIdpMetadata(
		required string oldalias,
		required string newalias,
		string url,
		string file,
		string rawxml,
		string description,
		string entityid,
		string ssourl,
		string ssobinding,
		string slourl,
		string slobinding,
		string logoutresponseurl,
		boolean signrequests,
		boolean encryptrequests,
		string signcertificate,
		string encryptcertificate,
		string refreshinterval
	) {
		lock name="lucee-saml-admin-config" type="exclusive" timeout=10 {
			var data = readConfig();
			var idx = findIndex( data.idp, oldalias );
			if ( isNull( idx ) ) throw( type="saml", message="there is no IdP configuration with the name [#oldalias#]" );
			if ( oldalias != newalias && !isNull( findIndex( data.idp, newalias ) ) ) throw( type="saml", message="an IdP configuration with the name [#newalias#] already exists" );

			var current = data.idp[ idx ];
			var args = {
				alias: newalias,
				description: current.description ?: "",
				refreshinterval: current.refreshInterval ?: "1,0,0,0"
			};
			// a new import source replaces the definition, otherwise keep the stored values
			var newSource = len( arguments.url ?: "" ) || len( arguments.file ?: "" ) || len( arguments.rawxml ?: "" );
			if ( !newSource ) {
				if ( ( current.configType ?: "manual" ) != "manual" ) args.rawxml = current.metadataXML ?: "";
				for ( var k in [ "entityid:entityID", "ssourl:ssoURL", "ssobinding:ssoBinding", "slourl:sloURL", "slobinding:sloBinding",
						"logoutresponseurl:logoutResponseURL", "signrequests:signRequests", "encryptrequests:encryptRequests",
						"signcertificate:signCertificate", "encryptcertificate:encryptCertificate" ] ) {
					if ( !isNull( current[ listLast( k, ":" ) ] ) ) args[ listFirst( k, ":" ) ] = current[ listLast( k, ":" ) ];
				}
			}
			// explicitly passed arguments win
			for ( var key in arguments ) {
				if ( !isNull( arguments[ key ] ) && !listFindNoCase( "oldalias,newalias", key ) ) args[ key ] = arguments[ key ];
			}
			var idp = buildIdp( args );
			if ( !newSource && listFind( "url,file", current.configType ?: "manual" ) ) {
				// keep the original import source
				idp.configType = current.configType;
				if ( !isNull( current.metadataURL ) ) idp.metadataURL = current.metadataURL;
				if ( !isNull( current.lastRefresh ) ) idp.lastRefresh = current.lastRefresh;
			}
			data.idp[ idx ] = idp;
			writeConfig( data );
			return idp;
		}
	}

	/**
	 * Replaces an identity provider completely with the given definition (no merging with the stored
	 * values). Takes the same arguments as addIdpMetadata plus oldalias.
	 */
	public struct function replaceIdpMetadata( required string oldalias, required string alias ) {
		lock name="lucee-saml-admin-config" type="exclusive" timeout=10 {
			var data = readConfig();
			var idx = findIndex( data.idp, oldalias );
			if ( isNull( idx ) ) throw( type="saml", message="there is no IdP configuration with the name [#oldalias#]" );
			if ( oldalias != alias && !isNull( findIndex( data.idp, alias ) ) ) throw( type="saml", message="an IdP configuration with the name [#alias#] already exists" );
			var idp = buildIdp( arguments );
			data.idp[ idx ] = idp;
			writeConfig( data );
			return idp;
		}
	}

	public void function deleteIdpMetadata( required string alias ) {
		lock name="lucee-saml-admin-config" type="exclusive" timeout=10 {
			var data = readConfig();
			var idx = findIndex( data.idp, alias );
			if ( isNull( idx ) ) throw( type="saml", message="there is no IdP configuration with the name [#alias#]" );
			arrayDeleteAt( data.idp, idx );
			writeConfig( data );
		}
	}

	public struct function getIdpMetadata( required string alias ) {
		var data = readConfig();
		var idx = findIndex( data.idp, alias );
		if ( isNull( idx ) ) throw( type="saml", message="there is no IdP configuration with the name [#alias#]" );
		return data.idp[ idx ];
	}

	public array function listIdpMetadata() {
		return readConfig().idp;
	}

	/**
	 * Re-imports the metadata of an IdP that was imported from a URL.
	 */
	public struct function refreshIdpMetadata( required string alias ) {
		var current = getIdpMetadata( alias );
		if ( ( current.configType ?: "" ) != "url" ) throw( type="saml", message="the IdP configuration [#alias#] was not imported from a URL" );
		return modifyIdpMetadata( oldalias: alias, newalias: alias, url: current.metadataURL );
	}

	// =============================================================================================
	// SP
	// =============================================================================================

	public struct function addSpMetadata(
		required string alias,
		string description = "",
		required string entityid,
		required string acsurl,
		string acsbinding = "POST",
		string slourl = "",
		string slobinding = "REDIRECT",
		boolean idpinitiatedsso = false,
		boolean signrequests = false,
		boolean wantassertionssigned = true,
		boolean logoutresponsesigned = false,
		string signkeystorepath = "",
		string signkeystorepassword = "",
		string signkeystorealias = "",
		boolean signmetadata = false,
		string requeststore = "default"
	) {
		lock name="lucee-saml-admin-config" type="exclusive" timeout=10 {
			var data = readConfig();
			if ( !isNull( findIndex( data.sp, alias ) ) ) throw( type="saml", message="an SP configuration with the name [#alias#] already exists" );
			var sp = buildSp( arguments );
			arrayAppend( data.sp, sp );
			writeConfig( data );
			return sp;
		}
	}

	public struct function modifySpMetadata(
		required string oldalias,
		required string newalias,
		string description,
		string entityid,
		string acsurl,
		string acsbinding,
		string slourl,
		string slobinding,
		boolean idpinitiatedsso,
		boolean signrequests,
		boolean wantassertionssigned,
		boolean logoutresponsesigned,
		string signkeystorepath,
		string signkeystorepassword,
		string signkeystorealias,
		boolean signmetadata,
		string requeststore
	) {
		lock name="lucee-saml-admin-config" type="exclusive" timeout=10 {
			var data = readConfig();
			var idx = findIndex( data.sp, oldalias );
			if ( isNull( idx ) ) throw( type="saml", message="there is no SP configuration with the name [#oldalias#]" );
			if ( oldalias != newalias && !isNull( findIndex( data.sp, newalias ) ) ) throw( type="saml", message="an SP configuration with the name [#newalias#] already exists" );

			var current = data.sp[ idx ];
			var args = { alias: newalias };
			for ( var k in [ "description", "entityid:entityId", "acsurl:acsURL", "acsbinding:acsBinding", "slourl:sloURL", "slobinding:sloBinding",
					"idpinitiatedsso:idpInitiatedSSO", "signrequests:signRequests", "wantassertionssigned:wantAssertionsSigned",
					"logoutresponsesigned:logoutResponseSigned", "signkeystorepath:signKeystorePath", "signkeystorepassword:signKeystorePassword",
					"signkeystorealias:signKeystoreAlias", "signmetadata:signMetadata", "requeststore:requestStore" ] ) {
				if ( !isNull( current[ listLast( k, ":" ) ] ) ) args[ listFirst( k, ":" ) ] = current[ listLast( k, ":" ) ];
			}
			for ( var key in arguments ) {
				if ( !isNull( arguments[ key ] ) && !listFindNoCase( "oldalias,newalias", key ) ) args[ key ] = arguments[ key ];
			}
			var sp = buildSp( args );
			data.sp[ idx ] = sp;
			writeConfig( data );
			return sp;
		}
	}

	public void function deleteSpMetadata( required string alias ) {
		lock name="lucee-saml-admin-config" type="exclusive" timeout=10 {
			var data = readConfig();
			var idx = findIndex( data.sp, alias );
			if ( isNull( idx ) ) throw( type="saml", message="there is no SP configuration with the name [#alias#]" );
			arrayDeleteAt( data.sp, idx );
			writeConfig( data );
		}
	}

	public struct function getSpMetadata( required string alias ) {
		var data = readConfig();
		var idx = findIndex( data.sp, alias );
		if ( isNull( idx ) ) throw( type="saml", message="there is no SP configuration with the name [#alias#]" );
		return data.sp[ idx ];
	}

	public array function listSpMetadata() {
		return readConfig().sp;
	}

	/**
	 * @return the SP metadata XML
	 */
	public string function exportSpMetadata( required string alias ) {
		getSpMetadata( alias ); // throws if it does not exist
		return GenerateSAMLSPMetadata( { sp: { name: alias } } );
	}

	// =============================================================================================
	// internals
	// =============================================================================================

	private struct function buildIdp( required struct args ) {
		var a = arguments.args;
		var idp = [ name: trim( a.alias ), description: a.description ?: "", refreshInterval: normalizeInterval( a.refreshinterval ?: "1,0,0,0" ) ];

		// import source
		var xml = "";
		if ( len( trim( a.url ?: "" ) ) ) {
			idp.configType = "url";
			idp.metadataURL = trim( a.url );
			http url=idp.metadataURL result="local.res" timeout=20 throwOnError=false;
			if ( left( res.status_code ?: "0", 1 ) != "2" ) throw( type="saml", message="cannot load the IdP metadata from [#idp.metadataURL#]: #res.statusCode ?: ''# #res.errorDetail ?: ''#" );
			xml = res.fileContent;
			idp.lastRefresh = dateTimeFormat( now(), "iso" );
		}
		else if ( len( trim( a.file ?: "" ) ) ) {
			if ( !fileExists( a.file ) ) throw( type="saml", message="the IdP metadata file [#a.file#] does not exist" );
			idp.configType = "file";
			xml = fileRead( a.file, "utf-8" );
		}
		else if ( len( trim( a.rawxml ?: "" ) ) ) {
			// configtype: keeps the label "file" when a previously uploaded file is re-used
			idp.configType = ( a.configtype ?: "" ) == "file" ? "file" : "rawxml";
			xml = a.rawxml;
		}
		else {
			idp.configType = "manual";
		}

		if ( len( xml ) ) {
			idp.metadataXML = trim( xml );
			structAppend( idp, support.parseIdPMetadata( xml ), true );
		}

		// explicit values
		var map = [ entityid: "entityID", ssourl: "ssoURL", ssobinding: "ssoBinding", slourl: "sloURL", slobinding: "sloBinding",
			logoutresponseurl: "logoutResponseURL", signrequests: "signRequests", encryptrequests: "encryptRequests",
			signcertificate: "signCertificate", encryptcertificate: "encryptCertificate" ];
		for ( var k in map ) {
			if ( isNull( a[ k ] ) ) continue;
			if ( isSimpleValue( a[ k ] ) && !isBoolean( a[ k ] ) && !len( trim( a[ k ] ) ) && idp.configType != "manual" ) continue; // keep imported value
			idp[ map[ k ] ] = isSimpleValue( a[ k ] ) && !isBoolean( a[ k ] ) ? trim( a[ k ] ) : a[ k ];
		}
		idp.ssoBinding = uCase( len( idp.ssoBinding ?: "" ) ? idp.ssoBinding : "REDIRECT" );
		idp.sloBinding = uCase( len( idp.sloBinding ?: "" ) ? idp.sloBinding : "REDIRECT" );
		idp.signRequests = idp.signRequests ?: false;
		idp.encryptRequests = idp.encryptRequests ?: false;

		support.validateIdP( getPageContext(), idp );
		return idp;
	}

	private struct function buildSp( required struct args ) {
		var a = arguments.args;
		var sp = [
			name: trim( a.alias ),
			description: a.description ?: "",
			idpInitiatedSSO: a.idpinitiatedsso ?: false,
			entityId: trim( a.entityid ?: "" ),
			acsURL: trim( a.acsurl ?: "" ),
			acsBinding: uCase( a.acsbinding ?: "POST" ),
			sloURL: trim( a.slourl ?: "" ),
			sloBinding: uCase( a.slobinding ?: "REDIRECT" ),
			signRequests: a.signrequests ?: false,
			wantAssertionsSigned: a.wantassertionssigned ?: true,
			logoutResponseSigned: a.logoutresponsesigned ?: false,
			signKeystorePath: trim( a.signkeystorepath ?: "" ),
			signKeystorePassword: a.signkeystorepassword ?: "",
			signKeystoreAlias: trim( a.signkeystorealias ?: "" ),
			signMetadata: a.signmetadata ?: false,
			requestStore: lCase( a.requeststore ?: "default" )
		];
		support.validateSP( getPageContext(), sp );
		return sp;
	}

	/**
	 * "days,hours,minutes,seconds"
	 */
	private string function normalizeInterval( required string interval ) {
		var parts = listToArray( interval, "," );
		if ( arrayLen( parts ) != 4 ) throw( type="saml", message="invalid refresh interval [#interval#], use the format days,hours,minutes,seconds (e.g. 1,0,0,0)" );
		for ( var p in parts ) {
			if ( !isNumeric( trim( p ) ) || trim( p ) < 0 ) throw( type="saml", message="invalid refresh interval [#interval#], use the format days,hours,minutes,seconds (e.g. 1,0,0,0)" );
		}
		return arrayToList( parts.map( function( p ) { return int( trim( p ) ); } ) );
	}

	private any function findIndex( required array list, required string name ) {
		for ( var i = 1; i <= arrayLen( list ); i++ ) {
			if ( ( list[ i ].name ?: "" ) == trim( name ) ) return i;
		}
		return; // null
	}

	private struct function readConfig() {
		var data = { idp: [], sp: [] };
		if ( fileExists( configFile ) ) {
			var raw = trim( fileRead( configFile, "utf-8" ) );
			if ( len( raw ) ) structAppend( data, deserializeJSON( raw ), true );
		}
		return data;
	}

	private void function writeConfig( required struct data ) {
		var dir = getDirectoryFromPath( configFile );
		if ( !directoryExists( dir ) ) directoryCreate( dir );
		var out = structNew( "ordered" );
		out[ "idp" ] = data.idp.map( function( e ) { return canonicalKeys( e, IDP_KEYS ); } );
		out[ "sp" ] = data.sp.map( function( e ) { return canonicalKeys( e, SP_KEYS ); } );
		fileWrite( configFile, serializeJSON( out ), "utf-8" );
	}

	// key spelling used in the stored JSON (CFML upper-cases unquoted keys)
	variables.IDP_KEYS = "name,description,refreshInterval,configType,metadataURL,lastRefresh,entityID,ssoURL,ssoBinding,sloURL,sloBinding,logoutResponseURL,signRequests,encryptRequests,signCertificate,encryptCertificate,metadataXML";
	variables.SP_KEYS = "name,description,idpInitiatedSSO,entityId,acsURL,acsBinding,sloURL,sloBinding,signRequests,wantAssertionsSigned,logoutResponseSigned,signKeystorePath,signKeystorePassword,signKeystoreAlias,signMetadata,requestStore";

	private struct function canonicalKeys( required struct entry, required string keys ) {
		var result = structNew( "ordered" );
		for ( var k in listToArray( keys ) ) {
			if ( structKeyExists( entry, k ) ) result[ k ] = entry[ k ];
		}
		for ( var k in entry ) {
			if ( !listFindNoCase( keys, k ) ) result[ lCase( k ) ] = entry[ k ];
		}
		return result;
	}
}
