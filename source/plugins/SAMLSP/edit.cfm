<cfscript>
	// values: submitted form (after a validation error) > stored configuration > defaults
	isNew = true;
	oldname = req.oldname ?: ( req.name ?: "" );
	if ( structKeyExists( req, "error" ) ) {
		isNew = !len( req.oldname ?: "" );
		v = req;
		v.idpinitiatedsso = structKeyExists( req, "idpinitiatedsso" );
		v.signrequests = structKeyExists( req, "signrequests" );
		v.wantassertionssigned = structKeyExists( req, "wantassertionssigned" );
		v.logoutresponsesigned = structKeyExists( req, "logoutresponsesigned" );
		v.signmetadata = structKeyExists( req, "signmetadata" );
		hasPassword = false;
	}
	else {
		stored = {};
		if ( len( req.name ?: "" ) ) {
			adminApi = new org.lucee.extension.saml.SAMLAdmin( session[ "password" & request.adminType ], request.adminType );
			stored = adminApi.getSpMetadata( req.name );
			isNew = false;
		}
		v = {
			name: stored.name ?: "",
			description: stored.description ?: "",
			idpinitiatedsso: stored.idpInitiatedSSO ?: false,
			entityid: stored.entityId ?: "",
			acsurl: stored.acsURL ?: "",
			acsbinding: stored.acsBinding ?: "POST",
			slourl: stored.sloURL ?: "",
			slobinding: stored.sloBinding ?: "REDIRECT",
			signrequests: stored.signRequests ?: false,
			wantassertionssigned: stored.wantAssertionsSigned ?: true,
			logoutresponsesigned: stored.logoutResponseSigned ?: false,
			signmetadata: stored.signMetadata ?: false,
			signkeystorepath: stored.signKeystorePath ?: "",
			signkeystorealias: stored.signKeystoreAlias ?: "",
			requeststore: stored.requestStore ?: "default"
		};
		hasPassword = len( stored.signKeystorePassword ?: "" ) > 0;
	}

	bindingSelect = function( name, value ) {
		return '<select name="#name#">'
			& '<option value="REDIRECT" #value == "REDIRECT" ? "selected" : ""#>HTTP REDIRECT</option>'
			& '<option value="POST" #value == "POST" ? "selected" : ""#>HTTP POST</option></select>';
	};
	checked = function( value ) {
		return isBoolean( value ) && value ? "checked" : "";
	};
</cfscript>
<cfoutput>
<cfif len( req.error ?: "" )>
	<div class="error" style="color:##c00;border:1px solid ##c00;padding:8px;margin-bottom:10px;">#htmlEditFormat( req.error )#</div>
</cfif>

<h2><cfif isNew>Add Service Provider<cfelse>Edit Service Provider : #htmlEditFormat( oldname )#</cfif></h2>

<form method="post" action="#action( 'save' )#" autocomplete="off">
	<input type="hidden" name="oldname" value="#isNew ? '' : htmlEditFormat( oldname )#">
	<table class="maintbl">
		<tbody>
			<tr>
				<th scope="row">Name*</th>
				<td><input type="text" name="name" class="large" required value="#htmlEditFormat( v.name ?: '' )#"></td>
			</tr>
			<tr>
				<th scope="row">Description</th>
				<td><textarea name="description" class="large" style="height:50px;">#htmlEditFormat( v.description ?: '' )#</textarea></td>
			</tr>
			<tr>
				<th scope="row">IdP Initiated SSO</th>
				<td><input type="checkbox" class="checkbox" name="idpinitiatedsso" value="true" #checked( v.idpinitiatedsso )#>
					<span class="comment">accept logins started at the IdP (unsolicited responses)</span></td>
			</tr>
			<tr>
				<th scope="row">Entity Id*</th>
				<td><input type="text" name="entityid" class="xlarge" required value="#htmlEditFormat( v.entityid ?: '' )#">
					<div class="comment">Unique identifier of this application at the IdP (for Keycloak: the Client ID).</div></td>
			</tr>
			<tr>
				<th scope="row">ACS (Assertion Consumer Service) URL*</th>
				<td><input type="text" name="acsurl" class="xlarge" required placeholder="https://myapp.example.com/saml/acs.cfm" value="#htmlEditFormat( v.acsurl ?: '' )#"></td>
			</tr>
			<tr>
				<th scope="row">ACS Binding*</th>
				<td>#bindingSelect( "acsbinding", v.acsbinding ?: "POST" )#</td>
			</tr>
			<tr>
				<th scope="row">SLO URL</th>
				<td><input type="text" name="slourl" class="xlarge" value="#htmlEditFormat( v.slourl ?: '' )#"></td>
			</tr>
			<tr>
				<th scope="row">SLO Binding</th>
				<td>#bindingSelect( "slobinding", v.slobinding ?: "REDIRECT" )#</td>
			</tr>
			<tr>
				<th scope="row">Sign Requests</th>
				<td><input type="checkbox" class="checkbox" name="signrequests" value="true" #checked( v.signrequests )#></td>
			</tr>
			<tr>
				<th scope="row">Want Assertions Signed</th>
				<td><input type="checkbox" class="checkbox" name="wantassertionssigned" value="true" #checked( v.wantassertionssigned )#></td>
			</tr>
			<tr>
				<th scope="row">Logout Response Signed</th>
				<td><input type="checkbox" class="checkbox" name="logoutresponsesigned" value="true" #checked( v.logoutresponsesigned )#></td>
			</tr>
			<tr>
				<th scope="row">Sign Metadata</th>
				<td><input type="checkbox" class="checkbox" name="signmetadata" value="true" #checked( v.signmetadata ?: false )#>
					<span class="comment">sign the generated SP metadata XML</span></td>
			</tr>
			<tr>
				<th scope="row">Signing Keystore Path</th>
				<td><input type="text" name="signkeystorepath" class="xlarge" placeholder="/path/to/sp-keystore.p12" value="#htmlEditFormat( v.signkeystorepath ?: '' )#">
					<div class="comment">Path on the server to a PKCS12 or JKS keystore. Required when requests, logout responses or the metadata are signed.
						When set, its certificate is also published in the metadata for encrypted assertions.</div></td>
			</tr>
			<tr>
				<th scope="row">Signing Keystore Password</th>
				<td><input type="password" name="signkeystorepassword" class="large" autocomplete="new-password" placeholder="#hasPassword ? '(unchanged)' : ''#"></td>
			</tr>
			<tr>
				<th scope="row">Signing Keystore Alias</th>
				<td><input type="text" name="signkeystorealias" class="large" value="#htmlEditFormat( v.signkeystorealias ?: '' )#"></td>
			</tr>
			<tr>
				<th scope="row">Request Store</th>
				<td><select name="requeststore">
					<cfloop list="default:Default,redis:Redis,cache:Cache" item="o">
						<option value="#listFirst( o, ':' )#" #( v.requeststore ?: 'default' ) == listFirst( o, ':' ) ? 'selected' : ''#>#listLast( o, ':' )#</option>
					</cfloop>
				</select>
				<div class="comment">
					The request store matches outgoing requests with the responses of the identity provider to protect against replay attacks.<br>
					1. Default - stores the requests in memory of this server.<br>
					2. Redis - stores the requests in the Redis cache used for sessions (for clusters).<br>
					3. Cache - uses the cache defined in the caching settings of the application, the server default cache otherwise.
				</div></td>
			</tr>
		</tbody>
		<tfoot>
			<tr>
				<td colspan="2">
					<input type="submit" class="bl button submit" value="#isNew ? 'Add SP' : 'Update SP'#">
					<a class="br button" href="#action( 'overview' )#">Cancel Edit</a>
				</td>
			</tr>
		</tfoot>
	</table>
</form>
</cfoutput>
