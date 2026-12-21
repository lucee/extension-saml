<cfscript>
	// values: submitted form (after a validation error) > stored configuration > defaults
	isNew = !len( req.name ?: "" ) && !len( req.oldname ?: "" );
	oldname = req.oldname ?: ( req.name ?: "" );
	stored = {};
	if ( !structKeyExists( req, "error" ) && len( req.name ?: "" ) ) {
		adminApi = new org.lucee.extension.saml.SAMLAdmin( session[ "password" & request.adminType ], request.adminType );
		stored = adminApi.getIdpMetadata( req.name );
		isNew = false;
	}
	if ( structKeyExists( req, "error" ) ) {
		v = req;
		v.metadataXML = req.rawxml ?: "";
		v.metadataURL = req.url ?: "";
		v.signRequests = structKeyExists( req, "signrequests" );
		v.encryptRequests = structKeyExists( req, "encryptrequests" );
		isNew = !len( req.oldname ?: "" );
	}
	else {
		v = {
			name: stored.name ?: "",
			description: stored.description ?: "",
			refreshinterval: stored.refreshInterval ?: "1,0,0,0",
			configtype: stored.configType ?: "url",
			metadataURL: stored.metadataURL ?: "",
			metadataXML: stored.metadataXML ?: "",
			entityid: stored.entityID ?: "",
			ssourl: stored.ssoURL ?: "",
			ssobinding: stored.ssoBinding ?: "REDIRECT",
			slourl: stored.sloURL ?: "",
			slobinding: stored.sloBinding ?: "REDIRECT",
			logoutresponseurl: stored.logoutResponseURL ?: "",
			signRequests: stored.signRequests ?: false,
			encryptRequests: stored.encryptRequests ?: false,
			signcertificate: stored.signCertificate ?: "",
			encryptcertificate: stored.encryptCertificate ?: ""
		};
	}
	types = [ [ "url", "Import from SAML URL" ], [ "rawxml", "Import from an existing SAML Definition" ], [ "file", "Import from XML file in local system" ], [ "manual", "Create your own SAML Definition" ] ];
</cfscript>
<cfoutput>
<cfif len( req.error ?: "" )>
	<div class="error" style="color:##c00;border:1px solid ##c00;padding:8px;margin-bottom:10px;">#htmlEditFormat( req.error )#</div>
</cfif>

<h2><cfif isNew>Add Identity Provider<cfelse>Edit Identity Provider : #htmlEditFormat( oldname )#</cfif></h2>

<form method="post" action="#action( 'save' )#" enctype="multipart/form-data">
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
				<th scope="row">Refresh Interval</th>
				<td><input type="text" name="refreshinterval" class="small" value="#htmlEditFormat( v.refreshinterval ?: '1,0,0,0' )#">
					<div class="comment">Indicates how often the metadata must be refreshed. Takes the format &lt;days,hours,minutes,seconds&gt;</div></td>
			</tr>
			<tr>
				<th scope="row">Type of Identity Provider Configuration</th>
				<td>
					<cfloop array="#types#" item="t">
						<label style="margin-right:15px;white-space:nowrap;"><input type="radio" name="configtype" value="#t[ 1 ]#" onclick="samlShowType(this.value)" #( v.configtype ?: 'url' ) == t[ 1 ] ? 'checked' : ''#> #t[ 2 ]#</label>
					</cfloop>
				</td>
			</tr>
		</tbody>
		<!--- import from URL --->
		<tbody class="saml-type saml-type-url">
			<tr>
				<th scope="row">SAML URL*</th>
				<td><input type="text" name="url" class="xlarge" placeholder="https://idp.example.com/metadata" value="#htmlEditFormat( v.metadataURL ?: '' )#">
					<div class="comment">URL of the IdP metadata, e.g. for Keycloak http://{host}/realms/{realm}/protocol/saml/descriptor</div></td>
			</tr>
		</tbody>
		<!--- existing SAML definition --->
		<tbody class="saml-type saml-type-rawxml">
			<tr>
				<th scope="row">SAML Definition*</th>
				<td><textarea name="rawxml" class="xlarge" style="height:180px;font-family:monospace;font-size:11px;" placeholder="&lt;md:EntityDescriptor ...&gt;">#htmlEditFormat( ( v.configtype ?: '' ) == 'rawxml' ? ( v.metadataXML ?: '' ) : '' )#</textarea></td>
			</tr>
		</tbody>
		<!--- XML file --->
		<tbody class="saml-type saml-type-file">
			<tr>
				<th scope="row">Metadata XML File*</th>
				<td><input type="file" name="metadatafile" accept=".xml,text/xml,application/xml">
					<cfif !isNew && ( v.configtype ?: '' ) == "file"><div class="comment">Leave empty to keep the metadata imported before.</div></cfif></td>
			</tr>
		</tbody>
		<!--- manual definition --->
		<tbody class="saml-type saml-type-manual">
			<tr>
				<th scope="row">Entity Id*</th>
				<td><input type="text" name="entityid" class="xlarge" value="#htmlEditFormat( v.entityid ?: '' )#"></td>
			</tr>
			<tr>
				<th scope="row">SSO URL*</th>
				<td><input type="text" name="ssourl" class="xlarge" value="#htmlEditFormat( v.ssourl ?: '' )#"></td>
			</tr>
			<tr>
				<th scope="row">SSO Binding</th>
				<td><select name="ssobinding">
					<option value="REDIRECT" #( v.ssobinding ?: '' ) == 'REDIRECT' ? 'selected' : ''#>HTTP REDIRECT</option>
					<option value="POST" #( v.ssobinding ?: '' ) == 'POST' ? 'selected' : ''#>HTTP POST</option>
				</select></td>
			</tr>
			<tr>
				<th scope="row">SLO URL</th>
				<td><input type="text" name="slourl" class="xlarge" value="#htmlEditFormat( v.slourl ?: '' )#"></td>
			</tr>
			<tr>
				<th scope="row">SLO Binding</th>
				<td><select name="slobinding">
					<option value="REDIRECT" #( v.slobinding ?: '' ) == 'REDIRECT' ? 'selected' : ''#>HTTP REDIRECT</option>
					<option value="POST" #( v.slobinding ?: '' ) == 'POST' ? 'selected' : ''#>HTTP POST</option>
				</select></td>
			</tr>
			<tr>
				<th scope="row">Sign Certificate</th>
				<td><textarea name="signcertificate" class="xlarge" style="height:90px;font-family:monospace;font-size:11px;" placeholder="-----BEGIN CERTIFICATE----- ... or path to a .pem/.cer file">#htmlEditFormat( v.signcertificate ?: '' )#</textarea>
					<div class="comment">Certificate the IdP signs its responses with.</div></td>
			</tr>
			<tr>
				<th scope="row">Encrypt Certificate</th>
				<td><textarea name="encryptcertificate" class="xlarge" style="height:90px;font-family:monospace;font-size:11px;">#htmlEditFormat( v.encryptcertificate ?: '' )#</textarea>
					<div class="comment">Required when Encrypt Requests is enabled.</div></td>
			</tr>
		</tbody>
		<!--- options for every type --->
		<tbody>
			<tr>
				<th scope="row">Logout Response URL</th>
				<td><input type="text" name="logoutresponseurl" class="xlarge" value="#htmlEditFormat( v.logoutresponseurl ?: '' )#">
					<div class="comment">Where the user is redirected after a logout initiated by the IdP.</div></td>
			</tr>
			<tr>
				<th scope="row">Sign Requests</th>
				<td><input type="checkbox" class="checkbox" name="signrequests" value="true" #( v.signRequests ?: false ) ? 'checked' : ''#>
					<cfif isNew><span class="comment">when importing metadata, unchecked uses the IdP's WantAuthnRequestsSigned</span></cfif></td>
			</tr>
			<tr>
				<th scope="row">Encrypt Requests</th>
				<td><input type="checkbox" class="checkbox" name="encryptrequests" value="true" #( v.encryptRequests ?: false ) ? 'checked' : ''#></td>
			</tr>
		</tbody>
		<cfif !isNew && ( v.configtype ?: 'manual' ) != "manual" && !structKeyExists( req, "error" )>
		<tbody>
			<tr><th colspan="2" style="text-align:left;padding-top:15px;">Values read from the metadata</th></tr>
			<tr><th scope="row">Entity Id</th><td>#htmlEditFormat( stored.entityID ?: '' )#</td></tr>
			<tr><th scope="row">SSO URL</th><td>#htmlEditFormat( stored.ssoURL ?: '' )# (#htmlEditFormat( stored.ssoBinding ?: '' )#)</td></tr>
			<tr><th scope="row">SLO URL</th><td>#htmlEditFormat( stored.sloURL ?: '' )# (#htmlEditFormat( stored.sloBinding ?: '' )#)</td></tr>
			<tr><th scope="row">Sign Certificate</th><td>#len( stored.signCertificate ?: '' ) ? 'yes' : 'no'#</td></tr>
			<tr><th scope="row">Encrypt Certificate</th><td>#len( stored.encryptCertificate ?: '' ) ? 'yes' : 'no'#</td></tr>
		</tbody>
		</cfif>
		<tfoot>
			<tr>
				<td colspan="2">
					<input type="submit" class="bl button submit" value="#isNew ? 'Add IDP' : 'Update IDP'#">
					<a class="br button" href="#action( 'overview' )#">Cancel Edit</a>
				</td>
			</tr>
		</tfoot>
	</table>
</form>

<script>
function samlShowType(type) {
	var groups = document.querySelectorAll(".saml-type");
	for (var i = 0; i < groups.length; i++) {
		groups[i].style.display = groups[i].classList.contains("saml-type-" + type) ? "" : "none";
	}
}
samlShowType("#replace( jsStringFormat( v.configtype ?: 'url' ), '<', '\u003C', 'all' )#");
</script>
</cfoutput>
