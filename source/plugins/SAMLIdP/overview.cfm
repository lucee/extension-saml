<cfscript>
	adminApi = new org.lucee.extension.saml.SAMLAdmin( session[ "password" & request.adminType ], request.adminType );
	idps = adminApi.listIdpMetadata();
	typeLabels = { url: "SAML URL", rawxml: "SAML definition", file: "XML file", manual: "Manual" };
	messages = { saved: "Identity provider [{item}] saved.", deleted: "Identity provider [{item}] deleted.", refreshed: "Metadata of identity provider [{item}] refreshed." };
</cfscript>
<cfoutput>
<cfif len( req.error ?: "" )>
	<div class="error" style="color:##c00;border:1px solid ##c00;padding:8px;margin-bottom:10px;">#htmlEditFormat( req.error )#</div>
<cfelseif structKeyExists( messages, req.msg ?: "" )>
	<div style="color:##286f00;border:1px solid ##5cb85c;background:##eef8e9;padding:8px;margin-bottom:10px;">#htmlEditFormat( replace( messages[ req.msg ], "{item}", req.item ?: "" ) )#</div>
</cfif>

<h2>Identity Providers</h2>
<cfif arrayLen( idps )>
	<table class="maintbl">
		<thead>
			<tr>
				<th>Name</th>
				<th>Entity Id</th>
				<th>SSO URL</th>
				<th>Configuration</th>
				<th width="1%"></th>
			</tr>
		</thead>
		<tbody>
		<cfloop array="#idps#" item="idp">
			<tr>
				<td><a href="#action( 'edit', 'name=' & urlEncodedFormat( idp.name ) )#"><b>#htmlEditFormat( idp.name )#</b></a>
					<cfif len( idp.description ?: "" )><br><span class="comment">#htmlEditFormat( idp.description )#</span></cfif></td>
				<td>#htmlEditFormat( idp.entityID ?: "" )#</td>
				<td>#htmlEditFormat( idp.ssoURL ?: "" )# <span class="comment">(#htmlEditFormat( idp.ssoBinding ?: "" )#)</span></td>
				<td>#typeLabels[ idp.configType ?: "manual" ] ?: ""#
					<cfif ( idp.configType ?: "" ) == "url"><br><span class="comment">last refresh: #htmlEditFormat( idp.lastRefresh ?: "-" )#</span></cfif></td>
				<td nowrap="nowrap">
					<form method="post" action="#action( 'delete' )#" style="display:inline" onsubmit="return confirm('Delete identity provider #htmlEditFormat( jsStringFormat( idp.name ) )#?');">
						<input type="hidden" name="name" value="#htmlEditFormat( idp.name )#">
						<a class="button" href="#action( 'edit', 'name=' & urlEncodedFormat( idp.name ) )#">Edit</a>
						<cfif ( idp.configType ?: "" ) == "url">
							<a class="button" href="#action( 'refresh', 'name=' & urlEncodedFormat( idp.name ) )#">Refresh</a>
						</cfif>
						<input type="submit" class="button" value="Delete">
					</form>
				</td>
			</tr>
		</cfloop>
		</tbody>
	</table>
<cfelse>
	<p>No identity providers are defined yet.</p>
</cfif>
<br>
<a class="button submit" href="#action( 'edit' )#">Add Identity Provider</a>
</cfoutput>
