package org.lucee.extension.saml;

public final class SAMLConstants {

	private SAMLConstants() {}

	// namespaces
	public static final String NS_PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol";
	public static final String NS_ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion";
	public static final String NS_METADATA = "urn:oasis:names:tc:SAML:2.0:metadata";
	public static final String NS_DSIG = "http://www.w3.org/2000/09/xmldsig#";

	// bindings
	public static final String BINDING_HTTP_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
	public static final String BINDING_HTTP_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

	// name id formats
	public static final String NAMEID_FORMAT_UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

	public static final String VERSION = "2.0";
}
