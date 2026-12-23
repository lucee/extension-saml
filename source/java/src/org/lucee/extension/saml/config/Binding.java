package org.lucee.extension.saml.config;

import org.lucee.extension.saml.SAMLConstants;

/**
 * SAML 2.0 HTTP bindings supported by the configurations ("REDIRECT" and "POST").
 */
public enum Binding {

	REDIRECT(SAMLConstants.BINDING_HTTP_REDIRECT), POST(SAMLConstants.BINDING_HTTP_POST);

	private final String urn;

	Binding(String urn) {
		this.urn = urn;
	}

	/**
	 * @return the SAML binding URN, e.g. urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST
	 */
	public String getURN() {
		return urn;
	}

	/**
	 * accepts "REDIRECT", "POST", "HTTP-Redirect", "HTTP-POST" or the full binding URN (case insensitive)
	 *
	 * @return the binding or null if the value is not a known binding
	 */
	public static Binding parse(String value) {
		if (value == null) return null;
		String v = value.trim();
		for (Binding b: values()) {
			if (b.name().equalsIgnoreCase(v) || b.urn.equalsIgnoreCase(v) || ("HTTP-" + b.name()).equalsIgnoreCase(v)) return b;
		}
		return null;
	}
}
