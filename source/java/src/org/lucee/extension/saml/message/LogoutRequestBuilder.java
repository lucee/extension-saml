package org.lucee.extension.saml.message;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Builds a SAML 2.0 &lt;samlp:LogoutRequest&gt; (SP initiated Single Logout) for a IdP/SP pair.
 *
 * Like {@link AuthnRequestBuilder} the message is not signed here, signing depends on the binding
 * and happens when it is sent (InitSAMLLogoutRequest).
 */
public final class LogoutRequestBuilder {

	public static final String REASON_USER = "urn:oasis:names:tc:SAML:2.0:logout:user";

	private LogoutRequestBuilder() {}

	public static Document build(IdPConfig idp, SPConfig sp, String nameId, String nameIdFormat, String sessionIndex) throws Exception {
		return build(idp, sp, nameId, nameIdFormat, sessionIndex, XMLUtil.newID(), XMLUtil.now());
	}

	public static Document build(IdPConfig idp, SPConfig sp, String nameId, String nameIdFormat, String sessionIndex, String id, String issueInstant) throws Exception {
		return build(idp, sp, nameId, nameIdFormat, sessionIndex, null, null, id, issueInstant);
	}

	/**
	 * @param nameQualifier NameQualifier attribute of the NameID (the IdP namespace), optional
	 * @param spNameQualifier SPNameQualifier attribute of the NameID (the SP namespace), optional
	 */
	public static Document build(IdPConfig idp, SPConfig sp, String nameId, String nameIdFormat, String sessionIndex, String nameQualifier, String spNameQualifier, String id,
			String issueInstant) throws Exception {
		if (isEmpty(idp.getSloUrl())) {
			throw new IllegalStateException("the IdP [" + idp.getName() + "] has no Single Logout URL, define the setting [sloURL] to log out at the IdP");
		}
		if (isEmpty(nameId)) throw new IllegalArgumentException("a NameID is required for a logout request");
		Document doc = XMLUtil.newDocument();

		Element req = doc.createElementNS(SAMLConstants.NS_PROTOCOL, "samlp:LogoutRequest");
		req.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:samlp", SAMLConstants.NS_PROTOCOL);
		req.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:saml", SAMLConstants.NS_ASSERTION);
		req.setAttribute("ID", id);
		req.setAttribute("Version", SAMLConstants.VERSION);
		req.setAttribute("IssueInstant", issueInstant);
		req.setAttribute("Destination", idp.getSloUrl());
		req.setAttribute("Reason", REASON_USER);
		req.setIdAttribute("ID", true);
		doc.appendChild(req);

		// order defined by the schema: Issuer, (Signature), NameID, SessionIndex*
		Element issuer = doc.createElementNS(SAMLConstants.NS_ASSERTION, "saml:Issuer");
		issuer.setTextContent(sp.getEntityId());
		req.appendChild(issuer);

		Element nid = doc.createElementNS(SAMLConstants.NS_ASSERTION, "saml:NameID");
		// NameIDType attributes (SAML core 2.2.2); must match the NameID of the assertion when the IdP issued qualifiers
		if (!isEmpty(nameQualifier)) nid.setAttribute("NameQualifier", nameQualifier);
		if (!isEmpty(spNameQualifier)) nid.setAttribute("SPNameQualifier", spNameQualifier);
		if (!isEmpty(nameIdFormat)) nid.setAttribute("Format", nameIdFormat);
		nid.setTextContent(nameId);
		req.appendChild(nid);

		if (!isEmpty(sessionIndex)) {
			Element si = doc.createElementNS(SAMLConstants.NS_PROTOCOL, "samlp:SessionIndex");
			si.setTextContent(sessionIndex);
			req.appendChild(si);
		}
		return doc;
	}

	private static boolean isEmpty(String s) {
		return s == null || s.trim().isEmpty();
	}
}
