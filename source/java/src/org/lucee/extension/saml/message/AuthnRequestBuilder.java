package org.lucee.extension.saml.message;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Builds a SAML 2.0 &lt;samlp:AuthnRequest&gt; for a IdP/SP pair.
 *
 * Signing is not done here: with the HTTP-Redirect binding the signature is applied to the query
 * string, with HTTP-POST it is embedded. Both happen when the message is sent (InitSAMLAuthRequest).
 */
public final class AuthnRequestBuilder {

	private AuthnRequestBuilder() {}

	public static Document build(IdPConfig idp, SPConfig sp) throws Exception {
		return build(idp, sp, XMLUtil.newID(), XMLUtil.now());
	}

	public static Document build(IdPConfig idp, SPConfig sp, String id, String issueInstant) throws Exception {
		Document doc = XMLUtil.newDocument();

		Element req = doc.createElementNS(SAMLConstants.NS_PROTOCOL, "samlp:AuthnRequest");
		req.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:samlp", SAMLConstants.NS_PROTOCOL);
		req.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:saml", SAMLConstants.NS_ASSERTION);
		req.setAttribute("ID", id);
		req.setAttribute("Version", SAMLConstants.VERSION);
		req.setAttribute("IssueInstant", issueInstant);
		req.setAttribute("Destination", idp.getSsoUrl());
		req.setAttribute("ProtocolBinding", sp.getAcsBinding().getURN());
		req.setAttribute("AssertionConsumerServiceURL", sp.getAcsUrl());
		req.setIdAttribute("ID", true);
		doc.appendChild(req);

		Element issuer = doc.createElementNS(SAMLConstants.NS_ASSERTION, "saml:Issuer");
		issuer.setTextContent(sp.getEntityId());
		req.appendChild(issuer);

		Element policy = doc.createElementNS(SAMLConstants.NS_PROTOCOL, "samlp:NameIDPolicy");
		policy.setAttribute("Format", SAMLConstants.NAMEID_FORMAT_UNSPECIFIED);
		policy.setAttribute("AllowCreate", "true");
		req.appendChild(policy);

		return doc;
	}
}
