package org.lucee.extension.saml.message;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Builds a SAML 2.0 &lt;samlp:LogoutResponse&gt; (SAML core 3.7.2, a StatusResponseType) that answers
 * a LogoutRequest of the IdP.
 *
 * Like {@link LogoutRequestBuilder} the message is not signed here, signing depends on the binding
 * and happens when it is sent (SendSAMLLogoutResponse).
 */
public final class LogoutResponseBuilder {

	public static final String STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
	/** the SP could not end the session (SAML core 3.2.2.2: the request failed at the responder) */
	public static final String STATUS_RESPONDER = "urn:oasis:names:tc:SAML:2.0:status:Responder";

	private LogoutResponseBuilder() {}

	/**
	 * @param sp the responder, its entity id is the Issuer
	 * @param destination the IdP endpoint the response is sent to (from the IdP configuration, never
	 *            from the request)
	 * @param inResponseTo ID of the LogoutRequest that is answered
	 * @param statusCode top level status code, for example {@link #STATUS_SUCCESS}
	 */
	public static Document build(SPConfig sp, String destination, String inResponseTo, String statusCode, String id, String issueInstant) throws Exception {
		return build(sp, destination, inResponseTo, statusCode, null, id, issueInstant);
	}

	/**
	 * @param statusMessage optional samlp:StatusMessage (shown by some IdPs), null or empty for none
	 */
	public static Document build(SPConfig sp, String destination, String inResponseTo, String statusCode, String statusMessage, String id, String issueInstant)
			throws Exception {
		if (isEmpty(destination)) throw new IllegalArgumentException("a destination is required for a logout response");
		if (isEmpty(inResponseTo)) throw new IllegalArgumentException("the ID of the answered logout request is required");
		Document doc = XMLUtil.newDocument();

		Element rsp = doc.createElementNS(SAMLConstants.NS_PROTOCOL, "samlp:LogoutResponse");
		rsp.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:samlp", SAMLConstants.NS_PROTOCOL);
		rsp.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:saml", SAMLConstants.NS_ASSERTION);
		rsp.setAttribute("ID", id);
		rsp.setAttribute("Version", SAMLConstants.VERSION);
		rsp.setAttribute("IssueInstant", issueInstant);
		rsp.setAttribute("Destination", destination);
		rsp.setAttribute("InResponseTo", inResponseTo);
		rsp.setIdAttribute("ID", true);
		doc.appendChild(rsp);

		// order defined by the schema: Issuer, (Signature), (Extensions), Status
		Element issuer = doc.createElementNS(SAMLConstants.NS_ASSERTION, "saml:Issuer");
		issuer.setTextContent(sp.getEntityId());
		rsp.appendChild(issuer);

		Element status = doc.createElementNS(SAMLConstants.NS_PROTOCOL, "samlp:Status");
		Element code = doc.createElementNS(SAMLConstants.NS_PROTOCOL, "samlp:StatusCode");
		code.setAttribute("Value", statusCode);
		status.appendChild(code);
		if (!isEmpty(statusMessage)) {
			Element msg = doc.createElementNS(SAMLConstants.NS_PROTOCOL, "samlp:StatusMessage");
			msg.setTextContent(statusMessage);
			status.appendChild(msg);
		}
		rsp.appendChild(status);
		return doc;
	}

	private static boolean isEmpty(String s) {
		return s == null || s.trim().isEmpty();
	}
}
