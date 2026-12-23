package org.lucee.extension.saml.message;

import java.io.StringReader;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.Binding;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.exp.PageException;
import lucee.runtime.type.Struct;

/**
 * Reads the values needed for an IdP configuration from SAML 2.0 IdP metadata
 * (&lt;md:EntityDescriptor&gt; with a &lt;md:IDPSSODescriptor&gt;).
 *
 * The result uses the IdP configuration keys: entityID, ssoURL, ssoBinding, sloURL, sloBinding,
 * signRequests, signCertificate, encryptCertificate.
 */
public final class IdPMetadataParser {

	private IdPMetadataParser() {}

	public static Struct parse(String xml) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		Document doc;
		try {
			doc = XMLUtil.newDocumentBuilderFactory().newDocumentBuilder().parse(new InputSource(new StringReader(xml.trim())));
		}
		catch (Exception e) {
			throw engine.getExceptionUtil().createApplicationException("the IdP metadata is not valid XML: " + e.getMessage());
		}

		// first EntityDescriptor that has an IDPSSODescriptor (metadata can also be an EntitiesDescriptor)
		Element idpsso = null;
		Element entity = null;
		NodeList list = doc.getElementsByTagNameNS(SAMLConstants.NS_METADATA, "IDPSSODescriptor");
		if (list.getLength() > 0) {
			idpsso = (Element) list.item(0);
			Node p = idpsso.getParentNode();
			if (p instanceof Element && "EntityDescriptor".equals(p.getLocalName())) entity = (Element) p;
		}
		if (idpsso == null || entity == null) throw engine.getExceptionUtil()
				.createApplicationException("the metadata does not contain an identity provider definition (md:EntityDescriptor with md:IDPSSODescriptor)");

		Struct result = engine.getCreationUtil().createStruct();
		result.setEL("entityID", entity.getAttribute("entityID"));

		Element sso = pickService(idpsso, "SingleSignOnService");
		if (sso == null) throw engine.getExceptionUtil().createApplicationException("the IdP metadata does not define a SingleSignOnService with a HTTP-Redirect or HTTP-POST binding");
		result.setEL("ssoURL", sso.getAttribute("Location"));
		result.setEL("ssoBinding", Binding.parse(sso.getAttribute("Binding")).name());

		Element slo = pickService(idpsso, "SingleLogoutService");
		result.setEL("sloURL", slo == null ? "" : slo.getAttribute("Location"));
		result.setEL("sloBinding", slo == null ? Binding.REDIRECT.name() : Binding.parse(slo.getAttribute("Binding")).name());

		result.setEL("signRequests", Boolean.valueOf("true".equalsIgnoreCase(idpsso.getAttribute("WantAuthnRequestsSigned"))));

		String signCert = "";
		String encCert = "";
		NodeList kds = idpsso.getElementsByTagNameNS(SAMLConstants.NS_METADATA, "KeyDescriptor");
		for (int i = 0; i < kds.getLength(); i++) {
			Element kd = (Element) kds.item(i);
			if (kd.getParentNode() != idpsso) continue;
			NodeList certs = kd.getElementsByTagNameNS(SAMLConstants.NS_DSIG, "X509Certificate");
			if (certs.getLength() == 0) continue;
			String cert = certs.item(0).getTextContent().replaceAll("\\s+", "");
			String use = kd.getAttribute("use");
			if ((use.isEmpty() || "signing".equals(use)) && signCert.isEmpty()) signCert = cert;
			if ((use.isEmpty() || "encryption".equals(use)) && encCert.isEmpty()) encCert = cert;
		}
		result.setEL("signCertificate", signCert);
		result.setEL("encryptCertificate", encCert);
		return result;
	}

	/**
	 * prefers HTTP-Redirect, then HTTP-POST; other bindings (SOAP, Artifact) are not supported
	 */
	private static Element pickService(Element idpsso, String name) {
		Element post = null;
		NodeList list = idpsso.getElementsByTagNameNS(SAMLConstants.NS_METADATA, name);
		for (int i = 0; i < list.getLength(); i++) {
			Element e = (Element) list.item(i);
			String b = e.getAttribute("Binding");
			if (SAMLConstants.BINDING_HTTP_REDIRECT.equals(b)) return e;
			if (SAMLConstants.BINDING_HTTP_POST.equals(b) && post == null) post = e;
		}
		return post;
	}
}
