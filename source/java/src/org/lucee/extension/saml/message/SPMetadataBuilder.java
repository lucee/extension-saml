package org.lucee.extension.saml.message;

import java.security.cert.X509Certificate;
import java.util.Base64;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.util.KeystoreUtil;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Builds the SAML 2.0 metadata (&lt;md:EntityDescriptor&gt;) for a service provider.
 */
public final class SPMetadataBuilder {

	private SPMetadataBuilder() {}

	public static Document build(SPConfig sp) throws Exception {
		Document doc = XMLUtil.newDocument();
		doc.setXmlStandalone(true);

		Element ed = doc.createElementNS(SAMLConstants.NS_METADATA, "md:EntityDescriptor");
		ed.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:md", SAMLConstants.NS_METADATA);
		ed.setAttribute("entityID", sp.getEntityId());
		doc.appendChild(ed);

		Element spsso = doc.createElementNS(SAMLConstants.NS_METADATA, "md:SPSSODescriptor");
		spsso.setAttribute("AuthnRequestsSigned", String.valueOf(sp.isSignRequests()));
		spsso.setAttribute("WantAssertionsSigned", String.valueOf(sp.isWantAssertionsSigned()));
		spsso.setAttribute("protocolSupportEnumeration", SAMLConstants.NS_PROTOCOL);
		ed.appendChild(spsso);

		// the certificate the IdP needs to verify what the SP signs (AuthnRequest/LogoutRequest with
		// signRequests, LogoutResponse with logoutResponseSigned, the metadata with signMetadata) and
		// encrypts assertions for (decrypted with the key of the same keystore); only the certificate,
		// never the key
		X509Certificate cert = null;
		if (sp.hasKeystore() || sp.isSignRequests() || sp.isLogoutResponseSigned() || sp.isSignMetadata()) {
			cert = KeystoreUtil.getSigningKey(sp).certificate;
			if (cert == null) throw new IllegalStateException("the keystore of the SP [" + sp.getName() + "] has no certificate for the alias [" + sp.getSignKeystoreAlias() + "]");
		}
		if (sp.isSignRequests() || sp.isLogoutResponseSigned() || sp.isSignMetadata()) {
			spsso.appendChild(keyDescriptor(doc, "signing", cert));
		}
		if (cert != null) {
			Element kd = keyDescriptor(doc, "encryption", cert);
			// what AssertionDecrypter accepts in any response (AES-CBC only in signed responses, not advertised)
			for (String alg: ENCRYPTION_METHODS) {
				Element em = doc.createElementNS(SAMLConstants.NS_METADATA, "md:EncryptionMethod");
				em.setAttribute("Algorithm", alg);
				kd.appendChild(em);
			}
			spsso.appendChild(kd);
		}

		// element order is defined by the schema: KeyDescriptor, SingleLogoutService, NameIDFormat, AssertionConsumerService
		if (sp.getSloUrl() != null) {
			Element slo = doc.createElementNS(SAMLConstants.NS_METADATA, "md:SingleLogoutService");
			slo.setAttribute("Binding", sp.getSloBinding().getURN());
			slo.setAttribute("Location", sp.getSloUrl());
			spsso.appendChild(slo);
		}

		Element nif = doc.createElementNS(SAMLConstants.NS_METADATA, "md:NameIDFormat");
		nif.setTextContent(SAMLConstants.NAMEID_FORMAT_UNSPECIFIED);
		spsso.appendChild(nif);

		Element acs = doc.createElementNS(SAMLConstants.NS_METADATA, "md:AssertionConsumerService");
		acs.setAttribute("Binding", sp.getAcsBinding().getURN());
		acs.setAttribute("Location", sp.getAcsUrl());
		acs.setAttribute("index", "0");
		acs.setAttribute("isDefault", "true");
		spsso.appendChild(acs);

		// enveloped signature as first child of the EntityDescriptor (metadata schema 2.3.2)
		if (sp.isSignMetadata()) {
			ed.setAttribute("ID", XMLUtil.newID());
			ed.setIdAttribute("ID", true);
			SignatureUtil.signEnvelopedBefore(ed, ed.getFirstChild(), KeystoreUtil.getSigningKey(sp));
		}
		return doc;
	}

	private static final String[] ENCRYPTION_METHODS = { "http://www.w3.org/2009/xmlenc11#aes256-gcm", "http://www.w3.org/2009/xmlenc11#aes128-gcm",
			"http://www.w3.org/2009/xmlenc11#rsa-oaep", "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" };

	private static Element keyDescriptor(Document doc, String use, X509Certificate cert) throws Exception {
		Element kd = doc.createElementNS(SAMLConstants.NS_METADATA, "md:KeyDescriptor");
		kd.setAttribute("use", use);
		Element ki = doc.createElementNS(SAMLConstants.NS_DSIG, "ds:KeyInfo");
		ki.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:ds", SAMLConstants.NS_DSIG);
		Element data = doc.createElementNS(SAMLConstants.NS_DSIG, "ds:X509Data");
		Element c = doc.createElementNS(SAMLConstants.NS_DSIG, "ds:X509Certificate");
		c.setTextContent(Base64.getEncoder().encodeToString(cert.getEncoded()));
		data.appendChild(c);
		ki.appendChild(data);
		kd.appendChild(ki);
		return kd;
	}
}
