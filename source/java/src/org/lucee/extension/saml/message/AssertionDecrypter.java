package org.lucee.extension.saml.message;

import java.io.ByteArrayInputStream;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Decrypts a saml:EncryptedAssertion (XML Encryption) with the private key of the SP and replaces it
 * in its document by the plain saml:Assertion.
 *
 * Supported: key transport rsa-1_5, rsa-oaep-mgf1p (xmlenc) and rsa-oaep (xmlenc11); data encryption
 * aes128/192/256-cbc and aes128/192/256-gcm.
 */
public final class AssertionDecrypter {

	private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
	private static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";
	private static final String DSIG = "http://www.w3.org/2000/09/xmldsig#";

	private AssertionDecrypter() {}

	/**
	 * @return the decrypted assertion, now placed in the tree instead of the EncryptedAssertion
	 */
	public static Element decrypt(Element encryptedAssertion, PrivateKey spKey) throws Exception {
		Element encData = child(encryptedAssertion, XENC, "EncryptedData");
		if (encData == null) throw new SecurityException("the EncryptedAssertion has no EncryptedData");

		// 1. the symmetric key, encrypted with the public key of the SP
		Element encKey = firstDescendant(encData, XENC, "EncryptedKey");
		if (encKey == null) throw new SecurityException("the EncryptedAssertion has no EncryptedKey");
		byte[] symKey = unwrapKey(encKey, cipherValue(encKey), spKey);

		// 2. the assertion, encrypted with the symmetric key
		String method = child(encData, XENC, "EncryptionMethod").getAttribute("Algorithm");
		byte[] plain = decryptData(method, symKey, cipherValue(encData));

		// 3. parse the assertion and put it in place of the EncryptedAssertion
		Document parsed = XMLUtil.newDocumentBuilderFactory().newDocumentBuilder().parse(new ByteArrayInputStream(plain));
		Element assertion = parsed.getDocumentElement();
		if (!SAMLConstants.NS_ASSERTION.equals(assertion.getNamespaceURI()) || !"Assertion".equals(assertion.getLocalName())) {
			throw new SecurityException("the encrypted content is not a saml:Assertion");
		}
		Element imported = (Element) encryptedAssertion.getOwnerDocument().importNode(assertion, true);
		encryptedAssertion.getParentNode().replaceChild(imported, encryptedAssertion);
		return imported;
	}

	private static byte[] unwrapKey(Element encKey, byte[] wrapped, PrivateKey key) throws Exception {
		Element method = child(encKey, XENC, "EncryptionMethod");
		String alg = method == null ? "" : method.getAttribute("Algorithm");
		Cipher rsa;
		if (alg.equals(XENC + "rsa-1_5")) {
			rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
			rsa.init(Cipher.DECRYPT_MODE, key);
		}
		else if (alg.equals(XENC + "rsa-oaep-mgf1p")) {
			rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
			rsa.init(Cipher.DECRYPT_MODE, key);
		}
		else if (alg.equals(XENC11 + "rsa-oaep")) {
			String digest = digestName(method);
			rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
			rsa.init(Cipher.DECRYPT_MODE, key,
					new OAEPParameterSpec(digest, "MGF1", new MGF1ParameterSpec(digest), PSource.PSpecified.DEFAULT));
		}
		else {
			throw new SecurityException("unsupported key encryption algorithm [" + alg + "]");
		}
		return rsa.doFinal(wrapped);
	}
	//service based ->

	private static byte[] decryptData(String alg, byte[] key, byte[] data) throws Exception {
		SecretKeySpec sk = new SecretKeySpec(key, "AES");
		if (alg.equals(XENC + "aes128-cbc") || alg.equals(XENC + "aes192-cbc") || alg.equals(XENC + "aes256-cbc")) {
			// IV is prepended to the ciphertext
			if (data.length < 32) throw new SecurityException("the encrypted assertion is too short");
			Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
			c.init(Cipher.DECRYPT_MODE, sk, new IvParameterSpec(data, 0, 16));
			return c.doFinal(data, 16, data.length - 16);
		}
		if (alg.equals(XENC11 + "aes128-gcm") || alg.equals(XENC11 + "aes192-gcm") || alg.equals(XENC11 + "aes256-gcm")) {
			// 12 byte IV prepended, authentication tag appended
			if (data.length < 12 + 16) throw new SecurityException("the encrypted assertion is too short");
			Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
			c.init(Cipher.DECRYPT_MODE, sk, new GCMParameterSpec(128, data, 0, 12));
			return c.doFinal(data, 12, data.length - 12);
		}
		throw new SecurityException("unsupported encryption algorithm [" + alg + "]");
	}

	private static String digestName(Element method) {
		Element dm = child(method, DSIG, "DigestMethod");
		String alg = dm == null ? "" : dm.getAttribute("Algorithm");
		if (alg.endsWith("#sha256")) return "SHA-256";
		if (alg.endsWith("#sha384")) return "SHA-384";
		if (alg.endsWith("#sha512")) return "SHA-512";
		return "SHA-1";
	}

	private static byte[] cipherValue(Element parent) {
		Element data = child(parent, XENC, "CipherData");
		Element value = data == null ? null : child(data, XENC, "CipherValue");
		if (value == null) throw new SecurityException("the encrypted data has no CipherValue");
		return Base64.getMimeDecoder().decode(value.getTextContent().trim());
	}

	private static Element child(Element parent, String ns, String name) {
		for (org.w3c.dom.Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
			if (n instanceof Element && ns.equals(n.getNamespaceURI()) && name.equals(n.getLocalName())) return (Element) n;
		}
		return null;
	}

	private static Element firstDescendant(Element el, String ns, String name) {
		NodeList list = el.getElementsByTagNameNS(ns, name);
		return list.getLength() == 0 ? null : (Element) list.item(0);
	}
}
