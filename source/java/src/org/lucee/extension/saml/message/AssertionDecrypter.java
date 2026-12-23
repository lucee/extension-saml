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
 * Supported: key transport rsa-oaep-mgf1p (xmlenc) and rsa-oaep (xmlenc11, SHA-1/256/384/512 digest
 * and MGF1); data encryption aes128/192/256-gcm, and aes128/192/256-cbc only when the signature of the
 * response (which covers the EncryptedAssertion) was verified before.
 *
 * Not supported: rsa-1_5 (PKCS#1 v1.5, Bleichenbacher), and AES-CBC in a response that is not signed:
 * CBC does not authenticate the ciphertext, so a forged ciphertext could be used to probe the padding.
 * Every failure after the algorithm checks (key unwrap, decryption, parsing) gives the same message,
 * so the answers do not reveal anything about the private key.
 */
public final class AssertionDecrypter {

	private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
	private static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";
	private static final String DSIG = "http://www.w3.org/2000/09/xmldsig#";

	/** the only message for a failed decryption (no oracle) */
	static final String DECRYPTION_FAILED = "the encrypted assertion cannot be decrypted, check that the IdP encrypts with the certificate of the SP keystore";

	private AssertionDecrypter() {}

	/**
	 * @param responseSigned true if the signature of the response, which covers the EncryptedAssertion,
	 *            was verified: only then AES-CBC is accepted
	 * @return the decrypted assertion, now placed in the tree instead of the EncryptedAssertion
	 */
	public static Element decrypt(Element encryptedAssertion, PrivateKey spKey, boolean responseSigned) throws Exception {
		Element encData = child(encryptedAssertion, XENC, "EncryptedData");
		if (encData == null) throw new SecurityException("the EncryptedAssertion has no EncryptedData");
		Element encKey = firstDescendant(encData, XENC, "EncryptedKey");
		if (encKey == null) throw new SecurityException("the EncryptedAssertion has no EncryptedKey");

		// algorithms first: these checks only look at the message, not at the key
		Element dataMethod = child(encData, XENC, "EncryptionMethod");
		String dataAlg = dataMethod == null ? "" : dataMethod.getAttribute("Algorithm");
		DataCipher data = dataCipher(dataAlg, responseSigned);
		KeyCipher keyCipher = keyCipher(child(encKey, XENC, "EncryptionMethod"));
		byte[] wrapped = cipherValue(encKey);
		byte[] encrypted = cipherValue(encData);

		byte[] plain;
		Element assertion;
		try {
			// 1. the symmetric key, encrypted with the public key of the SP
			byte[] symKey = keyCipher.unwrap(wrapped, spKey);
			// 2. the assertion, encrypted with the symmetric key
			plain = data.decrypt(symKey, encrypted);
			// 3. parse the assertion
			Document parsed = XMLUtil.newDocumentBuilderFactory().newDocumentBuilder().parse(new ByteArrayInputStream(plain));
			assertion = parsed.getDocumentElement();
			if (!SAMLConstants.NS_ASSERTION.equals(assertion.getNamespaceURI()) || !"Assertion".equals(assertion.getLocalName())) throw new SecurityException();
		}
		catch (Exception e) {
			throw new SecurityException(DECRYPTION_FAILED);
		}
		// put it in place of the EncryptedAssertion
		Element imported = (Element) encryptedAssertion.getOwnerDocument().importNode(assertion, true);
		encryptedAssertion.getParentNode().replaceChild(imported, encryptedAssertion);
		return imported;
	}

	private interface KeyCipher {
		byte[] unwrap(byte[] wrapped, PrivateKey key) throws Exception;
	}

	private interface DataCipher {
		byte[] decrypt(byte[] key, byte[] data) throws Exception;
	}

	private static KeyCipher keyCipher(Element method) {
		String alg = method == null ? "" : method.getAttribute("Algorithm");
		if (alg.equals(XENC + "rsa-oaep-mgf1p")) {
			// digest SHA-1 unless DigestMethod says otherwise, MGF1 always with SHA-1 (xmlenc 5.4.2)
			String digest = digestName(method);
			return (wrapped, key) -> oaep(wrapped, key, digest, "SHA-1");
		}
		if (alg.equals(XENC11 + "rsa-oaep")) {
			String digest = digestName(method);
			String mgf = mgfName(method);
			return (wrapped, key) -> oaep(wrapped, key, digest, mgf);
		}
		if (alg.equals(XENC + "rsa-1_5")) {
			throw new SecurityException("the key encryption algorithm [rsa-1_5] (RSA PKCS#1 v1.5) is not supported, configure the IdP to use RSA-OAEP");
		}
		throw new SecurityException("unsupported key encryption algorithm [" + alg + "], use RSA-OAEP");
	}

	private static byte[] oaep(byte[] wrapped, PrivateKey key, String digest, String mgfDigest) throws Exception {
		Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
		rsa.init(Cipher.DECRYPT_MODE, key, new OAEPParameterSpec(digest, "MGF1", new MGF1ParameterSpec(mgfDigest), PSource.PSpecified.DEFAULT));
		return rsa.doFinal(wrapped);
	}

	private static DataCipher dataCipher(String alg, boolean responseSigned) {
		if (alg.equals(XENC11 + "aes128-gcm") || alg.equals(XENC11 + "aes192-gcm") || alg.equals(XENC11 + "aes256-gcm")) {
			return (key, data) -> {
				// 12 byte IV prepended, authentication tag appended
				if (data.length < 12 + 16) throw new SecurityException();
				Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
				c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, data, 0, 12));
				return c.doFinal(data, 12, data.length - 12);
			};
		}
		if (alg.equals(XENC + "aes128-cbc") || alg.equals(XENC + "aes192-cbc") || alg.equals(XENC + "aes256-cbc")) {
			if (!responseSigned) {
				throw new SecurityException("the assertion is encrypted with AES-CBC, which is only accepted when the response is signed by the IdP"
						+ " (CBC does not protect the ciphertext). Enable signing of the response (document) at the IdP or use AES-GCM");
			}
			return (key, data) -> {
				// IV is prepended to the ciphertext
				if (data.length < 32) throw new SecurityException();
				Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
				c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(data, 0, 16));
				return c.doFinal(data, 16, data.length - 16);
			};
		}
		throw new SecurityException("unsupported encryption algorithm [" + alg + "], use AES-GCM");
	}

	/** OAEP digest: SHA-1 when there is no DigestMethod (the default of xmlenc), an unknown one is rejected */
	private static String digestName(Element method) {
		Element dm = child(method, DSIG, "DigestMethod");
		if (dm == null) return "SHA-1";
		String alg = dm.getAttribute("Algorithm");
		switch (alg) {
		case "http://www.w3.org/2000/09/xmldsig#sha1":
			return "SHA-1";
		case "http://www.w3.org/2001/04/xmlenc#sha256":
			return "SHA-256";
		case "http://www.w3.org/2001/04/xmldsig-more#sha384":
		case "http://www.w3.org/2001/04/xmlenc#sha384":
			return "SHA-384";
		case "http://www.w3.org/2001/04/xmlenc#sha512":
			return "SHA-512";
		default:
			throw new SecurityException("unsupported OAEP digest algorithm [" + alg + "]");
		}
	}

	/** xmlenc11 rsa-oaep mask generation function: MGF1 with SHA-1 when there is no MGF element */
	private static String mgfName(Element method) {
		Element mgf = child(method, XENC11, "MGF");
		if (mgf == null) return "SHA-1";
		String alg = mgf.getAttribute("Algorithm");
		switch (alg) {
		case XENC11 + "mgf1sha1":
			return "SHA-1";
		case XENC11 + "mgf1sha224":
			return "SHA-224";
		case XENC11 + "mgf1sha256":
			return "SHA-256";
		case XENC11 + "mgf1sha384":
			return "SHA-384";
		case XENC11 + "mgf1sha512":
			return "SHA-512";
		default:
			throw new SecurityException("unsupported OAEP mask generation function [" + alg + "]");
		}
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
