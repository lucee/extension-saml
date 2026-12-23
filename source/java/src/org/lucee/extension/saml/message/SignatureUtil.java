package org.lucee.extension.saml.message;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;

import org.lucee.extension.saml.util.KeystoreUtil.SigningKey;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * XML signatures (HTTP-POST) and query string signatures (HTTP-Redirect) for SAML messages.
 */
public final class SignatureUtil {

	public static final String SIGALG_RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

	/** signature algorithms accepted for incoming messages in strict mode (no SHA-1, no DSA) */
	private static final Map<String, String> STRICT_SIGALGS = Map.of( //
			SIGALG_RSA_SHA256, "SHA256withRSA", //
			"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "SHA384withRSA", //
			"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", "SHA512withRSA");
	private static final Set<String> STRICT_DIGESTS = Set.of(DigestMethod.SHA256, "http://www.w3.org/2001/04/xmldsig-more#sha384", DigestMethod.SHA512);

	/** HTTP-Redirect query parameters covered by the signature (SAML bindings 3.4.4.1) */
	private static final Set<String> REDIRECT_PARAMS = Set.of("SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature");

	private SignatureUtil() {}

	/**
	 * HTTP-Redirect binding: signs "SAMLRequest=..&RelayState=..&SigAlg=.." and returns the complete
	 * query string including the Signature parameter
	 */
	public static String signedQuery(String param, String encodedMessage, String relayState, SigningKey key) throws Exception {
		StringBuilder q = new StringBuilder();
		q.append(param).append('=').append(SAMLEncoding.urlEncode(encodedMessage));
		if (relayState != null && !relayState.isEmpty()) q.append("&RelayState=").append(SAMLEncoding.urlEncode(relayState));
		q.append("&SigAlg=").append(SAMLEncoding.urlEncode(SIGALG_RSA_SHA256));

		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(key.privateKey);
		sig.update(q.toString().getBytes(StandardCharsets.UTF_8));
		q.append("&Signature=").append(SAMLEncoding.urlEncode(Base64.getEncoder().encodeToString(sig.sign())));
		return q.toString();
	}

	/**
	 * HTTP-POST binding: enveloped signature of the root element, inserted after the Issuer element
	 * as required by the SAML schema
	 */
	public static void signEnveloped(Element root, Element issuer, SigningKey key) throws Exception {
		signEnvelopedBefore(root, issuer.getNextSibling(), key);
	}

	/**
	 * like {@link #signEnveloped(Element, Element, SigningKey)}, the signature is inserted before
	 * [next] (null: as last child), e.g. the first child for metadata
	 */
	public static void signEnvelopedBefore(Element root, Node next, SigningKey key) throws Exception {
		XMLSignatureFactory fac = XMLSignatureFactory.getInstance("DOM");
		Reference ref = fac.newReference("#" + root.getAttribute("ID"), fac.newDigestMethod(DigestMethod.SHA256, null),
				List.of(fac.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null), fac.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)),
				null, null);
		SignedInfo si = fac.newSignedInfo(fac.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null),
				fac.newSignatureMethod(SIGALG_RSA_SHA256, null), Collections.singletonList(ref));

		KeyInfo ki = null;
		if (key.certificate != null) {
			KeyInfoFactory kif = fac.getKeyInfoFactory();
			ki = kif.newKeyInfo(Collections.singletonList(kif.newX509Data(Collections.singletonList(key.certificate))));
		}
		DOMSignContext ctx = next == null ? new DOMSignContext(key.privateKey, root) : new DOMSignContext(key.privateKey, root, next);
		ctx.setDefaultNamespacePrefix("ds");
		fac.newXMLSignature(si, ki).sign(ctx);
	}

	/**
	 * Validates the signature that is a direct child of the given element. With [strict] only RSA
	 * signatures with SHA-256/384/512 (signature and digest) are accepted; every incoming message
	 * (login and logout) is checked strictly.
	 *
	 * @return false if the element has no signature, true if it has a valid signature that covers
	 *         exactly this element
	 * @throws SecurityException if a signature exists but is not valid or (strict) uses SHA-1 or DSA
	 */
	public static boolean verifyEnveloped(Element element, X509Certificate cert, boolean strict) throws Exception {
		Element sigEl = null;
		for (Node n = element.getFirstChild(); n != null; n = n.getNextSibling()) {
			if (n instanceof Element && XMLSignature.XMLNS.equals(n.getNamespaceURI()) && "Signature".equals(n.getLocalName())) {
				if (sigEl != null) throw new SecurityException("the element [" + element.getLocalName() + "] has more than one signature");
				sigEl = (Element) n;
			}
		}
		if (sigEl == null) return false;

		DOMValidateContext ctx = new DOMValidateContext(cert.getPublicKey(), sigEl); // configured key, KeyInfo in the message is ignored
		ctx.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
		XMLSignature sig = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);

		// the signature must cover exactly the element it is in (protects against signature wrapping)
		List<?> refs = sig.getSignedInfo().getReferences();
		String id = element.getAttribute("ID");
		if (refs.size() != 1 || id.isEmpty() || !("#" + id).equals(((Reference) refs.get(0)).getURI())) {
			throw new SecurityException("the signature of [" + element.getLocalName() + "] does not reference the element itself");
		}
		if (strict) {
			String alg = sig.getSignedInfo().getSignatureMethod().getAlgorithm();
			if (!STRICT_SIGALGS.containsKey(alg)) throw new SecurityException("the signature algorithm [" + alg + "] is not supported, use RSA with SHA-256 or stronger");
			String digest = ((Reference) refs.get(0)).getDigestMethod().getAlgorithm();
			if (!STRICT_DIGESTS.contains(digest)) throw new SecurityException("the digest algorithm [" + digest + "] is not supported, use SHA-256 or stronger");
		}
		if (!sig.validate(ctx)) {
			throw new SecurityException("the signature of [" + element.getLocalName() + "] is not valid for the certificate of the IdP");
		}
		return true;
	}

	/**
	 * Splits the raw (still URL encoded) query string. Only the SAML binding parameters are returned,
	 * each of them may appear only once.
	 *
	 * @return parameter name (case sensitive) -&gt; raw value
	 */
	public static Map<String, String> rawRedirectParams(String rawQuery) {
		Map<String, String> params = new HashMap<>();
		if (rawQuery == null) return params;
		for (String pair: rawQuery.split("&")) {
			int idx = pair.indexOf('=');
			String name = idx == -1 ? pair : pair.substring(0, idx);
			if (!REDIRECT_PARAMS.contains(name)) continue;
			if (params.put(name, idx == -1 ? "" : pair.substring(idx + 1)) != null) {
				throw new SecurityException("the parameter [" + name + "] was sent more than once");
			}
		}
		return params;
	}

	/**
	 * HTTP-Redirect binding (SAML bindings 3.4.4.1): verifies the signature over
	 * "param=..&amp;RelayState=..&amp;SigAlg=.." built from the raw, URL encoded values as they were
	 * received (never re-encoded), with the configured certificate. Only RSA with SHA-256/384/512 is
	 * accepted.
	 *
	 * @param raw result of {@link #rawRedirectParams(String)}
	 * @throws SecurityException if the signature is missing, uses another algorithm or is not valid
	 */
	public static void verifyRedirect(String param, Map<String, String> raw, X509Certificate cert) throws Exception {
		String message = raw.get(param);
		String sigAlg = raw.get("SigAlg");
		String signature = raw.get("Signature");
		if (message == null || sigAlg == null || signature == null || sigAlg.isEmpty() || signature.isEmpty()) {
			throw new SecurityException("the message is not signed (the HTTP-Redirect binding requires the parameters [SigAlg] and [Signature])");
		}
		String alg = URLDecoder.decode(sigAlg, StandardCharsets.UTF_8);
		String jca = STRICT_SIGALGS.get(alg);
		if (jca == null) throw new SecurityException("the signature algorithm [" + alg + "] is not supported, use RSA with SHA-256 or stronger");

		StringBuilder signed = new StringBuilder();
		signed.append(param).append('=').append(message);
		String relayState = raw.get("RelayState");
		if (relayState != null) signed.append("&RelayState=").append(relayState);
		signed.append("&SigAlg=").append(sigAlg);

		byte[] sigBytes;
		try {
			sigBytes = Base64.getMimeDecoder().decode(URLDecoder.decode(signature, StandardCharsets.UTF_8));
		}
		catch (IllegalArgumentException e) {
			throw new SecurityException("the parameter [Signature] is not valid base64");
		}
		Signature verifier = Signature.getInstance(jca);
		verifier.initVerify(cert.getPublicKey()); // configured key only
		verifier.update(signed.toString().getBytes(StandardCharsets.UTF_8));
		boolean valid;
		try {
			valid = verifier.verify(sigBytes);
		}
		catch (java.security.SignatureException e) {
			valid = false;
		}
		if (!valid) throw new SecurityException("the signature of the message is not valid for the certificate of the IdP");
	}
}
