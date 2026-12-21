package org.lucee.extension.saml.message;

import java.io.StringReader;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.lucee.extension.saml.util.SAMLLog;
import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.util.KeystoreUtil;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.InputSource;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.exp.PageException;
import lucee.runtime.type.Array;
import lucee.runtime.type.Struct;

/**
 * Validates a SAML 2.0 &lt;samlp:Response&gt; and extracts the authenticated user.
 *
 * Checks: XML well formed without DOCTYPE, unique IDs, Destination = ACS URL, Issuer = IdP entity
 * id, a valid signature of the IdP covering the assertion (assertion signature required when the SP
 * sets wantAssertionsSigned; RSA with SHA-256 or stronger only, like the logout messages), InResponseTo matches a request sent by this server (once, not
 * expired) unless IdP initiated SSO is enabled, subject confirmation (bearer, recipient, validity),
 * conditions (time window, audience = SP entity id).
 */
public final class ResponseProcessor {

	/** tolerated clock difference between IdP and SP */
	static final long CLOCK_SKEW_SECONDS = 120;
	private static final String STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";

	private ResponseProcessor() {}

	public static Struct process(String xml, String relayState, IdPConfig idp, SPConfig sp) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		try {
			return _process(engine, xml, relayState, idp, sp);
		}
		catch (PageException pe) {
			throw pe;
		}
		catch (Exception e) {
			SAMLLog.rejected("login response", idp.getName(), sp.getName(), String.valueOf(e.getMessage()));
			throw engine.getExceptionUtil().createApplicationException("invalid SAML response: " + e.getMessage());
		}
	}

	private static Struct _process(CFMLEngine engine, String xml, String relayState, IdPConfig idp, SPConfig sp) throws Exception {
		Document doc = XMLUtil.newDocumentBuilderFactory().newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
		Set<String> ids = new HashSet<>();
		registerIds(doc.getDocumentElement(), ids);

		Element response = doc.getDocumentElement();
		if (!SAMLConstants.NS_PROTOCOL.equals(response.getNamespaceURI()) || !"Response".equals(response.getLocalName())) {
			throw new SecurityException("expected a samlp:Response but got [" + response.getNodeName() + "]");
		}

		Struct result = engine.getCreationUtil().createStruct();
		result.setEL("AUTHENTICATED", Boolean.FALSE);
		result.setEL("RELAYSTATE", relayState == null ? "" : relayState);

		// Destination
		String destination = response.getAttribute("Destination");
		if (!destination.isEmpty() && !destination.equals(sp.getAcsUrl())) {
			throw new SecurityException("the response is addressed to [" + destination + "], but the ACS URL of the SP [" + sp.getName() + "] is [" + sp.getAcsUrl() + "]");
		}

		// Issuer of the response (optional)
		Element respIssuer = child(response, SAMLConstants.NS_ASSERTION, "Issuer");
		if (respIssuer != null) checkIssuer(respIssuer, idp);

		String inResponseTo = response.getAttribute("InResponseTo");

		// Status
		Element status = child(response, SAMLConstants.NS_PROTOCOL, "Status");
		Element statusCode = status == null ? null : child(status, SAMLConstants.NS_PROTOCOL, "StatusCode");
		String code = statusCode == null ? "" : statusCode.getAttribute("Value");
		result.setEL("STATUSCODE", code);
		if (!STATUS_SUCCESS.equals(code)) {
			// the IdP did not authenticate the user (cancelled, denied, ...): not an attack, AUTHENTICATED=false
			Element sub = statusCode == null ? null : child(statusCode, SAMLConstants.NS_PROTOCOL, "StatusCode");
			Element msg = status == null ? null : child(status, SAMLConstants.NS_PROTOCOL, "StatusMessage");
			result.setEL("STATUSMESSAGE", (sub != null ? sub.getAttribute("Value") + " " : "") + (msg != null ? msg.getTextContent() : ""));
			SAMLLog.notAuthenticated(idp.getName(), sp.getName(), code + (sub != null ? " / " + sub.getAttribute("Value") : ""));
			return result;
		}

		// signatures
		if (idp.getSignCertificate() == null) {
			throw new SecurityException("the IdP [" + idp.getName() + "] has no signing certificate configured, the response cannot be verified");
		}
		// the response signature is checked before decryption, it covers the EncryptedAssertion
		boolean responseSigned = SignatureUtil.verifyEnveloped(response, idp.getSignCertificate(), true);

		// exactly one assertion, decrypted with the private key of the SP when the IdP encrypts it
		Element assertion;
		Element encrypted = child(response, SAMLConstants.NS_ASSERTION, "EncryptedAssertion");
		if (encrypted != null) {
			if (!children(response, SAMLConstants.NS_ASSERTION, "Assertion").isEmpty()) {
				throw new SecurityException("the response contains an encrypted and a plain assertion");
			}
			assertion = AssertionDecrypter.decrypt(encrypted, KeystoreUtil.getSigningKey(sp).privateKey);
			registerIds(assertion, ids);
		}
		else {
			List<Element> assertions = children(response, SAMLConstants.NS_ASSERTION, "Assertion");
			if (assertions.size() != 1) throw new SecurityException("the response must contain exactly one assertion, but contains [" + assertions.size() + "]");
			assertion = assertions.get(0);
		}
		boolean assertionSigned = SignatureUtil.verifyEnveloped(assertion, idp.getSignCertificate(), true);
		if (!responseSigned && !assertionSigned) throw new SecurityException("the response is not signed by the IdP");
		if (sp.isWantAssertionsSigned() && !assertionSigned) {
			throw new SecurityException("the assertion is not signed, but the SP [" + sp.getName()
					+ "] has [Want Assertions Signed] enabled. Enable [Sign assertions] for the client at the IdP or disable [Want Assertions Signed]");
		}

		// request this response answers (replay protection), checked after the signature so forged
		// responses cannot consume pending requests
		if (inResponseTo.isEmpty()) {
			if (!sp.isIdpInitiatedSSO()) throw new SecurityException(
					"the response was not requested by this server (no InResponseTo), enable [IdP Initiated SSO] for the SP [" + sp.getName() + "] to accept logins started at the IdP");
		}
		else {
			// only a pending login request of this IdP/SP is used up; a request of another IdP/SP stays valid
			RequestStore.Entry req = RequestStore.of(sp).consume(inResponseTo, RequestStore.TYPE_AUTHN, idp.getName(), sp.getName());
			if (req == null) {
				throw new SecurityException("the response answers the request [" + inResponseTo + "], which is unknown, expired or was already used (or belongs to another IdP/SP)");
			}
		}

		// assertion issuer
		Element issuer = child(assertion, SAMLConstants.NS_ASSERTION, "Issuer");
		if (issuer == null) throw new SecurityException("the assertion has no Issuer");
		checkIssuer(issuer, idp);

		Instant now = Instant.now();

		// subject
		Element subject = child(assertion, SAMLConstants.NS_ASSERTION, "Subject");
		if (subject == null) throw new SecurityException("the assertion has no Subject");
		Element nameId = child(subject, SAMLConstants.NS_ASSERTION, "NameID");
		if (nameId == null) throw new SecurityException("the assertion has no NameID (encrypted NameIDs are not supported yet)");
		checkSubjectConfirmation(subject, sp, inResponseTo, now);

		// conditions
		Element conditions = child(assertion, SAMLConstants.NS_ASSERTION, "Conditions");
		if (conditions != null) {
			checkTime(conditions, now);
			List<Element> restrictions = children(conditions, SAMLConstants.NS_ASSERTION, "AudienceRestriction");
			for (Element restriction: restrictions) {
				boolean found = false;
				for (Element audience: children(restriction, SAMLConstants.NS_ASSERTION, "Audience")) {
					if (audience.getTextContent().trim().equals(sp.getEntityId())) found = true;
				}
				if (!found) throw new SecurityException("the assertion is not for this SP, the audience does not contain [" + sp.getEntityId() + "]");
			}
		}

		// session index
		String sessionIndex = "";
		Element authn = child(assertion, SAMLConstants.NS_ASSERTION, "AuthnStatement");
		if (authn != null) sessionIndex = authn.getAttribute("SessionIndex");

		// attributes: name -> value (string) or array of values
		Struct attributes = engine.getCreationUtil().createStruct();
		for (Element stmt: children(assertion, SAMLConstants.NS_ASSERTION, "AttributeStatement")) {
			for (Element attr: children(stmt, SAMLConstants.NS_ASSERTION, "Attribute")) {
				String name = attr.getAttribute("Name");
				for (Element value: children(attr, SAMLConstants.NS_ASSERTION, "AttributeValue")) {
					String v = value.getTextContent();
					Object existing = attributes.get(name, null);
					if (existing == null) {
						attributes.setEL(name, v);
					}
					else {
						Array arr;
						if (existing instanceof Array) arr = (Array) existing;
						else {
							arr = engine.getCreationUtil().createArray();
							arr.appendEL(existing);
							attributes.setEL(name, arr);
						}
						arr.appendEL(v);
					}
				}
			}
		}

		// replay protection for the assertion itself: needed for unsolicited (IdP initiated) responses,
		// which have no request to use up, and a second line of defense for solicited ones
		String assertionId = assertion.getAttribute("ID").trim();
		if (assertionId.isEmpty()) throw new SecurityException("the assertion has no ID");
		if (!RequestStore.of(sp).registerReceived("assertion", idp.getName(), sp.getName(), assertionId, replayLifetime(assertion, now))) {
			throw new SecurityException("the assertion [" + assertionId + "] was already used (replay)");
		}

		result.setEL("AUTHENTICATED", Boolean.TRUE);
		result.setEL("NAMEID", nameId.getTextContent().trim());
		result.setEL("NAMEIDFORMAT", nameId.getAttribute("Format"));
		result.setEL("SESSIONINDEX", sessionIndex);
		result.setEL("ATTRIBUTES", attributes);
		result.setEL("ISSUER", issuer.getTextContent().trim());
		return result;
	}

	/** most seconds an assertion ID is remembered for replay protection */
	private static final long MAX_REPLAY_SECONDS = 24 * 3600;

	/**
	 * seconds the assertion is accepted: until its latest NotOnOrAfter (Conditions or bearer
	 * SubjectConfirmationData) plus clock skew; without any, the maximum
	 */
	static long replayLifetime(Element assertion, Instant now) {
		Instant latest = null;
		for (String name: new String[] { "Conditions", "SubjectConfirmationData" }) {
			org.w3c.dom.NodeList list = assertion.getElementsByTagNameNS(SAMLConstants.NS_ASSERTION, name);
			for (int i = 0; i < list.getLength(); i++) {
				String v = ((Element) list.item(i)).getAttribute("NotOnOrAfter").trim();
				if (v.isEmpty()) continue;
				try {
					Instant t = Instant.parse(v);
					if (latest == null || t.isAfter(latest)) latest = t;
				}
				catch (Exception e) {
					return MAX_REPLAY_SECONDS;
				}
			}
		}
		if (latest == null) return MAX_REPLAY_SECONDS;
		long seconds = latest.getEpochSecond() - now.getEpochSecond() + CLOCK_SKEW_SECONDS;
		return Math.max(60, Math.min(MAX_REPLAY_SECONDS, seconds));
	}

	private static void checkSubjectConfirmation(Element subject, SPConfig sp, String inResponseTo, Instant now) {
		for (Element sc: children(subject, SAMLConstants.NS_ASSERTION, "SubjectConfirmation")) {
			if (!"urn:oasis:names:tc:SAML:2.0:cm:bearer".equals(sc.getAttribute("Method"))) continue;
			Element data = child(sc, SAMLConstants.NS_ASSERTION, "SubjectConfirmationData");
			if (data == null) continue;
			String recipient = data.getAttribute("Recipient");
			if (!recipient.isEmpty() && !recipient.equals(sp.getAcsUrl())) continue;
			String irt = data.getAttribute("InResponseTo");
			if (!irt.isEmpty() && !irt.equals(inResponseTo)) continue;
			String notOnOrAfter = data.getAttribute("NotOnOrAfter");
			if (!notOnOrAfter.isEmpty() && !now.isBefore(Instant.parse(notOnOrAfter).plusSeconds(CLOCK_SKEW_SECONDS))) continue;
			return; // valid bearer confirmation
		}
		throw new SecurityException("the assertion has no valid bearer subject confirmation for the ACS URL [" + sp.getAcsUrl() + "] (wrong recipient or expired)");
	}

	private static void checkTime(Element conditions, Instant now) {
		String notBefore = conditions.getAttribute("NotBefore");
		if (!notBefore.isEmpty() && now.plusSeconds(CLOCK_SKEW_SECONDS).isBefore(Instant.parse(notBefore))) {
			throw new SecurityException("the assertion is not valid yet (NotBefore " + notBefore + "), check the clocks of the IdP and this server");
		}
		String notOnOrAfter = conditions.getAttribute("NotOnOrAfter");
		if (!notOnOrAfter.isEmpty() && !now.isBefore(Instant.parse(notOnOrAfter).plusSeconds(CLOCK_SKEW_SECONDS))) {
			throw new SecurityException("the assertion has expired (NotOnOrAfter " + notOnOrAfter + ")");
		}
	}

	private static void checkIssuer(Element issuer, IdPConfig idp) {
		String value = issuer.getTextContent().trim();
		if (!value.equals(idp.getEntityId())) {
			throw new SecurityException("the response was issued by [" + value + "], but the entity id of the IdP [" + idp.getName() + "] is [" + idp.getEntityId() + "]");
		}
	}

	/**
	 * marks the ID attributes for signature references, duplicate IDs are rejected (signature
	 * wrapping)
	 */
	static void registerIds(Element el, Set<String> ids) {
		if (el.hasAttribute("ID")) {
			String id = el.getAttribute("ID");
			if (!ids.add(id)) throw new SecurityException("duplicate ID [" + id + "] in the SAML message");
			el.setIdAttribute("ID", true);
		}
		for (Node n = el.getFirstChild(); n != null; n = n.getNextSibling()) {
			if (n instanceof Element) registerIds((Element) n, ids);
		}
	}

	static Element child(Element parent, String ns, String name) {
		for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
			if (n instanceof Element && ns.equals(n.getNamespaceURI()) && name.equals(n.getLocalName())) return (Element) n;
		}
		return null;
	}

	static List<Element> children(Element parent, String ns, String name) {
		List<Element> list = new ArrayList<>();
		for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
			if (n instanceof Element && ns.equals(n.getNamespaceURI()) && name.equals(n.getLocalName())) list.add((Element) n);
		}
		return list;
	}
}
