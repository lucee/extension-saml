package org.lucee.extension.saml.message;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.Binding;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SPConfig;
import org.w3c.dom.Element;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;

/**
 * Validates a SAML 2.0 &lt;samlp:LogoutRequest&gt; the IdP sent to the Single Logout URL of the SP
 * (SAML core 3.7, bindings 3.4/3.5, profiles 4.4). Fail closed: any failed check throws.
 *
 * Checks, in this order: one unambiguous message (see {@link IncomingMessage}), root element
 * samlp:LogoutRequest, Version 2.0, ID, unique IDs, Issuer = IdP entity id, Destination = SLO URL of
 * the SP (required, the message is signed), signature of the IdP with the configured certificate
 * (HTTP-POST: enveloped XML signature over the LogoutRequest itself; HTTP-Redirect: query string
 * signature over the raw parameters), IssueInstant within the accepted age and clock skew,
 * NotOnOrAfter, exactly one plain NameID (EncryptedID and BaseID are rejected). Only after all
 * checks the ID is registered for replay protection.
 *
 * Nothing in the session is changed; ending the session is up to the application.
 */
public final class LogoutRequestProcessor {

	/** how old (IssueInstant) a LogoutRequest may be */
	static final long MAX_AGE_SECONDS = 300;
	/** how long IDs are kept for replay protection, covers every IssueInstant that is still accepted */
	static final long REPLAY_LIFETIME_SECONDS = MAX_AGE_SECONDS + 2 * ResponseProcessor.CLOCK_SKEW_SECONDS;

	private static final String NS = SAMLConstants.NS_ASSERTION;
	private static final String NP = SAMLConstants.NS_PROTOCOL;

	private LogoutRequestProcessor() {}

	/**
	 * @throws IllegalArgumentException if there is no usable SAMLRequest in the request
	 * @throws SecurityException if the LogoutRequest is not valid
	 */
	public static LogoutRequestContext process(PageContext pc, IdPConfig idp, SPConfig sp) throws Exception {
		if (sp.getSloUrl() == null || sp.getSloUrl().trim().isEmpty()) {
			throw new IllegalStateException("the SP [" + sp.getName() + "] has no Single Logout URL, define the setting [sloURL] of the SP configuration");
		}
		if (idp.getSignCertificate() == null) {
			throw new IllegalStateException("the IdP [" + idp.getName() + "] has no signing certificate configured (setting [signCertificate]), the logout request cannot be verified");
		}

		IncomingMessage.Message msg = IncomingMessage.read(pc, IncomingMessage.PARAM_REQUEST);
		Element root = msg.document.getDocumentElement();
		if (!NP.equals(root.getNamespaceURI()) || !"LogoutRequest".equals(root.getLocalName())) {
			throw new SecurityException("expected a samlp:LogoutRequest but got [" + cut(root.getLocalName()) + "]");
		}
		ResponseProcessor.registerIds(root, new HashSet<>()); // duplicate IDs (signature wrapping) are rejected
		if (!"2.0".equals(root.getAttribute("Version"))) throw new SecurityException("unsupported SAML version [" + cut(root.getAttribute("Version")) + "], expected [2.0]");
		String id = root.getAttribute("ID").trim();
		if (id.isEmpty()) throw new SecurityException("the logout request has no ID");

		// Issuer (required by the single logout profile 4.4.4.1)
		Element issuer = ResponseProcessor.child(root, NS, "Issuer");
		if (issuer == null) throw new SecurityException("the logout request has no Issuer");
		String issuerValue = issuer.getTextContent().trim();
		if (!issuerValue.equals(idp.getEntityId())) {
			throw new SecurityException("the logout request was issued by [" + cut(issuerValue) + "], but the entity id of the IdP [" + idp.getName() + "] is [" + idp.getEntityId() + "]");
		}

		// Destination: required for signed messages (bindings 3.4.5.2 / 3.5.5.2), compared with the configured URL, not the Host header
		String destination = root.getAttribute("Destination").trim();
		if (destination.isEmpty()) throw new SecurityException("the logout request has no Destination");
		if (!destination.equals(sp.getSloUrl())) {
			throw new SecurityException("the logout request is addressed to [" + cut(destination) + "], but the Single Logout URL of the SP [" + sp.getName() + "] is [" + sp.getSloUrl() + "]");
		}

		// signature with the configured certificate of the IdP, never a certificate from the message
		String relayState;
		if (msg.binding == Binding.POST) {
			if (!SignatureUtil.verifyEnveloped(root, idp.getSignCertificate(), true)) throw new SecurityException("the logout request is not signed by the IdP");
			relayState = formValue(pc, "RelayState");
		}
		else {
			Map<String, String> raw = SignatureUtil.rawRedirectParams(rawQueryString(pc));
			String rawMessage = raw.get(IncomingMessage.PARAM_REQUEST);
			// the parsed message must be exactly the signed one
			if (rawMessage == null || !URLDecoder.decode(rawMessage, StandardCharsets.UTF_8).equals(msg.encoded)) {
				throw new SecurityException("the SAMLRequest parameter does not match the query string of the request");
			}
			SignatureUtil.verifyRedirect(IncomingMessage.PARAM_REQUEST, raw, idp.getSignCertificate());
			// an XML signature is not used with this binding, but if there is one it must be valid as well
			SignatureUtil.verifyEnveloped(root, idp.getSignCertificate(), true);
			String rs = raw.get("RelayState");
			relayState = rs == null ? "" : URLDecoder.decode(rs, StandardCharsets.UTF_8);
		}

		// time
		Instant now = Instant.now();
		long skew = ResponseProcessor.CLOCK_SKEW_SECONDS;
		Instant issueInstant = toInstant(root.getAttribute("IssueInstant"), "IssueInstant");
		if (issueInstant.isAfter(now.plusSeconds(skew))) {
			throw new SecurityException("the logout request was issued in the future (IssueInstant " + issueInstant + "), check the clocks of the IdP and this server");
		}
		if (issueInstant.isBefore(now.minusSeconds(MAX_AGE_SECONDS + skew))) {
			throw new SecurityException("the logout request has expired (IssueInstant " + issueInstant + " is older than " + MAX_AGE_SECONDS + " seconds)");
		}
		String notOnOrAfter = root.getAttribute("NotOnOrAfter").trim();
		if (!notOnOrAfter.isEmpty() && !now.isBefore(toInstant(notOnOrAfter, "NotOnOrAfter").plusSeconds(skew))) {
			throw new SecurityException("the logout request has expired (NotOnOrAfter " + cut(notOnOrAfter) + ")");
		}

		// subject: exactly one plain NameID
		if (ResponseProcessor.child(root, NS, "EncryptedID") != null) throw new SecurityException("encrypted identifiers (EncryptedID) are not supported");
		if (ResponseProcessor.child(root, NS, "BaseID") != null) throw new SecurityException("BaseID identifiers are not supported, a NameID is required");
		List<Element> nameIds = ResponseProcessor.children(root, NS, "NameID");
		if (nameIds.size() != 1) throw new SecurityException(nameIds.isEmpty() ? "the logout request has no NameID" : "the logout request has more than one NameID");
		Element nameId = nameIds.get(0);
		String nameIdValue = nameId.getTextContent().trim();
		if (nameIdValue.isEmpty()) throw new SecurityException("the NameID of the logout request is empty");

		List<String> sessionIndexes = new ArrayList<>();
		for (Element si: ResponseProcessor.children(root, NP, "SessionIndex")) {
			String v = si.getTextContent().trim();
			if (!v.isEmpty()) sessionIndexes.add(v);
		}

		// replay protection, only for messages that passed every check
		if (!RequestStore.of(sp).registerReceived(RequestStore.TYPE_LOGOUT, idp.getName(), sp.getName(), id, REPLAY_LIFETIME_SECONDS)) {
			throw new SecurityException("the logout request [" + cut(id) + "] was already processed (replay)");
		}

		LogoutRequestContext ctx = new LogoutRequestContext(id, idp.getName(), sp.getName(), nameIdValue, nameId.getAttribute("Format"), nameId.getAttribute("NameQualifier"),
				nameId.getAttribute("SPNameQualifier"), sessionIndexes, relayState, msg.binding, System.currentTimeMillis() + REPLAY_LIFETIME_SECONDS * 1000L);
		ctx.store(pc);
		return ctx;
	}

	private static Instant toInstant(String value, String name) {
		return toInstant(value, name, "logout request");
	}

	/** @param what the message in error messages, e.g. "logout response" */
	static Instant toInstant(String value, String name, String what) {
		value = value == null ? "" : value.trim();
		if (value.isEmpty()) throw new SecurityException("the " + what + " has no " + name);
		try {
			return Instant.parse(value);
		}
		catch (Exception e) {
			try {
				return OffsetDateTime.parse(value).toInstant();
			}
			catch (Exception ee) {
				throw new SecurityException("the " + what + " has an invalid " + name + " [" + cut(value) + "]");
			}
		}
	}

	/**
	 * values from the message in error messages are shortened, they are not trusted and can be large
	 */
	static String cut(String value) {
		if (value == null) return "";
		return value.length() > 120 ? value.substring(0, 120) + "..." : value;
	}

	public static String formValue(PageContext pc, String name) {
		Object o = pc.formScope().get(name, null);
		if (o == null) return "";
		// with this.sameFormFieldsAsArray a repeated field is an array (otherwise Lucee joins the values)
		if (CFMLEngineFactory.getInstance().getDecisionUtil().isArray(o)) throw new IllegalArgumentException("the parameter [" + name + "] was sent more than once");
		return CFMLEngineFactory.getInstance().getCastUtil().toString(o, "");
	}

	/**
	 * the query string exactly as the client sent it (not decoded), from the CGI scope
	 */
	static String rawQueryString(PageContext pc) {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		try {
			return engine.getCastUtil().toString(pc.cgiScope().get("query_string", ""), "");
		}
		catch (Exception e) {
			return "";
		}
	}
}
