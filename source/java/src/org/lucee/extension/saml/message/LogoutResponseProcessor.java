package org.lucee.extension.saml.message;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashSet;
import java.util.Map;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.Binding;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SPConfig;
import org.w3c.dom.Element;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.type.Array;
import lucee.runtime.type.Struct;

/**
 * Validates the SAML 2.0 &lt;samlp:LogoutResponse&gt; the IdP sends to the Single Logout URL of the SP
 * as the answer to a LogoutRequest of InitSAMLLogoutRequest (SAML core 3.7.2, bindings 3.4/3.5,
 * profiles 4.4). Fail closed: any failed check throws.
 *
 * Checks, in this order: root element samlp:LogoutResponse, Version 2.0, ID, unique IDs, Issuer = IdP
 * entity id, Destination = SLO URL of the SP (required, the message is signed), signature of the IdP
 * with the configured certificate (HTTP-POST: enveloped XML signature over the LogoutResponse itself;
 * HTTP-Redirect: query string signature over the raw parameters), IssueInstant within the accepted age
 * and clock skew, InResponseTo = a LogoutRequest this server sent for the same IdP/SP that was not
 * answered yet (unsolicited responses are rejected), RelayState = the one sent with the request.
 * Only after the other checks the response ID is registered (replay) and the request is used up.
 * A successful logout then removes the login of the request from the session, if the session still
 * holds that login ({@link SessionStore#removeIfSame}).
 */
public final class LogoutResponseProcessor {

	public static final String STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
	public static final String STATUS_PARTIAL_LOGOUT = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout";

	private static final String NS = SAMLConstants.NS_ASSERTION;
	private static final String NP = SAMLConstants.NS_PROTOCOL;
	private static final String WHAT = "logout response";

	private LogoutResponseProcessor() {}

	/**
	 * @param msg the incoming message, its root element is a samlp:LogoutResponse
	 * @return SUCCESSFULLOGOUT, AUTHENTICATED (always false), STATUSCODE, STATUSCODES, STATUSMESSAGE,
	 *         INRESPONSETO, ISSUER, RELAYSTATE
	 * @throws IllegalStateException if the configuration cannot validate logout responses
	 * @throws SecurityException if the LogoutResponse is not valid
	 */
	public static Struct process(PageContext pc, IncomingMessage.Message msg, IdPConfig idp, SPConfig sp) throws Exception {
		if (sp.getSloUrl() == null || sp.getSloUrl().trim().isEmpty()) {
			throw new IllegalStateException("the SP [" + sp.getName() + "] has no Single Logout URL, define the setting [sloURL] of the SP configuration");
		}
		if (idp.getSignCertificate() == null) {
			throw new IllegalStateException("the IdP [" + idp.getName() + "] has no signing certificate configured (setting [signCertificate]), the logout response cannot be verified");
		}

		Element root = msg.document.getDocumentElement();
		if (!NP.equals(root.getNamespaceURI()) || !"LogoutResponse".equals(root.getLocalName())) {
			throw new SecurityException("expected a samlp:LogoutResponse but got [" + LogoutRequestProcessor.cut(root.getLocalName()) + "]");
		}
		ResponseProcessor.registerIds(root, new HashSet<>()); // duplicate IDs (signature wrapping) are rejected
		if (!"2.0".equals(root.getAttribute("Version"))) {
			throw new SecurityException("unsupported SAML version [" + LogoutRequestProcessor.cut(root.getAttribute("Version")) + "], expected [2.0]");
		}
		String id = root.getAttribute("ID").trim();
		if (id.isEmpty()) throw new SecurityException("the logout response has no ID");

		// Issuer (required by the single logout profile 4.4.4.2)
		Element issuer = ResponseProcessor.child(root, NS, "Issuer");
		if (issuer == null) throw new SecurityException("the logout response has no Issuer");
		String issuerValue = issuer.getTextContent().trim();
		if (!issuerValue.equals(idp.getEntityId())) {
			throw new SecurityException("the logout response was issued by [" + LogoutRequestProcessor.cut(issuerValue) + "], but the entity id of the IdP [" + idp.getName() + "] is ["
					+ idp.getEntityId() + "]");
		}

		// Destination: required for signed messages (bindings 3.4.5.2 / 3.5.5.2), compared with the configured URL
		String destination = root.getAttribute("Destination").trim();
		if (destination.isEmpty()) throw new SecurityException("the logout response has no Destination");
		if (!destination.equals(sp.getSloUrl())) {
			throw new SecurityException("the logout response is addressed to [" + LogoutRequestProcessor.cut(destination) + "], but the Single Logout URL of the SP [" + sp.getName()
					+ "] is [" + sp.getSloUrl() + "]");
		}

		// signature with the configured certificate of the IdP (required, profiles 4.4.4.2), never a certificate from the message
		String relayState;
		if (msg.binding == Binding.POST) {
			if (!SignatureUtil.verifyEnveloped(root, idp.getSignCertificate(), true)) throw new SecurityException("the logout response is not signed by the IdP");
			relayState = LogoutRequestProcessor.formValue(pc, "RelayState");
		}
		else {
			Map<String, String> raw = SignatureUtil.rawRedirectParams(LogoutRequestProcessor.rawQueryString(pc));
			String rawMessage = raw.get(IncomingMessage.PARAM_RESPONSE);
			if (rawMessage == null || !URLDecoder.decode(rawMessage, StandardCharsets.UTF_8).equals(msg.encoded)) {
				throw new SecurityException("the SAMLResponse parameter does not match the query string of the request");
			}
			SignatureUtil.verifyRedirect(IncomingMessage.PARAM_RESPONSE, raw, idp.getSignCertificate());
			SignatureUtil.verifyEnveloped(root, idp.getSignCertificate(), true);
			String rs = raw.get("RelayState");
			relayState = rs == null ? "" : URLDecoder.decode(rs, StandardCharsets.UTF_8);
		}

		// time
		Instant now = Instant.now();
		long skew = ResponseProcessor.CLOCK_SKEW_SECONDS;
		Instant issueInstant = LogoutRequestProcessor.toInstant(root.getAttribute("IssueInstant"), "IssueInstant", WHAT);
		if (issueInstant.isAfter(now.plusSeconds(skew))) {
			throw new SecurityException("the logout response was issued in the future (IssueInstant " + issueInstant + "), check the clocks of the IdP and this server");
		}
		if (issueInstant.isBefore(now.minusSeconds(LogoutRequestProcessor.MAX_AGE_SECONDS + skew))) {
			throw new SecurityException("the logout response has expired (IssueInstant " + issueInstant + " is older than " + LogoutRequestProcessor.MAX_AGE_SECONDS + " seconds)");
		}

		// the request this response answers: unsolicited logout responses are not accepted
		String inResponseTo = root.getAttribute("InResponseTo").trim();
		if (inResponseTo.isEmpty()) throw new SecurityException("the logout response has no InResponseTo, unsolicited logout responses are not accepted");

		// status (top level code and the nested second level codes)
		Element status = ResponseProcessor.child(root, NP, "Status");
		Element code = status == null ? null : ResponseProcessor.child(status, NP, "StatusCode");
		if (code == null || code.getAttribute("Value").trim().isEmpty()) throw new SecurityException("the logout response has no StatusCode");
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		Array codes = engine.getCreationUtil().createArray();
		boolean partial = false;
		for (Element c = code; c != null; c = ResponseProcessor.child(c, NP, "StatusCode")) {
			String v = c.getAttribute("Value").trim();
			codes.appendEL(v);
			if (STATUS_PARTIAL_LOGOUT.equals(v)) partial = true;
		}
		String topCode = code.getAttribute("Value").trim();
		Element statusMessage = ResponseProcessor.child(status, NP, "StatusMessage");

		// replay protection for the response itself
		if (!RequestStore.of(sp).registerReceived("logoutresponse", idp.getName(), sp.getName(), id, LogoutRequestProcessor.REPLAY_LIFETIME_SECONDS)) {
			throw new SecurityException("the logout response [" + LogoutRequestProcessor.cut(id) + "] was already processed (replay)");
		}
		// last: use up the request, so only a response that passed every check can do it (atomic)
		RequestStore.Entry req = RequestStore.of(sp).consume(inResponseTo, RequestStore.TYPE_LOGOUT, idp.getName(), sp.getName());
		if (req == null) {
			throw new SecurityException("the logout response answers the request [" + LogoutRequestProcessor.cut(inResponseTo) + "], which is not a pending logout request of IdP ["
					+ idp.getName() + "] / SP [" + sp.getName() + "] (unknown, expired or already answered)");
		}
		// the IdP must return the RelayState unchanged (bindings 3.4.3 / 3.5.3); the value sent is returned,
		// so a changed value cannot redirect the user anywhere else
		if (!relayState.isEmpty() && !relayState.equals(req.relayState)) {
			throw new SecurityException("the RelayState of the logout response does not match the RelayState of the logout request");
		}

		boolean success = STATUS_SUCCESS.equals(topCode) && !partial;
		// the IdP confirmed the logout: forget the login this request logged out, if this session still
		// holds exactly that login (not a newer one, e.g. after a new login with another SessionIndex)
		if (success) SessionStore.removeIfSame(pc, idp.getName(), sp.getName(), req.subject);

		Struct result = engine.getCreationUtil().createStruct();
		result.setEL("SUCCESSFULLOGOUT", success ? Boolean.TRUE : Boolean.FALSE);
		result.setEL("AUTHENTICATED", Boolean.FALSE);
		result.setEL("STATUSCODE", topCode);
		result.setEL("STATUSCODES", codes);
		result.setEL("STATUSMESSAGE", statusMessage == null ? "" : statusMessage.getTextContent().trim());
		result.setEL("INRESPONSETO", inResponseTo);
		result.setEL("ISSUER", issuerValue);
		result.setEL("RELAYSTATE", req.relayState);
		return result;
	}
}
