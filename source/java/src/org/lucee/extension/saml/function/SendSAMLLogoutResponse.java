package org.lucee.extension.saml.function;

import java.net.URI;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.Binding;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SAMLSettings;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.message.LogoutRequestContext;
import org.lucee.extension.saml.message.LogoutResponseBuilder;
import org.lucee.extension.saml.message.SAMLEncoding;
import org.lucee.extension.saml.message.SessionStore;
import org.lucee.extension.saml.message.SignatureUtil;
import org.lucee.extension.saml.util.KeystoreUtil;
import org.lucee.extension.saml.util.ServletSupport;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;
import lucee.runtime.type.Struct;

/**
 * SendSAMLLogoutResponse(sessionIndex, idp, sp): answers the LogoutRequest that
 * ProcessSAMLLogoutRequest validated in the same request with a LogoutResponse (status Success),
 * sends the browser back to the IdP and ends the request.
 *
 * <pre>
 * // slo.cfm (Single Logout URL of the SP)
 * if ( IsSAMLLogoutRequest() ) {
 *     req = ProcessSAMLLogoutRequest( "myidp", "mysp" );
 *     // end the local login of the application first
 *     if ( req.CURRENTSESSION ) sessionInvalidate();
 *     SendSAMLLogoutResponse( req.SESSIONINDEX, "myidp", "mysp" );
 * }
 * </pre>
 *
 * InResponseTo is the ID of the validated LogoutRequest (never the SessionIndex), the destination is
 * the [logoutResponseURL] of the IdP configuration or, without it, its [sloURL]; it is never taken
 * from the request. The binding is the SLO binding of the IdP. The response is signed when the SP
 * has [logoutResponseSigned] (POST: XML signature, REDIRECT: query string signature); if the
 * signing key cannot be loaded nothing is sent. A LogoutRequest is answered at most once.
 *
 * The status is Success. When the local logout failed, pass the optional 4th argument (Lucee
 * extension) { status: "failure", statusMessage: "..." }: the IdP then gets the top level status
 * Responder and the SAML login in the session is kept.
 */
public final class SendSAMLLogoutResponse extends BIF implements Function {

	private static final long serialVersionUID = -6213087412391856305L;
	private static final String NAME = "SendSAMLLogoutResponse";

	/** longest StatusMessage sent to the IdP */
	private static final int MAX_STATUS_MESSAGE = 256;

	public static String call(PageContext pc, String sessionIndex, String idpName, String spName) throws PageException {
		return call(pc, sessionIndex, idpName, spName, null);
	}

	/**
	 * @param options Lucee extension, optional: [status] "success" (default) or "failure" (the local
	 *            logout failed: top level status Responder), [statusMessage] optional text for the IdP
	 */
	public static String call(PageContext pc, String sessionIndex, String idpName, String spName, Struct options) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		String statusCode = LogoutResponseBuilder.STATUS_SUCCESS;
		String statusMessage = null;
		if (options != null) {
			String st = FunctionSupport.optionalString(options, "status").trim();
			if (st.isEmpty() || st.equalsIgnoreCase("success")) statusCode = LogoutResponseBuilder.STATUS_SUCCESS;
			else if (st.equalsIgnoreCase("failure")) statusCode = LogoutResponseBuilder.STATUS_RESPONDER;
			else throw engine.getExceptionUtil().createApplicationException(NAME + ": invalid value [" + (st.length() > 40 ? st.substring(0, 40) + "..." : st)
					+ "] for the option [status], valid values are [success, failure]");
			statusMessage = FunctionSupport.optionalString(options, "statusMessage").trim();
			if (statusMessage.length() > MAX_STATUS_MESSAGE) statusMessage = statusMessage.substring(0, MAX_STATUS_MESSAGE);
		}
		if (Util.isEmpty(idpName, true)) throw engine.getExceptionUtil().createApplicationException(NAME + ": the argument [idp] (name of the IdP configuration) is required");
		if (Util.isEmpty(spName, true)) throw engine.getExceptionUtil().createApplicationException(NAME + ": the argument [sp] (name of the SP configuration) is required");
		if (sessionIndex == null) sessionIndex = "";
		sessionIndex = sessionIndex.trim();

		SAMLSettings settings = SAMLSettings.load(pc);
		IdPConfig idp = settings.getIdP(idpName.trim());
		SPConfig sp = settings.getSP(spName.trim());
		String pair = "IdP [" + idp.getName() + "] / SP [" + sp.getName() + "]";

		// the LogoutRequest ProcessSAMLLogoutRequest validated in this request (request scope, so it
		// cannot come from another request, user or application)
		LogoutRequestContext ctx = LogoutRequestContext.find(pc, idp.getName(), sp.getName());
		if (ctx == null) throw engine.getExceptionUtil().createApplicationException(NAME + ": there is no validated LogoutRequest of " + pair
				+ " in this request, call ProcessSAMLLogoutRequest( idp, sp ) first, in the same request");
		if (ctx.isAnswered()) throw engine.getExceptionUtil().createApplicationException(NAME + ": the LogoutRequest of " + pair + " was already answered");
		if (ctx.isExpired()) throw engine.getExceptionUtil().createApplicationException(NAME + ": the LogoutRequest of " + pair + " has expired and can no longer be answered");

		// the SessionIndex must be the one of the request (values are not shown in the message)
		if (ctx.sessionIndexes.isEmpty()) {
			if (!sessionIndex.isEmpty()) throw engine.getExceptionUtil()
					.createApplicationException(NAME + ": the argument [sessionIndex] does not match the LogoutRequest of " + pair + ", the request has no SessionIndex, pass an empty string");
		}
		else if (sessionIndex.isEmpty()) {
			throw engine.getExceptionUtil().createApplicationException(NAME + ": the argument [sessionIndex] is required, pass the SESSIONINDEX returned by ProcessSAMLLogoutRequest");
		}
		else if (!ctx.sessionIndexes.contains(sessionIndex)) {
			throw engine.getExceptionUtil().createApplicationException(NAME + ": the argument [sessionIndex] does not match a SessionIndex of the LogoutRequest of " + pair);
		}

		// where the response goes: trusted configuration only
		String destination = Util.isEmpty(idp.getLogoutResponseUrl(), true) ? idp.getSloUrl() : idp.getLogoutResponseUrl();
		if (Util.isEmpty(destination, true)) throw engine.getExceptionUtil().createApplicationException(
				NAME + ": the IdP [" + idp.getName() + "] has no Single Logout URL, define the setting [sloURL] (or [logoutResponseURL]) of the IdP configuration");
		destination = destination.trim();
		if (!isSafeURL(destination))
			throw engine.getExceptionUtil().createApplicationException(NAME + ": the logout response URL of the IdP [" + idp.getName() + "] must be an absolute http(s) URL");

		String target = null;
		String html = null;
		try {
			// fail closed: if the SP signs its logout responses and the key cannot be loaded, nothing is sent
			KeystoreUtil.SigningKey key = sp.isLogoutResponseSigned() ? KeystoreUtil.getSigningKey(sp) : null;

			Document doc = LogoutResponseBuilder.build(sp, destination, ctx.requestId, statusCode, statusMessage, XMLUtil.newID(), XMLUtil.now());
			if (idp.getSloBinding() == Binding.POST) {
				if (key != null) {
					Element root = doc.getDocumentElement();
					SignatureUtil.signEnveloped(root, (Element) root.getElementsByTagNameNS(SAMLConstants.NS_ASSERTION, "Issuer").item(0), key);
				}
				html = FunctionSupport.postForm("SAML logout", destination, "SAMLResponse", SAMLEncoding.base64(XMLUtil.toString(doc, false, false)), ctx.relayState);
			}
			else {
				target = FunctionSupport.redirectURL(destination, "SAMLResponse", SAMLEncoding.deflateBase64(XMLUtil.toString(doc, false, false)), ctx.relayState, key);
			}
		}
		catch (PageException pe) {
			throw pe;
		}
		catch (Exception e) {
			throw engine.getExceptionUtil().createApplicationException(NAME + ": cannot create the logout response: " + e.getMessage());
		}

		// one response per LogoutRequest, also when called concurrently
		if (!ctx.markAnswered()) throw engine.getExceptionUtil().createApplicationException(NAME + ": the LogoutRequest of " + pair + " was already answered");

		// the IdP ended this login: forget it in the session, but only if it is the one the request named
		// and the application reports that its logout succeeded
		if (LogoutResponseBuilder.STATUS_SUCCESS.equals(statusCode) && ProcessSAMLLogoutRequest.isCurrentSession(pc, engine, ctx)) SessionStore.remove(pc, idp.getName(), sp.getName());

		throw html != null ? ServletSupport.writeHTML(pc, html) : ServletSupport.redirect(pc, target);
	}

	private static boolean isSafeURL(String str) {
		for (int i = 0; i < str.length(); i++) {
			if (Character.isISOControl(str.charAt(i))) return false;
		}
		try {
			URI uri = new URI(str);
			String scheme = uri.getScheme();
			return scheme != null && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https")) && !Util.isEmpty(uri.getHost());
		}
		catch (Exception e) {
			return false;
		}
	}

	@Override
	public Object invoke(PageContext pc, Object[] args) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (args.length < 3 || args.length > 4) throw engine.getExceptionUtil().createFunctionException(pc, NAME, 3, 4, args.length);
		Struct options = args.length == 4 && args[3] != null ? engine.getCastUtil().toStruct(args[3]) : null;
		return call(pc, engine.getCastUtil().toString(args[0]), engine.getCastUtil().toString(args[1]), engine.getCastUtil().toString(args[2]), options);
	}
}
