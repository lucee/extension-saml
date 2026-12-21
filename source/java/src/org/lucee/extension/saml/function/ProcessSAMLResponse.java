package org.lucee.extension.saml.function;

import org.lucee.extension.saml.util.SAMLLog;
import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.Binding;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SAMLSettings;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.message.IncomingMessage;
import org.lucee.extension.saml.message.LogoutRequestProcessor;
import org.lucee.extension.saml.message.LogoutResponseProcessor;
import org.lucee.extension.saml.message.ResponseProcessor;
import org.lucee.extension.saml.message.SessionStore;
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
 * ProcessSAMLResponse(idp, sp): validates the SAMLResponse the IdP sent to the ACS URL (form field
 * for HTTP-POST, URL parameter for HTTP-Redirect) and returns
 *
 * <pre>
 * {
 *   AUTHENTICATED: true|false,
 *   NAMEID, NAMEIDFORMAT, SESSIONINDEX,
 *   ATTRIBUTES: { name: value or [values] },
 *   RELAYSTATE, ISSUER, STATUSCODE, STATUSMESSAGE (only when not authenticated)
 * }
 * </pre>
 *
 * AUTHENTICATED is false when the IdP reports that the user was not authenticated. Responses that
 * fail validation (signature, issuer, audience, replay, expiry, ...) throw an exception.
 *
 * When the message is a LogoutResponse (the IdP's answer to InitSAMLLogoutRequest, received on the
 * Single Logout URL), it is validated by {@link LogoutResponseProcessor} and the result is
 *
 * <pre>
 * { SUCCESSFULLOGOUT: true|false, AUTHENTICATED: false, STATUSCODE, STATUSCODES, STATUSMESSAGE,
 *   INRESPONSETO, ISSUER, RELAYSTATE }
 * </pre>
 *
 * <pre>
 * if ( IsSAMLLogoutResponse() ) {
 *     res = ProcessSAMLResponse( "myidp", "mysp" );
 *     if ( res.SUCCESSFULLOGOUT ) location( res.RELAYSTATE ?: "/", false );
 * }
 * </pre>
 */
public final class ProcessSAMLResponse extends BIF implements Function {

	private static final long serialVersionUID = 2970519305284437702L;
	private static final String NAME = "ProcessSAMLResponse";

	public static Struct call(PageContext pc, String idpName, String spName) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (Util.isEmpty(idpName, true)) throw engine.getExceptionUtil().createApplicationException(NAME + ": the argument [idp] (name of the IdP configuration) is required");
		if (Util.isEmpty(spName, true)) throw engine.getExceptionUtil().createApplicationException(NAME + ": the argument [sp] (name of the SP configuration) is required");

		SAMLSettings settings = SAMLSettings.load(pc);
		IdPConfig idp = settings.getIdP(idpName.trim());
		SPConfig sp = settings.getSP(spName.trim());

		// one unambiguous SAMLResponse (form field = HTTP-POST, URL parameter = HTTP-Redirect), size
		// limited, hardened XML parsing
		IncomingMessage.Message msg;
		try {
			msg = IncomingMessage.read(pc, IncomingMessage.PARAM_RESPONSE);
		}
		catch (IllegalArgumentException e) {
			String m = e.getMessage();
			if (m != null && m.startsWith("there is no ")) throw engine.getExceptionUtil().createApplicationException(
					NAME + ": there is no SAMLResponse in the request. Call this function on the ACS URL of the SP [" + sp.getName() + "] (" + sp.getAcsUrl() + ")");
			SAMLLog.rejected("response", idp.getName(), sp.getName(), "the SAMLResponse cannot be decoded: " + m);
			throw engine.getExceptionUtil().createApplicationException(NAME + ": the SAMLResponse cannot be decoded: " + m);
		}

		// answer of the IdP to InitSAMLLogoutRequest (returns SUCCESSFULLOGOUT)
		Element root = msg.document.getDocumentElement();
		if (SAMLConstants.NS_PROTOCOL.equals(root.getNamespaceURI()) && "LogoutResponse".equals(root.getLocalName())) {
			try {
				return LogoutResponseProcessor.process(pc, msg, idp, sp);
			}
			catch (IllegalStateException e) { // configuration
				throw engine.getExceptionUtil().createApplicationException(NAME + ": " + e.getMessage());
			}
			catch (IllegalArgumentException e) {
				SAMLLog.rejected("logout response", idp.getName(), sp.getName(), String.valueOf(e.getMessage()));
				throw engine.getExceptionUtil().createApplicationException(NAME + ": " + e.getMessage());
			}
			catch (Exception e) {
				SAMLLog.rejected("logout response", idp.getName(), sp.getName(), String.valueOf(e.getMessage()));
				throw engine.getExceptionUtil().createApplicationException(NAME + ": invalid SAML logout response: " + e.getMessage());
			}
		}

		String relayState;
		try {
			relayState = msg.binding == Binding.POST ? LogoutRequestProcessor.formValue(pc, "RelayState") : toString(engine, pc.urlScope().get("RelayState", null));
		}
		catch (IllegalArgumentException e) {
			throw engine.getExceptionUtil().createApplicationException(NAME + ": " + e.getMessage());
		}
		String xml = msg.xml;
		Struct result = ResponseProcessor.process(xml, relayState, idp, sp);
		// remembered for InitSAMLLogoutRequest (when session management is enabled)
		if (engine.getCastUtil().toBooleanValue(result.get("AUTHENTICATED", Boolean.FALSE))) {
			SessionStore.put(pc, idp.getName(), sp.getName(), toString(engine, result.get("NAMEID", null)), toString(engine, result.get("NAMEIDFORMAT", null)),
					toString(engine, result.get("SESSIONINDEX", null)));
		}
		return result;
	}

	private static String toString(CFMLEngine engine, Object o) throws PageException {
		return o == null ? "" : engine.getCastUtil().toString(o);
	}

	@Override
	public Object invoke(PageContext pc, Object[] args) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (args.length != 2) throw engine.getExceptionUtil().createFunctionException(pc, NAME, 2, 2, args.length);
		return call(pc, engine.getCastUtil().toString(args[0]), engine.getCastUtil().toString(args[1]));
	}
}
