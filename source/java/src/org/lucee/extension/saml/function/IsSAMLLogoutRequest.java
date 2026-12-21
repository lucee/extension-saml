package org.lucee.extension.saml.function;

import org.lucee.extension.saml.message.IncomingMessage;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;

/**
 * IsSAMLLogoutRequest(): true if the current request carries a SAML 2.0 LogoutRequest in the
 * parameter SAMLRequest (form field for HTTP-POST, URL parameter for HTTP-Redirect), as sent by an
 * IdP for IdP-initiated single logout.
 *
 * <pre>
 * // slo.cfm, the Single Logout URL of the SP
 * if ( IsSAMLLogoutRequest() ) {
 *     // the IdP asks this SP to end a session (not verified yet)
 * }
 * else if ( IsSAMLLogoutResponse() ) {
 *     // the IdP answered our InitSAMLLogoutRequest
 * }
 * </pre>
 *
 * Only the message type is detected: a true result does not mean the request is authentic or
 * authorized (no signature, issuer, destination, timestamp or replay checks) and no session is
 * ended. Missing, duplicated, oversized, undecodable or malformed messages, and requests that carry
 * SAMLRequest and SAMLResponse at the same time, return false; the function never throws for
 * request content and has no side effects.
 */
public final class IsSAMLLogoutRequest extends BIF implements Function {

	private static final long serialVersionUID = -2836046470171652911L;
	private static final String NAME = "IsSAMLLogoutRequest";

	public static boolean call(PageContext pc) {
		return IncomingMessage.isProtocolMessage(pc, IncomingMessage.PARAM_REQUEST, "LogoutRequest");
	}

	@Override
	public Object invoke(PageContext pc, Object[] args) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (args.length != 0) throw engine.getExceptionUtil().createFunctionException(pc, NAME, 0, 0, args.length);
		return call(pc) ? Boolean.TRUE : Boolean.FALSE;
	}
}
