package org.lucee.extension.saml.function;

import org.lucee.extension.saml.message.IncomingMessage;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;

/**
 * IsSAMLLogoutResponse(): true if the current request carries a SAML 2.0 LogoutResponse in the
 * parameter SAMLResponse (form field for HTTP-POST, URL parameter for HTTP-Redirect).
 *
 * <pre>
 * // slo.cfm, the Single Logout URL of the SP
 * if ( IsSAMLLogoutResponse() ) {
 *     // the IdP answered our InitSAMLLogoutRequest
 * }
 * </pre>
 *
 * Only the message type is detected: a true result does not mean the logout succeeded, and the
 * message is not authenticated (no signature, issuer, destination or InResponseTo checks). Missing,
 * duplicated, oversized, undecodable or malformed messages return false; the function never
 * throws for request content and has no side effects.
 */
public final class IsSAMLLogoutResponse extends BIF implements Function {

	private static final long serialVersionUID = 6915304263778140325L;
	private static final String NAME = "IsSAMLLogoutResponse";

	public static boolean call(PageContext pc) {
		return IncomingMessage.isProtocolMessage(pc, IncomingMessage.PARAM_RESPONSE, "LogoutResponse");
	}

	@Override
	public Object invoke(PageContext pc, Object[] args) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (args.length != 0) throw engine.getExceptionUtil().createFunctionException(pc, NAME, 0, 0, args.length);
		return call(pc) ? Boolean.TRUE : Boolean.FALSE;
	}
}
