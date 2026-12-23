package org.lucee.extension.saml.function;

import org.lucee.extension.saml.util.KeystoreUtil;
import org.lucee.extension.saml.util.XMLUtil;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;
import lucee.runtime.type.Struct;

/**
 * GetSAMLLogoutRequest(options): returns the LogoutRequest XML that InitSAMLLogoutRequest would send
 * for the given IdP/SP configurations, without sending it.
 *
 * <pre>
 * // the login ProcessSAMLResponse remembered in the session
 * xml = GetSAMLLogoutRequest({ idp: { name: "myidp" }, sp: { name: "mysp" } });
 * // or an explicit user
 * xml = GetSAMLLogoutRequest({ idp: "myidp", sp: "mysp", nameId: login.NAMEID, sessionIndex: login.SESSIONINDEX });
 * </pre>
 *
 * The XML carries an enveloped signature when the SP has [signRequests] enabled and the SLO binding
 * of the IdP is POST, like the message InitSAMLLogoutRequest posts. With the REDIRECT binding the
 * signature belongs to the query string (added when sending), so the XML is returned unsigned.
 *
 * Nothing is sent and nothing is changed: no redirect, the request id is not registered for a
 * LogoutResponse, and the login stays in the session.
 */
public final class GetSAMLLogoutRequest extends BIF implements Function {

	private static final long serialVersionUID = -2604418755961523087L;
	private static final String NAME = "GetSAMLLogoutRequest";

	public static String call(PageContext pc, Struct options) throws PageException {
		LogoutRequestSupport.Prepared req = LogoutRequestSupport.prepare(pc, NAME, options);
		try {
			if (req.isPostBinding()) {
				KeystoreUtil.SigningKey key = req.signingKey();
				if (key != null) req.signEnveloped(key);
			}
			return XMLUtil.toString(req.doc, false, false);
		}
		catch (Exception e) {
			throw FunctionSupport.toPageException(e);
		}
	}

	@Override
	public Object invoke(PageContext pc, Object[] args) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (args.length != 1) throw engine.getExceptionUtil().createFunctionException(pc, NAME, 1, 1, args.length);
		return call(pc, engine.getCastUtil().toStruct(args[0]));
	}
}
