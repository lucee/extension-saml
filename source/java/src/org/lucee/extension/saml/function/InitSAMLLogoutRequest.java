package org.lucee.extension.saml.function;

import org.lucee.extension.saml.message.RequestStore;
import org.lucee.extension.saml.message.SAMLEncoding;
import org.lucee.extension.saml.util.KeystoreUtil;
import org.lucee.extension.saml.util.ServletSupport;
import org.lucee.extension.saml.util.XMLUtil;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;
import lucee.runtime.type.Struct;

/**
 * InitSAMLLogoutRequest(options): starts the SP initiated Single Logout, sends the browser to the
 * Single Logout URL of the IdP and ends the request.
 *
 * <pre>
 * InitSAMLLogoutRequest({ idp: { name: "myidp" }, sp: { name: "mysp" }, relayState: "/bye.cfm" });
 * </pre>
 *
 * The user to log out is the one ProcessSAMLResponse authenticated in the current session (NameID
 * and SessionIndex are remembered in the session scope). Without session management, or to log
 * out another login, pass [nameId] (and optionally [nameIdFormat], [sessionIndex],
 * [nameIdQualifier], [spNameIdQualifier]) in the options, for example from the struct
 * ProcessSAMLResponse returned.
 *
 * The remembered login is not removed here: ProcessSAMLResponse removes it when the IdP confirms the
 * logout (successful LogoutResponse to this request), and only if the session still holds that same
 * login. Until then the logout can be started again (abandoned, repeated or failed logout).
 *
 * The binding is the SLO binding of the IdP: REDIRECT sends a 302 redirect, POST an
 * auto-submitting form. The request is signed when the SP has [signRequests] enabled (SP keystore).
 * Building the message is shared with GetSAMLLogoutRequest ({@link LogoutRequestSupport}).
 */
public final class InitSAMLLogoutRequest extends BIF implements Function {

	private static final long serialVersionUID = 3518473402937583106L;
	private static final String NAME = "InitSAMLLogoutRequest";
	private static final long DEFAULT_LIFETIME = 600; // seconds the IdP has to answer

	public static String call(PageContext pc, Struct options) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		String relayState = FunctionSupport.optionalString(options, "relayState");
		Object lt = options.get("lifetime", null);
		long lifetime = lt == null ? DEFAULT_LIFETIME : (long) engine.getCastUtil().toDoubleValue(lt);
		if (lifetime <= 0) lifetime = DEFAULT_LIFETIME;

		LogoutRequestSupport.Prepared req = LogoutRequestSupport.prepare(pc, NAME, options);

		String target;
		String html = null;
		try {
			KeystoreUtil.SigningKey key = req.signingKey();
			if (req.isPostBinding()) {
				if (key != null) req.signEnveloped(key);
				html = FunctionSupport.postForm("SAML logout", req.idp.getSloUrl(), "SAMLRequest", SAMLEncoding.base64(XMLUtil.toString(req.doc, false, false)), relayState);
				target = null;
			}
			else {
				target = FunctionSupport.redirectURL(req.idp.getSloUrl(), "SAMLRequest", SAMLEncoding.deflateBase64(XMLUtil.toString(req.doc, false, false)), relayState, key);
			}
			// remembered for the LogoutResponse of the IdP (InResponseTo, the RelayState that is returned and
			// the login it logs out). The login stays in the session until the IdP confirms the logout
			// (ProcessSAMLResponse): an abandoned, repeated or failed logout can be started again.
			RequestStore.of(req.sp).put(RequestStore.TYPE_LOGOUT, req.id, req.idp.getName(), req.sp.getName(), lifetime, relayState, req.subject);
		}
		catch (PageException pe) {
			throw pe;
		}
		catch (Exception e) {
			throw FunctionSupport.toPageException(e);
		}

		throw html != null ? ServletSupport.writeHTML(pc, html) : ServletSupport.redirect(pc, target);
	}

	@Override
	public Object invoke(PageContext pc, Object[] args) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (args.length != 1) throw engine.getExceptionUtil().createFunctionException(pc, NAME, 1, 1, args.length);
		return call(pc, engine.getCastUtil().toStruct(args[0]));
	}
}
