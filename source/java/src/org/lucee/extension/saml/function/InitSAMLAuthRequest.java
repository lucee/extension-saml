package org.lucee.extension.saml.function;

import org.lucee.extension.saml.config.Binding;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SAMLSettings;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.message.AuthnRequestBuilder;
import org.lucee.extension.saml.message.RequestStore;
import org.lucee.extension.saml.message.SAMLEncoding;
import org.lucee.extension.saml.message.SignatureUtil;
import org.lucee.extension.saml.util.KeystoreUtil;
import org.lucee.extension.saml.util.ServletSupport;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;
import lucee.runtime.type.Struct;

/**
 * InitSAMLAuthRequest(options): starts the SAML login, sends the browser to the IdP and ends the
 * request.
 *
 * <pre>
 * InitSAMLAuthRequest({ idp: { name: "myidp" }, sp: { name: "mysp" }, relayState: "/home.cfm", lifetime: 600 });
 * </pre>
 *
 * The binding is the SSO binding of the IdP: REDIRECT sends a 302 redirect, POST an auto-submitting
 * form. The request is signed when the SP has [signRequests] enabled (SP keystore).
 */
public final class InitSAMLAuthRequest extends BIF implements Function {

	private static final long serialVersionUID = -6158190457237101736L;
	private static final String NAME = "InitSAMLAuthRequest";
	private static final long DEFAULT_LIFETIME = 600; // seconds the IdP has to answer

	public static String call(PageContext pc, Struct options) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		String idpName = FunctionSupport.getConfigName(NAME, options, "idp");
		String spName = FunctionSupport.getConfigName(NAME, options, "sp");
		Object rs = options.get("relayState", null);
		String relayState = rs == null ? "" : engine.getCastUtil().toString(rs);
		Object lt = options.get("lifetime", null);
		long lifetime = lt == null ? DEFAULT_LIFETIME : (long) engine.getCastUtil().toDoubleValue(lt);
		if (lifetime <= 0) lifetime = DEFAULT_LIFETIME;

		SAMLSettings settings = SAMLSettings.load(pc);
		IdPConfig idp = settings.getIdP(idpName);
		SPConfig sp = settings.getSP(spName);

		String target;
		String html = null;
		try {
			Document doc = AuthnRequestBuilder.build(idp, sp);
			Element root = doc.getDocumentElement();
			String id = root.getAttribute("ID");
			KeystoreUtil.SigningKey key = sp.isSignRequests() ? KeystoreUtil.getSigningKey(sp) : null;

			if (idp.getSsoBinding() == Binding.POST) {
				if (key != null) {
					Element issuer = (Element) root.getElementsByTagNameNS(org.lucee.extension.saml.SAMLConstants.NS_ASSERTION, "Issuer").item(0);
					SignatureUtil.signEnveloped(root, issuer, key);
				}
				html = FunctionSupport.postForm("SAML login", idp.getSsoUrl(), "SAMLRequest", SAMLEncoding.base64(XMLUtil.toString(doc, false, false)), relayState);
				target = null;
			}
			else {
				target = FunctionSupport.redirectURL(idp.getSsoUrl(), "SAMLRequest", SAMLEncoding.deflateBase64(XMLUtil.toString(doc, false, false)), relayState, key);
			}
			// remembered for ProcessSAMLResponse (InResponseTo); the RelayState sent is the one it returns,
			// so a RelayState changed on the way back cannot redirect the user elsewhere
			RequestStore.of(sp).put(RequestStore.TYPE_AUTHN, id, idp.getName(), sp.getName(), lifetime, relayState, null);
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
