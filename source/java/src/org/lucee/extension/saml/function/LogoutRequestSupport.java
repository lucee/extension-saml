package org.lucee.extension.saml.function;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.Binding;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SAMLSettings;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.message.LogoutRequestBuilder;
import org.lucee.extension.saml.message.SessionStore;
import org.lucee.extension.saml.message.SignatureUtil;
import org.lucee.extension.saml.util.KeystoreUtil;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.type.Struct;

/**
 * Shared part of InitSAMLLogoutRequest and GetSAMLLogoutRequest: resolves the IdP/SP configurations
 * and the user to log out, and builds the (unsigned) LogoutRequest. Sending the message (binding,
 * request store) stays with the caller.
 *
 * The user is taken from the options [nameId] (with [nameIdFormat], [sessionIndex],
 * [nameIdQualifier], [spNameIdQualifier]) or, without [nameId], from the login ProcessSAMLResponse
 * remembered in the session. Reading the session does not change it.
 */
final class LogoutRequestSupport {

	/**
	 * a built LogoutRequest and what is needed to send it
	 */
	static final class Prepared {
		final IdPConfig idp;
		final SPConfig sp;
		final Document doc;
		final String id;
		/** fingerprint of the login this request logs out ({@link SessionStore#fingerprint}) */
		final String subject;

		private Prepared(IdPConfig idp, SPConfig sp, Document doc, String subject) {
			this.idp = idp;
			this.sp = sp;
			this.doc = doc;
			this.id = doc.getDocumentElement().getAttribute("ID");
			this.subject = subject;
		}

		/**
		 * @return the SP signing key when the SP signs its requests, otherwise null
		 */
		KeystoreUtil.SigningKey signingKey() throws Exception {
			return sp.isSignRequests() ? KeystoreUtil.getSigningKey(sp) : null;
		}

		/**
		 * adds an enveloped XML signature (HTTP-POST binding). The HTTP-Redirect binding signs the query
		 * string instead, the XML itself stays unsigned there.
		 */
		void signEnveloped(KeystoreUtil.SigningKey key) throws Exception {
			Element root = doc.getDocumentElement();
			Element issuer = (Element) root.getElementsByTagNameNS(SAMLConstants.NS_ASSERTION, "Issuer").item(0);
			SignatureUtil.signEnveloped(root, issuer, key);
		}

		boolean isPostBinding() {
			return idp.getSloBinding() == Binding.POST;
		}
	}

	private LogoutRequestSupport() {}

	static Prepared prepare(PageContext pc, String functionName, Struct options) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		String idpName = FunctionSupport.getConfigName(functionName, options, "idp");
		String spName = FunctionSupport.getConfigName(functionName, options, "sp");

		SAMLSettings settings = SAMLSettings.load(pc);
		IdPConfig idp = settings.getIdP(idpName);
		SPConfig sp = settings.getSP(spName);

		if (Util.isEmpty(idp.getSloUrl(), true)) throw engine.getExceptionUtil()
				.createApplicationException(functionName + ": the IdP [" + idp.getName() + "] has no Single Logout URL, define the setting [sloURL] of the IdP configuration");

		// the user to log out: explicit options, otherwise the login remembered by ProcessSAMLResponse
		String nameId = FunctionSupport.optionalString(options, "nameId");
		String nameIdFormat = FunctionSupport.optionalString(options, "nameIdFormat");
		String sessionIndex = FunctionSupport.optionalString(options, "sessionIndex");
		String nameQualifier = FunctionSupport.optionalString(options, "nameIdQualifier");
		String spNameQualifier = FunctionSupport.optionalString(options, "spNameIdQualifier");
		if (Util.isEmpty(nameId, true)) {
			Struct login = SessionStore.get(pc, idp.getName(), sp.getName());
			if (login == null) throw engine.getExceptionUtil()
					.createApplicationException(functionName + ": there is no SAML login of IdP [" + idp.getName() + "] / SP [" + sp.getName()
							+ "] in the current session. Enable session management so ProcessSAMLResponse can remember the login, or pass the key [nameId] (and [sessionIndex]) in the options");
			nameId = FunctionSupport.optionalString(login, "NAMEID");
			if (Util.isEmpty(nameIdFormat, true)) nameIdFormat = FunctionSupport.optionalString(login, "NAMEIDFORMAT");
			if (Util.isEmpty(sessionIndex, true)) sessionIndex = FunctionSupport.optionalString(login, "SESSIONINDEX");
		}

		try {
			Document doc = LogoutRequestBuilder.build(idp, sp, nameId.trim(), nameIdFormat.trim(), sessionIndex.trim(), nameQualifier.trim(), spNameQualifier.trim(),
					XMLUtil.newID(), XMLUtil.now());
			return new Prepared(idp, sp, doc, SessionStore.fingerprint(nameId, nameIdFormat, sessionIndex));
		}
		catch (Exception e) {
			throw FunctionSupport.toPageException(e);
		}
	}
}
