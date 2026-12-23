package org.lucee.extension.saml.function;

import org.lucee.extension.saml.message.SAMLEncoding;
import org.lucee.extension.saml.message.SignatureUtil;
import org.lucee.extension.saml.util.KeystoreUtil;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.exp.PageException;
import lucee.runtime.type.Struct;

final class FunctionSupport {

	private FunctionSupport() {}

	/**
	 * reads a configuration name from the options struct, {idp:{name:"x"}} or simply
	 * {idp:"x"}
	 */
	static String getConfigName(String functionName, Struct options, String key) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		Object o = options.get(key, null);
		String name = null;
		if (o != null) {
			if (engine.getDecisionUtil().isStruct(o)) {
				Object n = engine.getCastUtil().toStruct(o).get("name", null);
				if (n != null) name = engine.getCastUtil().toString(n);
			}
			else if (engine.getDecisionUtil().isSimpleValue(o)) {
				name = engine.getCastUtil().toString(o);
			}
		}
		if (Util.isEmpty(name, true)) throw engine.getExceptionUtil()
				.createApplicationException(functionName + ": the argument [options] requires the key [" + key + "] with the name of the " + key.toUpperCase() + " configuration, for example {"
						+ key + ":{name:\"my" + key + "\"}}");
		return name.trim();
	}

	/**
	 * HTTP-POST binding: auto-submitting form that posts the message to the IdP
	 */
	static String postForm(String title, String action, String param, String message, String relayState) {
		StringBuilder sb = new StringBuilder();
		sb.append("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>").append(SAMLEncoding.htmlEncode(title)).append("</title></head>");
		sb.append("<body onload=\"document.forms[0].submit()\">");
		sb.append("<form method=\"post\" action=\"").append(SAMLEncoding.htmlEncode(action)).append("\">");
		sb.append("<input type=\"hidden\" name=\"").append(param).append("\" value=\"").append(SAMLEncoding.htmlEncode(message)).append("\">");
		if (relayState != null && !relayState.isEmpty())
			sb.append("<input type=\"hidden\" name=\"RelayState\" value=\"").append(SAMLEncoding.htmlEncode(relayState)).append("\">");
		sb.append("<noscript><p>JavaScript is disabled, click the button to continue.</p><input type=\"submit\" value=\"Continue\"></noscript>");
		sb.append("</form></body></html>");
		return sb.toString();
	}

	/**
	 * HTTP-Redirect binding: URL of the IdP endpoint with the deflated message (signed when a key is
	 * given)
	 */
	static String redirectURL(String endpoint, String param, String deflated, String relayState, KeystoreUtil.SigningKey key) throws Exception {
		String query;
		if (key != null) query = SignatureUtil.signedQuery(param, deflated, relayState, key);
		else query = param + "=" + SAMLEncoding.urlEncode(deflated) + (relayState == null || relayState.isEmpty() ? "" : "&RelayState=" + SAMLEncoding.urlEncode(relayState));
		return endpoint + (endpoint.contains("?") ? "&" : "?") + query;
	}

	static String optionalString(Struct options, String key) throws PageException {
		Object o = options.get(key, null);
		return o == null ? "" : CFMLEngineFactory.getInstance().getCastUtil().toString(o);
	}

	static PageException toPageException(Exception e) {
		if (e instanceof PageException) return (PageException) e;
		return CFMLEngineFactory.getInstance().getCastUtil().toPageException(e);
	}
}
