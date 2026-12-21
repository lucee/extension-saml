package org.lucee.extension.saml.util;

import lucee.commons.io.log.Log;
import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;

/**
 * Writes SAML events to the "application" log of Lucee (source "saml"), so rejected messages can be
 * audited: what was rejected, for which IdP/SP, from which client and why.
 *
 * The reason often contains values from the message (issuer, destination, IDs): control characters
 * are replaced and the text is shortened, so a message cannot forge log lines. Logging never fails
 * the request.
 */
public final class SAMLLog {

	public static final String LOG_NAME = "application";
	private static final String SOURCE = "saml";
	private static final int MAX_LENGTH = 1000;

	private SAMLLog() {}

	/**
	 * @param what for example "login response", "logout request"
	 * @param idp name of the IdP configuration, null if not known
	 * @param sp name of the SP configuration, null if not known
	 */
	public static void rejected(String what, String idp, String sp, String reason) {
		log(Log.LEVEL_WARN, "SAML " + what + " rejected" + context(idp, sp) + ": " + reason);
	}

	/** the IdP answered, but did not authenticate the user (cancelled, denied, ...) */
	public static void notAuthenticated(String idp, String sp, String status) {
		log(Log.LEVEL_INFO, "SAML login not successful" + context(idp, sp) + ": the IdP answered with the status [" + status + "]");
	}

	private static String context(String idp, String sp) {
		StringBuilder sb = new StringBuilder(" (");
		sb.append("IdP [").append(idp == null ? "" : idp).append("], SP [").append(sp == null ? "" : sp).append(']');
		String client = clientAddress();
		if (client != null) sb.append(", client [").append(client).append(']');
		return sb.append(')').toString();
	}

	private static String clientAddress() {
		try {
			CFMLEngine engine = CFMLEngineFactory.getInstance();
			PageContext pc = engine.getThreadPageContext();
			if (pc == null) return null;
			Object addr = pc.cgiScope().get(engine.getCreationUtil().createKey("remote_addr"), null);
			return addr == null ? null : addr.toString();
		}
		catch (Throwable t) {
			if (t instanceof ThreadDeath) throw (ThreadDeath) t;
			return null;
		}
	}

	private static void log(int level, String message) {
		try {
			PageContext pc = CFMLEngineFactory.getInstance().getThreadPageContext();
			if (pc == null) return;
			Log log = pc.getConfig().getLog(LOG_NAME);
			if (log != null) log.log(level, SOURCE, clean(message));
		}
		catch (Throwable t) {
			if (t instanceof ThreadDeath) throw (ThreadDeath) t;
			// logging must never break the SAML flow
		}
	}

	static String clean(String s) {
		if (s == null) return "";
		StringBuilder sb = new StringBuilder(Math.min(s.length(), MAX_LENGTH + 3));
		for (int i = 0; i < s.length() && sb.length() < MAX_LENGTH; i++) {
			char c = s.charAt(i);
			sb.append(Character.isISOControl(c) ? ' ' : c);
		}
		if (s.length() > MAX_LENGTH) sb.append("...");
		return sb.toString();
	}
}
