package org.lucee.extension.saml.message;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.listener.ApplicationContext;
import lucee.runtime.type.Struct;

/**
 * Remembers the SAML login (NameID, format, SessionIndex) of the current user in the session scope,
 * so InitSAMLLogoutRequest can build the LogoutRequest without the application passing these values.
 * Does nothing when session management is disabled.
 *
 * Lifecycle: ProcessSAMLResponse puts the login; it is removed when the logout is confirmed, by
 * ProcessSAMLResponse for a successful LogoutResponse to the request of InitSAMLLogoutRequest (only
 * while the session still holds the login that request logged out) or by SendSAMLLogoutResponse after
 * an IdP initiated logout of the current session. Sending a LogoutRequest does not remove it: an
 * abandoned or failed logout can be retried.
 */
public final class SessionStore {

	private static final String KEY = "__lucee_saml_logins";

	private SessionStore() {}

	public static void put(PageContext pc, String idp, String sp, String nameId, String nameIdFormat, String sessionIndex) {
		Struct logins = logins(pc, true);
		if (logins == null) return;
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		Struct login = engine.getCreationUtil().createStruct();
		login.setEL("NAMEID", nameId);
		login.setEL("NAMEIDFORMAT", nameIdFormat == null ? "" : nameIdFormat);
		login.setEL("SESSIONINDEX", sessionIndex == null ? "" : sessionIndex);
		logins.setEL(key(idp, sp), login);
	}

	/**
	 * @return struct with NAMEID, NAMEIDFORMAT, SESSIONINDEX or null if there is no login
	 */
	public static Struct get(PageContext pc, String idp, String sp) {
		Struct logins = logins(pc, false);
		if (logins == null) return null;
		Object o = logins.get(key(idp, sp), null);
		return o instanceof Struct ? (Struct) o : null;
	}

	/**
	 * Identifies one login (NameID, format, SessionIndex) without keeping these values: a pending logout
	 * request stores it, so its answer removes exactly the login it logged out and never a newer one.
	 *
	 * @return SHA-256 (base64) of the values
	 */
	public static String fingerprint(String nameId, String nameIdFormat, String sessionIndex) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			for (String v: new String[] { nameId, nameIdFormat, sessionIndex }) {
				byte[] b = (v == null ? "" : v.trim()).getBytes(StandardCharsets.UTF_8);
				// length prefix: no ambiguity between the values
				md.update(ByteBuffer.allocate(4).putInt(b.length).array());
				md.update(b);
			}
			return Base64.getEncoder().encodeToString(md.digest());
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e); // SHA-256 is always available
		}
	}

	/**
	 * Removes the login only if it is still the login with this fingerprint (the user may have logged
	 * in again since). Atomic for concurrent requests of the same session.
	 *
	 * @return true if the login was removed
	 */
	public static boolean removeIfSame(PageContext pc, String idp, String sp, String fingerprint) {
		if (fingerprint == null || fingerprint.isEmpty()) return false;
		Struct logins = logins(pc, false);
		if (logins == null) return false;
		synchronized (logins) {
			Object o = logins.get(key(idp, sp), null);
			if (!(o instanceof Struct)) return false;
			Struct login = (Struct) o;
			String current = fingerprint(str(login.get("NAMEID", null)), str(login.get("NAMEIDFORMAT", null)), str(login.get("SESSIONINDEX", null)));
			if (!MessageDigest.isEqual(current.getBytes(StandardCharsets.US_ASCII), fingerprint.getBytes(StandardCharsets.US_ASCII))) {
				return false;
			}
			logins.removeEL(CFMLEngineFactory.getInstance().getCastUtil().toKey(key(idp, sp)));
			return true;
		}
	}

	private static String str(Object o) {
		return o == null ? "" : o.toString();
	}

	public static void remove(PageContext pc, String idp, String sp) {
		Struct logins = logins(pc, false);
		if (logins != null) logins.removeEL(CFMLEngineFactory.getInstance().getCastUtil().toKey(key(idp, sp)));
	}

	private static String key(String idp, String sp) {
		return idp.toLowerCase() + "|" + sp.toLowerCase();
	}

	private static Struct logins(PageContext pc, boolean create) {
		try {
			ApplicationContext ac = pc.getApplicationContext();
			if (ac == null || !ac.isSetSessionManagement()) return null;
			Struct session = pc.sessionScope();
			Object o = session.get(KEY, null);
			if (o instanceof Struct) return (Struct) o;
			if (!create) return null;
			Struct logins = CFMLEngineFactory.getInstance().getCreationUtil().createStruct();
			session.setEL(KEY, logins);
			return logins;
		}
		catch (Exception e) {
			return null; // no session available
		}
	}
}
