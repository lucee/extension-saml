package org.lucee.extension.saml.message;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import org.lucee.extension.saml.config.Binding;

import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.type.Struct;

/**
 * A LogoutRequest of the IdP that ProcessSAMLLogoutRequest validated, as needed to answer it with a
 * LogoutResponse (InResponseTo = {@link #requestId}, never the SessionIndex).
 *
 * The context is kept in the request scope of the request that carried the LogoutRequest, one per
 * IdP/SP pair, so it can only be used by the request (and therefore the user) that received it. The
 * object is immutable (apart from the one-time "answered" flag); CFML code can see it in the request
 * scope but not change it. SendSAMLLogoutResponse answers a context once ({@link #markAnswered()}).
 */
public final class LogoutRequestContext {

	private static final String KEY = "__lucee_saml_logout_requests";

	public final String requestId;
	public final String idp;
	public final String sp;
	public final String nameId;
	public final String nameIdFormat;
	public final String nameQualifier;
	public final String spNameQualifier;
	public final List<String> sessionIndexes;
	public final String relayState;
	public final Binding binding;
	/** ms since epoch, after that the LogoutRequest must no longer be answered */
	public final long expires;
	private final AtomicBoolean answered = new AtomicBoolean();

	LogoutRequestContext(String requestId, String idp, String sp, String nameId, String nameIdFormat, String nameQualifier, String spNameQualifier, List<String> sessionIndexes,
			String relayState, Binding binding, long expires) {
		this.requestId = requestId;
		this.idp = idp;
		this.sp = sp;
		this.nameId = nameId;
		this.nameIdFormat = nameIdFormat;
		this.nameQualifier = nameQualifier;
		this.spNameQualifier = spNameQualifier;
		this.sessionIndexes = Collections.unmodifiableList(sessionIndexes);
		this.relayState = relayState;
		this.binding = binding;
		this.expires = expires;
	}

	public boolean isExpired() {
		return System.currentTimeMillis() > expires;
	}

	public boolean isAnswered() {
		return answered.get();
	}

	/**
	 * marks the LogoutRequest as answered, atomically
	 *
	 * @return true for the first call only, so a LogoutRequest gets at most one LogoutResponse
	 */
	public boolean markAnswered() {
		return answered.compareAndSet(false, true);
	}

	void store(PageContext pc) {
		try {
			Struct req = pc.requestScope();
			Object o = req.get(KEY, null);
			Struct contexts;
			if (o instanceof Struct) contexts = (Struct) o;
			else {
				contexts = CFMLEngineFactory.getInstance().getCreationUtil().createStruct();
				req.setEL(KEY, contexts);
			}
			contexts.setEL(key(idp, sp), this);
		}
		catch (Exception e) {
			// no request scope available, the context cannot be used for a LogoutResponse
		}
	}

	/**
	 * @return the validated LogoutRequest of this request for the IdP/SP pair, null if there is none or
	 *         it expired
	 */
	public static LogoutRequestContext get(PageContext pc, String idp, String sp) {
		LogoutRequestContext ctx = find(pc, idp, sp);
		return ctx == null || ctx.isExpired() ? null : ctx;
	}

	/**
	 * @return the validated LogoutRequest of this request for the IdP/SP pair, also when it expired or
	 *         was answered; null if there is none
	 */
	public static LogoutRequestContext find(PageContext pc, String idp, String sp) {
		try {
			Object o = pc.requestScope().get(KEY, null);
			if (!(o instanceof Struct)) return null;
			Object ctx = ((Struct) o).get(key(idp, sp), null);
			return ctx instanceof LogoutRequestContext ? (LogoutRequestContext) ctx : null;
		}
		catch (Exception e) {
			return null;
		}
	}

	private static String key(String idp, String sp) {
		return idp.toLowerCase() + "|" + sp.toLowerCase();
	}
}
