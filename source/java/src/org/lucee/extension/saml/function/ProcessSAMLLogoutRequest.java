package org.lucee.extension.saml.function;

import org.lucee.extension.saml.util.SAMLLog;
import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SAMLSettings;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.message.LogoutRequestContext;
import org.lucee.extension.saml.message.LogoutRequestProcessor;
import org.lucee.extension.saml.message.SessionStore;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;
import lucee.runtime.type.Array;
import lucee.runtime.type.Struct;

/**
 * ProcessSAMLLogoutRequest(idp, sp): validates the LogoutRequest the IdP sent to the Single Logout
 * URL of the SP (IdP initiated single logout, HTTP-POST or HTTP-Redirect binding) and returns the
 * user to log out:
 *
 * <pre>
 * // slo.cfm
 * if ( IsSAMLLogoutRequest() ) {
 *     req = ProcessSAMLLogoutRequest( "myidp", "mysp" );
 *     // {NAMEID, NAMEIDFORMAT, NAMEIDQUALIFIER, NAMEIDSPQUALIFIER, SESSIONINDEX,
 *     //  SESSIONINDEXES, RELAYSTATE, CURRENTSESSION}
 *     if ( req.CURRENTSESSION ) sessionInvalidate();
 * }
 * </pre>
 *
 * The request must be signed by the IdP (configured certificate), addressed to the SLO URL of the SP,
 * recent and not processed before; otherwise an exception is thrown. The function does not end any
 * session: the application decides, CURRENTSESSION tells whether the request is about the login of
 * the current session. The validated request is kept in the request scope to answer it with a
 * LogoutResponse.
 */
public final class ProcessSAMLLogoutRequest extends BIF implements Function {

	private static final long serialVersionUID = -6046853316880415210L;
	private static final String NAME = "ProcessSAMLLogoutRequest";

	public static Struct call(PageContext pc, String idpName, String spName) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (Util.isEmpty(idpName, true)) throw engine.getExceptionUtil().createApplicationException(NAME + ": the argument [idp] (name of the IdP configuration) is required");
		if (Util.isEmpty(spName, true)) throw engine.getExceptionUtil().createApplicationException(NAME + ": the argument [sp] (name of the SP configuration) is required");

		SAMLSettings settings = SAMLSettings.load(pc);
		IdPConfig idp = settings.getIdP(idpName.trim());
		SPConfig sp = settings.getSP(spName.trim());

		LogoutRequestContext ctx;
		try {
			ctx = LogoutRequestProcessor.process(pc, idp, sp);
		}
		catch (IllegalStateException e) { // configuration
			throw engine.getExceptionUtil().createApplicationException(NAME + ": " + e.getMessage());
		}
		catch (IllegalArgumentException e) { // no usable message
			String msg = e.getMessage();
			if (msg != null && msg.startsWith("there is no ")) msg += ". Call this function on the Single Logout URL of the SP [" + sp.getName() + "] (" + sp.getSloUrl() + ")";
			else SAMLLog.rejected("logout request", idp.getName(), sp.getName(), String.valueOf(msg));
			throw engine.getExceptionUtil().createApplicationException(NAME + ": " + msg);
		}
		catch (Exception e) {
			SAMLLog.rejected("logout request", idp.getName(), sp.getName(), String.valueOf(e.getMessage()));
			throw engine.getExceptionUtil().createApplicationException(NAME + ": invalid SAML logout request: " + e.getMessage());
		}

		Struct result = engine.getCreationUtil().createStruct();
		result.setEL("NAMEID", ctx.nameId);
		result.setEL("NAMEIDFORMAT", ctx.nameIdFormat);
		result.setEL("NAMEIDQUALIFIER", ctx.nameQualifier);
		result.setEL("NAMEIDSPQUALIFIER", ctx.spNameQualifier);
		// SESSIONINDEX is the first SessionIndex, all of them are in SESSIONINDEXES
		result.setEL("SESSIONINDEX", ctx.sessionIndexes.isEmpty() ? "" : ctx.sessionIndexes.get(0));
		Array all = engine.getCreationUtil().createArray();
		for (String si: ctx.sessionIndexes) all.appendEL(si);
		result.setEL("SESSIONINDEXES", all);
		result.setEL("RELAYSTATE", ctx.relayState);
		result.setEL("CURRENTSESSION", isCurrentSession(pc, engine, ctx) ? Boolean.TRUE : Boolean.FALSE);
		return result;
	}

	/**
	 * true if the login ProcessSAMLResponse remembered in the current session is the one the IdP asks
	 * to end (same NameID with a compatible Format and, when the request names sessions, one of its
	 * SessionIndex values). Read only, the session is not changed.
	 */
	static boolean isCurrentSession(PageContext pc, CFMLEngine engine, LogoutRequestContext ctx) {
		Struct login = SessionStore.get(pc, ctx.idp, ctx.sp);
		if (login == null) return false;
		String nameId = engine.getCastUtil().toString(login.get("NAMEID", null), "");
		if (!ctx.nameId.equals(nameId)) return false;
		// the same value in another format names another principal (SAML core 2.2.2, 8.3)
		if (!sameFormat(engine.getCastUtil().toString(login.get("NAMEIDFORMAT", null), ""), ctx.nameIdFormat)) return false;
		if (ctx.sessionIndexes.isEmpty()) return true; // all sessions of the user
		return ctx.sessionIndexes.contains(engine.getCastUtil().toString(login.get("SESSIONINDEX", null), ""));
	}

	/** a missing or unspecified Format matches any format */
	private static boolean sameFormat(String a, String b) {
		if (Util.isEmpty(a, true) || Util.isEmpty(b, true)) return true;
		a = a.trim();
		b = b.trim();
		if (SAMLConstants.NAMEID_FORMAT_UNSPECIFIED.equals(a) || SAMLConstants.NAMEID_FORMAT_UNSPECIFIED.equals(b)) return true;
		return a.equals(b);
	}

	@Override
	public Object invoke(PageContext pc, Object[] args) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (args.length != 2) throw engine.getExceptionUtil().createFunctionException(pc, NAME, 2, 2, args.length);
		return call(pc, engine.getCastUtil().toString(args[0]), engine.getCastUtil().toString(args[1]));
	}
}
