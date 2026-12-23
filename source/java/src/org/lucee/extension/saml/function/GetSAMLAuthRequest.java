package org.lucee.extension.saml.function;

import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SAMLSettings;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.message.AuthnRequestBuilder;
import org.lucee.extension.saml.util.XMLUtil;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;
import lucee.runtime.type.Struct;

/**
 * GetSAMLAuthRequest(options): returns the AuthnRequest XML for the given IdP/SP configurations.
 *
 * <pre>
 * xml = GetSAMLAuthRequest({ idp: { name: "myidp" }, sp: { name: "mysp" } });
 * </pre>
 */
public final class GetSAMLAuthRequest extends BIF implements Function {

	private static final long serialVersionUID = 4385219066514530163L;
	private static final String NAME = "GetSAMLAuthRequest";

	public static String call(PageContext pc, Struct options) throws PageException {
		String idpName = FunctionSupport.getConfigName(NAME, options, "idp");
		String spName = FunctionSupport.getConfigName(NAME, options, "sp");

		SAMLSettings settings = SAMLSettings.load(pc);
		IdPConfig idp = settings.getIdP(idpName);
		SPConfig sp = settings.getSP(spName);
		try {
			return XMLUtil.toString(AuthnRequestBuilder.build(idp, sp), false, false);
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
