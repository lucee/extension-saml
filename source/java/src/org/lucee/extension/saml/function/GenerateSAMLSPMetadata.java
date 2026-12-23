package org.lucee.extension.saml.function;

import org.lucee.extension.saml.config.SAMLSettings;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.message.SPMetadataBuilder;
import org.lucee.extension.saml.util.XMLUtil;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.ext.function.Function;
import lucee.runtime.type.Struct;

/**
 * GenerateSAMLSPMetadata(options): returns the SP metadata XML.
 *
 * <pre>
 * // inline definition
 * xml = GenerateSAMLSPMetadata({ entityid: "https://app/sp", acsurl: "https://app/acs.cfm", slourl: "https://app/slo.cfm" });
 * // or from an SP configured in this.security.samlsettings.sp
 * xml = GenerateSAMLSPMetadata({ sp: { name: "mysp" } });
 * </pre>
 */
public final class GenerateSAMLSPMetadata extends BIF implements Function {

	private static final long serialVersionUID = -1964313466250385877L;
	private static final String NAME = "GenerateSAMLSPMetadata";

	public static String call(PageContext pc, Struct options) throws PageException {
		SPConfig sp;
		if (options.get("sp", null) != null) {
			sp = SAMLSettings.load(pc).getSP(FunctionSupport.getConfigName(NAME, options, "sp"));
		}
		else {
			sp = SPConfig.fromStruct(pc, options, NAME, false);
		}
		try {
			// a signed document is not indented: added white space would break the signature
			return XMLUtil.toString(SPMetadataBuilder.build(sp), true, !sp.isSignMetadata());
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
