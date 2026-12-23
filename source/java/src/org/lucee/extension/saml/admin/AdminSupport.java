package org.lucee.extension.saml.admin;

import org.lucee.extension.saml.config.IdPConfig;
import org.lucee.extension.saml.config.SPConfig;
import org.lucee.extension.saml.config.ServerConfigStore;
import org.lucee.extension.saml.message.IdPMetadataParser;

import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.type.Struct;

/**
 * Entry points used by the CFML admin layer (Administrator plugins and
 * org.lucee.extension.saml.SAMLAdmin), so validation and metadata parsing are the same as at
 * runtime.
 *
 * <pre>
 * support = createObject("java", "org.lucee.extension.saml.admin.AdminSupport", "org.lucee.saml.extension");
 * </pre>
 */
public final class AdminSupport {

	/**
	 * absolute path of the file holding the server level configurations
	 */
	public static String getConfigFile(PageContext pc) {
		return ServerConfigStore.getFile(pc).getAbsolutePath();
	}

	/**
	 * throws an exception with a descriptive message if the IdP definition is not valid
	 */
	public static void validateIdP(PageContext pc, Struct idp) throws PageException {
		IdPConfig.fromStruct(pc, idp, "SAML IdP configuration");
	}

	/**
	 * throws an exception with a descriptive message if the SP definition is not valid
	 */
	public static void validateSP(PageContext pc, Struct sp) throws PageException {
		SPConfig.fromStruct(pc, sp, "SAML SP configuration", true);
	}

	/**
	 * reads entityID, ssoURL, ssoBinding, sloURL, sloBinding, signRequests, signCertificate and
	 * encryptCertificate from IdP metadata XML
	 */
	public static Struct parseIdPMetadata(String xml) throws PageException {
		return IdPMetadataParser.parse(xml);
	}
}
