package org.lucee.extension.saml.config;

import java.security.cert.X509Certificate;

import org.lucee.extension.saml.util.CertUtil;

import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.type.Struct;

/**
 * Identity Provider configuration, as defined in the Lucee Administrator (Security > IDP
 * Configuration or Application.cfc this.security.samlsettings.idp).
 *
 * <pre>
 * {
 *   name: "myidp",             // required, unique
 *   description: "",
 *   entityID: "https://idp/...", // required
 *   ssoURL: "https://idp/sso",   // required
 *   sloURL: "https://idp/slo",
 *   ssoBinding: "REDIRECT",      // REDIRECT (default) | POST
 *   sloBinding: "REDIRECT",      // REDIRECT (default) | POST
 *   logoutResponseURL: "",       // IdP endpoint for LogoutResponses (metadata ResponseLocation), default sloURL
 *   signRequests: false,         // alias: signMessage
 *   encryptRequests: false,
 *   signCertificate: "",         // IdP signing certificate (PEM/base64 or path to a .pem/.cer/.crt file)
 *   encryptCertificate: ""       // IdP encryption certificate, required when encryptRequests=true
 * }
 * </pre>
 */
public final class IdPConfig {

	private final String name;
	private final String description;
	private final String entityId;
	private final String ssoUrl;
	private final String sloUrl;
	private final Binding ssoBinding;
	private final Binding sloBinding;
	private final String logoutResponseUrl;
	private final boolean signRequests;
	private final boolean encryptRequests;
	private final X509Certificate signCertificate;
	private final X509Certificate encryptCertificate;

	private IdPConfig(String name, String description, String entityId, String ssoUrl, String sloUrl, Binding ssoBinding, Binding sloBinding, String logoutResponseUrl,
			boolean signRequests, boolean encryptRequests, X509Certificate signCertificate, X509Certificate encryptCertificate) {
		this.name = name;
		this.description = description;
		this.entityId = entityId;
		this.ssoUrl = ssoUrl;
		this.sloUrl = sloUrl;
		this.ssoBinding = ssoBinding;
		this.sloBinding = sloBinding;
		this.logoutResponseUrl = logoutResponseUrl;
		this.signRequests = signRequests;
		this.encryptRequests = encryptRequests;
		this.signCertificate = signCertificate;
		this.encryptCertificate = encryptCertificate;
	}

	public static IdPConfig fromStruct(PageContext pc, Struct sct, String context) throws PageException {
		StructReader r = new StructReader(sct, context);
		String name = r.requiredString("name");
		r = new StructReader(sct, "SAML IdP configuration [" + name + "]");

		String description = r.string("", "description");
		String entityId = r.requiredString("entityId");
		String ssoUrl = r.requiredURL("ssoURL");
		String sloUrl = r.url(null, "sloURL");
		Binding ssoBinding = r.binding(Binding.REDIRECT, "ssoBinding");
		Binding sloBinding = r.binding(Binding.REDIRECT, "sloBinding");
		String logoutResponseUrl = r.url(null, "logoutResponseURL");
		boolean signRequests = r.bool(r.bool(false, "signMessage"), "signRequests");
		boolean encryptRequests = r.bool(false, "encryptRequests");

		X509Certificate signCert = CertUtil.toCertificate(pc, r.string(null, "signCertificate"), r.getContext(), "signCertificate");
		X509Certificate encryptCert = CertUtil.toCertificate(pc, r.string(null, "encryptCertificate"), r.getContext(), "encryptCertificate");

		if (encryptRequests && encryptCert == null) throw r.error("the setting [encryptCertificate] is required when [encryptRequests] is true");

		return new IdPConfig(name, description, entityId, ssoUrl, sloUrl, ssoBinding, sloBinding, logoutResponseUrl, signRequests, encryptRequests, signCert, encryptCert);
	}

	public String getName() {
		return name;
	}

	public String getDescription() {
		return description;
	}

	public String getEntityId() {
		return entityId;
	}

	public String getSsoUrl() {
		return ssoUrl;
	}

	public String getSloUrl() {
		return sloUrl;
	}

	public Binding getSsoBinding() {
		return ssoBinding;
	}

	public Binding getSloBinding() {
		return sloBinding;
	}

	public String getLogoutResponseUrl() {
		return logoutResponseUrl;
	}

	public boolean isSignRequests() {
		return signRequests;
	}

	public boolean isEncryptRequests() {
		return encryptRequests;
	}

	public X509Certificate getSignCertificate() {
		return signCertificate;
	}

	public X509Certificate getEncryptCertificate() {
		return encryptCertificate;
	}
}
