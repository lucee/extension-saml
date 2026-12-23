package org.lucee.extension.saml.config;

import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.type.Struct;

/**
 * Service Provider configuration, as defined in the Lucee Administrator (Security > SP
 * Configuration or Application.cfc this.security.samlsettings.sp).
 *
 * <pre>
 * {
 *   name: "mysp",                 // required, unique
 *   description: "",
 *   idpInitiatedSSO: false,       // accept responses the IdP sends without a preceding AuthnRequest
 *   entityId: "https://app/...",  // required
 *   acsURL: "https://app/acs.cfm",// required (Assertion Consumer Service)
 *   acsBinding: "POST",           // POST (default) | REDIRECT
 *   sloURL: "https://app/slo.cfm",
 *   sloBinding: "REDIRECT",       // REDIRECT (default) | POST
 *   signRequests: false,
 *   wantAssertionsSigned: true,
 *   logoutResponseSigned: false,
 *   signKeystorePath: "",         // required when signRequests, logoutResponseSigned or signMetadata is true,
 *                                 // also the key encrypted assertions are decrypted with
 *   signKeystorePassword: "",
 *   signKeystoreAlias: "",
 *   signMetadata: false,          // sign the metadata of GenerateSAMLSPMetadata with the keystore
 *   requestStore: "default"       // default | cache | redis
 * }
 * </pre>
 */
public final class SPConfig {

	public static final String[] REQUEST_STORES = { "default", "cache", "redis" };

	private final String name;
	private final String description;
	private final String entityId;
	private final String acsUrl;
	private final Binding acsBinding;
	private final String sloUrl;
	private final Binding sloBinding;
	private final boolean signRequests;
	private final boolean wantAssertionsSigned;
	private final boolean logoutResponseSigned;
	private final String signKeystorePath;
	private final String signKeystorePassword;
	private final String signKeystoreAlias;
	private final String requestStore;
	private final boolean idpInitiatedSSO;
	private final boolean signMetadata;

	private SPConfig(String name, String description, boolean idpInitiatedSSO, String entityId, String acsUrl, Binding acsBinding, String sloUrl, Binding sloBinding,
			boolean signRequests, boolean wantAssertionsSigned, boolean logoutResponseSigned, String signKeystorePath, String signKeystorePassword, String signKeystoreAlias,
			String requestStore, boolean signMetadata) {
		this.name = name;
		this.description = description;
		this.idpInitiatedSSO = idpInitiatedSSO;
		this.entityId = entityId;
		this.acsUrl = acsUrl;
		this.acsBinding = acsBinding;
		this.sloUrl = sloUrl;
		this.sloBinding = sloBinding;
		this.signRequests = signRequests;
		this.wantAssertionsSigned = wantAssertionsSigned;
		this.logoutResponseSigned = logoutResponseSigned;
		this.signKeystorePath = signKeystorePath;
		this.signKeystorePassword = signKeystorePassword;
		this.signKeystoreAlias = signKeystoreAlias;
		this.requestStore = requestStore;
		this.signMetadata = signMetadata;
	}

	/**
	 * @param requireName false when the definition is used inline (e.g. GenerateSAMLSPMetadata)
	 */
	public static SPConfig fromStruct(PageContext pc, Struct sct, String context, boolean requireName) throws PageException {
		StructReader r = new StructReader(sct, context);
		String name = requireName ? r.requiredString("name") : r.string(null, "name");
		if (name != null) r = new StructReader(sct, "SAML SP configuration [" + name + "]");

		String description = r.string("", "description");
		boolean idpInitiatedSSO = r.bool(false, "idpInitiatedSSO");
		String entityId = r.requiredString("entityId");
		String acsUrl = r.requiredURL("acsURL");
		Binding acsBinding = r.binding(Binding.POST, "acsBinding");
		String sloUrl = r.url(null, "sloURL");
		Binding sloBinding = r.binding(Binding.REDIRECT, "sloBinding");
		boolean signRequests = r.bool(false, "signRequests");
		boolean wantAssertionsSigned = r.bool(true, "wantAssertionsSigned");
		boolean logoutResponseSigned = r.bool(false, "logoutResponseSigned");
		String ksPath = r.string(null, "signKeystorePath");
		String ksPassword = r.string(null, "signKeystorePassword");
		String ksAlias = r.string(null, "signKeystoreAlias");
		boolean signMetadata = r.bool(false, "signMetadata");

		String requestStore = r.string("default", "requestStore").toLowerCase();
		boolean validStore = false;
		for (String s: REQUEST_STORES) {
			if (s.equals(requestStore)) validStore = true;
		}
		if (!validStore) throw r.error("invalid value [" + requestStore + "] for setting [requestStore], valid values are [default, cache, redis]");

		// signing needs a keystore
		if (signRequests || logoutResponseSigned || signMetadata) {
			String reason = signRequests ? "signRequests" : logoutResponseSigned ? "logoutResponseSigned" : "signMetadata";
			if (Util.isEmpty(ksPath)) throw r.error("the setting [signKeystorePath] is required when [" + reason + "] is true");
			if (ksPassword == null) throw r.error("the setting [signKeystorePassword] is required when [" + reason + "] is true");
			if (Util.isEmpty(ksAlias)) throw r.error("the setting [signKeystoreAlias] is required when [" + reason + "] is true");
		}
		if (!Util.isEmpty(ksPath)) {
			try {
				ksPath = CFMLEngineFactory.getInstance().getResourceUtil().toResourceExisting(pc, ksPath).getAbsolutePath();
			}
			catch (PageException e) {
				throw r.error("the keystore defined with [signKeystorePath] does not exist [" + ksPath + "]");
			}
		}

		return new SPConfig(name, description, idpInitiatedSSO, entityId, acsUrl, acsBinding, sloUrl, sloBinding, signRequests, wantAssertionsSigned, logoutResponseSigned, ksPath, ksPassword, ksAlias,
				requestStore, signMetadata);
	}

	public String getName() {
		return name;
	}

	public String getDescription() {
		return description;
	}

	public boolean isIdpInitiatedSSO() {
		return idpInitiatedSSO;
	}

	public String getEntityId() {
		return entityId;
	}

	public String getAcsUrl() {
		return acsUrl;
	}

	public Binding getAcsBinding() {
		return acsBinding;
	}

	public String getSloUrl() {
		return sloUrl;
	}

	public Binding getSloBinding() {
		return sloBinding;
	}

	public boolean isSignRequests() {
		return signRequests;
	}

	public boolean isWantAssertionsSigned() {
		return wantAssertionsSigned;
	}

	public boolean isLogoutResponseSigned() {
		return logoutResponseSigned;
	}

	public String getSignKeystorePath() {
		return signKeystorePath;
	}

	public String getSignKeystorePassword() {
		return signKeystorePassword;
	}

	public String getSignKeystoreAlias() {
		return signKeystoreAlias;
	}

	public String getRequestStore() {
		return requestStore;
	}

	public boolean isSignMetadata() {
		return signMetadata;
	}

	/** true if a keystore is configured (signing, decryption of encrypted assertions) */
	public boolean hasKeystore() {
		return !Util.isEmpty(signKeystorePath);
	}
}
