package org.lucee.extension.saml.util;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;

import org.lucee.extension.saml.config.SPConfig;

import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.exp.PageException;

/**
 * Loads the SP signing key (signKeystorePath / signKeystorePassword / signKeystoreAlias). PKCS12 and
 * JKS are detected automatically. Loaded keys are cached until the keystore file changes; the cache
 * key includes a hash of the password, so a configuration with a wrong password never gets a key that
 * another configuration loaded.
 */
public final class KeystoreUtil {

	public static final class SigningKey {
		public final PrivateKey privateKey;
		public final X509Certificate certificate;

		SigningKey(PrivateKey privateKey, X509Certificate certificate) {
			this.privateKey = privateKey;
			this.certificate = certificate;
		}
	}

	private static final ConcurrentHashMap<String, Object[]> CACHE = new ConcurrentHashMap<>();

	private KeystoreUtil() {}

	public static SigningKey getSigningKey(SPConfig sp) throws PageException {
		String ctx = "SAML SP configuration [" + sp.getName() + "]";
		if (sp.getSignKeystorePath() == null || sp.getSignKeystoreAlias() == null) {
			throw CFMLEngineFactory.getInstance().getExceptionUtil()
					.createApplicationException(ctx + ": signing requires the settings [signKeystorePath], [signKeystorePassword] and [signKeystoreAlias]");
		}
		File file = new File(sp.getSignKeystorePath());
		String key = file.getAbsolutePath() + "|" + sp.getSignKeystoreAlias() + "|" + file.lastModified() + "|" + passwordHash(sp.getSignKeystorePassword());
		Object[] cached = CACHE.get(key);
		if (cached != null) return (SigningKey) cached[0];

		try {
			char[] pw = sp.getSignKeystorePassword() == null ? new char[0] : sp.getSignKeystorePassword().toCharArray();
			KeyStore ks = KeyStore.getInstance(file, pw);
			java.security.Key k = ks.getKey(sp.getSignKeystoreAlias(), pw);
			if (!(k instanceof PrivateKey)) throw new IllegalStateException("there is no private key with the alias [" + sp.getSignKeystoreAlias() + "] in the keystore");
			X509Certificate cert = (X509Certificate) ks.getCertificate(sp.getSignKeystoreAlias());
			SigningKey sk = new SigningKey((PrivateKey) k, cert);
			CACHE.put(key, new Object[] { sk });
			return sk;
		}
		catch (Exception e) {
			throw CFMLEngineFactory.getInstance().getExceptionUtil()
					.createApplicationException(ctx + ": cannot load the signing key from the keystore [" + file + "]: " + e.getMessage());
		}
	}

	private static String passwordHash(String password) {
		try {
			byte[] h = MessageDigest.getInstance("SHA-256").digest((password == null ? "" : password).getBytes(StandardCharsets.UTF_8));
			return Base64.getEncoder().encodeToString(h);
		}
		catch (Exception e) {
			throw new IllegalStateException(e);
		}
	}
}
