package org.lucee.extension.saml.util;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;

import lucee.commons.io.res.Resource;
import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;

public final class CertUtil {

	private CertUtil() {}

	/**
	 * Converts a certificate definition to a X509Certificate. The value can be
	 * <ul>
	 * <li>a PEM string (-----BEGIN CERTIFICATE----- ...)</li>
	 * <li>the base64 encoded DER certificate (as found in SAML metadata X509Certificate elements)</li>
	 * <li>a path to a .pem/.cer/.crt file (PEM or DER)</li>
	 * </ul>
	 *
	 * @return the certificate or null if value is empty
	 */
	public static X509Certificate toCertificate(PageContext pc, String value, String context, String key) throws PageException {
		if (Util.isEmpty(value, true)) return null;
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		value = value.trim();

		try {
			byte[] der;
			if (value.startsWith("-----BEGIN")) {
				der = pemToDer(value);
			}
			else if (looksLikeBase64(value)) {
				der = Base64.getMimeDecoder().decode(value);
			}
			else {
				Resource res;
				try {
					res = engine.getResourceUtil().toResourceExisting(pc, value);
				}
				catch (PageException pe) {
					throw engine.getExceptionUtil().createApplicationException(
							context + ": the setting [" + key + "] is neither a PEM/base64 encoded certificate nor a path to an existing certificate file [" + value + "]");
				}
				byte[] raw;
				try (InputStream is = res.getInputStream()) {
					raw = is.readAllBytes();
				}
				String str = new String(raw, "US-ASCII").trim();
				der = str.startsWith("-----BEGIN") ? pemToDer(str) : raw;
			}
			CertificateFactory cf = CertificateFactory.getInstance("X.509");
			return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
		}
		catch (PageException pe) {
			throw pe;
		}
		catch (Exception e) {
			throw engine.getExceptionUtil().createApplicationException(context + ": the setting [" + key + "] does not contain a valid X.509 certificate: " + e.getMessage());
		}
	}

	private static byte[] pemToDer(String pem) {
		StringBuilder sb = new StringBuilder();
		for (String line: pem.split("\\r?\\n")) {
			line = line.trim();
			if (line.startsWith("-----")) continue;
			sb.append(line);
		}
		return Base64.getMimeDecoder().decode(sb.toString());
	}

	private static boolean looksLikeBase64(String str) {
		// a DER certificate is always longer than this, so we do not mistake short paths for base64
		if (str.length() < 64) return false;
		for (int i = 0; i < str.length(); i++) {
			char c = str.charAt(i);
			if (!(Character.isLetterOrDigit(c) || c == '+' || c == '/' || c == '=' || Character.isWhitespace(c))) return false;
		}
		return true;
	}

	/**
	 * @return the certificate as base64 encoded DER, as used in SAML metadata
	 */
	public static String toBase64(X509Certificate cert) throws Exception {
		return Base64.getEncoder().encodeToString(cert.getEncoded());
	}
}
