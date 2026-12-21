package org.lucee.extension.saml.config;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import lucee.commons.io.res.Resource;
import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.type.Struct;

/**
 * Server level SAML configurations, maintained in the Lucee Administrator (Security > IDP
 * Configuration / SP Configuration) and stored in {lucee-config-dir}/saml/saml-config.json:
 *
 * <pre>
 * { "idp": [ {...} ], "sp": [ {...} ] }
 * </pre>
 *
 * The entries use the same keys as this.security.samlsettings in the Application.cfc.
 */
public final class ServerConfigStore {

	public static final String FILE = "saml/saml-config.json";

	private static final Object LOCK = new Object();
	private static String cachedPath;
	private static long cachedModified = -1;
	private static long cachedLength = -1;
	private static Struct cached;

	private ServerConfigStore() {}

	public static Resource getFile(PageContext pc) {
		return pc.getConfig().getConfigDir().getRealResource(FILE);
	}

	/**
	 * @return the stored configurations or null if nothing is stored. The result is cached until the
	 *         file changes, do not modify it.
	 */
	public static Struct read(PageContext pc) throws PageException {
		Resource file = getFile(pc);
		if (!file.isFile()) return null;

		String path = file.getAbsolutePath();
		long modified = file.lastModified();
		long length = file.length();
		synchronized (LOCK) {
			if (cached != null && path.equals(cachedPath) && modified == cachedModified && length == cachedLength) return cached;
		}

		CFMLEngine engine = CFMLEngineFactory.getInstance();
		Struct sct;
		try (InputStream is = file.getInputStream()) {
			String json = new String(is.readAllBytes(), StandardCharsets.UTF_8);
			if (json.trim().isEmpty()) return null;
			BIF bif = engine.getClassUtil().loadBIF(pc, "lucee.runtime.functions.conversion.DeserializeJSON");
			Object o = bif.invoke(pc, new Object[] { json });
			if (!engine.getDecisionUtil().isStruct(o)) throw engine.getExceptionUtil().createApplicationException("invalid SAML configuration file [" + path + "], expected a JSON object");
			sct = engine.getCastUtil().toStruct(o);
		}
		catch (PageException pe) {
			throw pe;
		}
		catch (Exception e) {
			throw engine.getExceptionUtil().createApplicationException("cannot read the SAML configuration file [" + path + "]: " + e.getMessage());
		}

		synchronized (LOCK) {
			cachedPath = path;
			cachedModified = modified;
			cachedLength = length;
			cached = sct;
		}
		return sct;
	}
}
