package org.lucee.extension.saml.config;

import java.net.URI;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.exp.PageException;
import lucee.runtime.type.Struct;

/**
 * Typed, case insensitive access to a configuration struct, with error messages that name the
 * configuration the value belongs to.
 */
final class StructReader {

	private final Struct sct;
	private final String context;
	private final CFMLEngine engine;

	StructReader(Struct sct, String context) {
		this.sct = sct;
		this.context = context;
		this.engine = CFMLEngineFactory.getInstance();
	}

	String getContext() {
		return context;
	}

	/**
	 * returns the value for the first of the given keys that is defined (aliases), or null
	 */
	private Object raw(String... keys) {
		for (String key: keys) {
			Object o = sct.get(key, null);
			if (o != null) return o;
		}
		return null;
	}

	String string(String defaultValue, String... keys) throws PageException {
		Object o = raw(keys);
		if (o == null) return defaultValue;
		String str = engine.getCastUtil().toString(o).trim();
		return str.isEmpty() ? defaultValue : str;
	}

	String requiredString(String... keys) throws PageException {
		String str = string(null, keys);
		if (Util.isEmpty(str)) throw error("the setting [" + keys[0] + "] is required");
		return str;
	}

	boolean bool(boolean defaultValue, String... keys) throws PageException {
		Object o = raw(keys);
		if (o == null) return defaultValue;
		if (o instanceof String && Util.isEmpty((String) o, true)) return defaultValue;
		Boolean b = engine.getCastUtil().toBoolean(o, null);
		if (b == null) throw error("the setting [" + keys[0] + "] must be a boolean value, but got [" + o + "]");
		return b.booleanValue();
	}

	String url(String defaultValue, String... keys) throws PageException {
		String str = string(null, keys);
		if (str == null) return defaultValue;
		validateURL(str, keys[0]);
		return str;
	}

	String requiredURL(String... keys) throws PageException {
		String str = requiredString(keys);
		validateURL(str, keys[0]);
		return str;
	}

	Binding binding(Binding defaultValue, String... keys) throws PageException {
		String str = string(null, keys);
		if (str == null) return defaultValue;
		Binding b = Binding.parse(str);
		if (b == null) throw error("invalid value [" + str + "] for setting [" + keys[0] + "], valid values are [REDIRECT, POST]");
		return b;
	}

	private void validateURL(String str, String key) throws PageException {
		try {
			URI uri = new URI(str);
			String scheme = uri.getScheme();
			if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https")) || Util.isEmpty(uri.getHost())) {
				throw error("the setting [" + key + "] must be an absolute http(s) URL, but got [" + str + "]");
			}
		}
		catch (java.net.URISyntaxException e) {
			throw error("the setting [" + key + "] is not a valid URL [" + str + "]: " + e.getMessage());
		}
	}

	PageException error(String msg) {
		return engine.getExceptionUtil().createApplicationException(context + ": " + msg);
	}
}
