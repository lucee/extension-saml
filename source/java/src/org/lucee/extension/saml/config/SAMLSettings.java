package org.lucee.extension.saml.config;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;
import lucee.runtime.ext.function.BIF;
import lucee.runtime.listener.ApplicationContext;
import lucee.runtime.type.Array;
import lucee.runtime.type.Struct;

/**
 * All IdP and SP configurations available for the current request.
 *
 * Configurations are read from the Application.cfc:
 *
 * <pre>
 * this.security.samlsettings = {
 *     idp: [ { name: "myidp", entityID: "...", ssoURL: "...", ... } ],
 *     sp:  [ { name: "mysp",  entityId: "...", acsURL: "...", ... } ]
 * };
 * </pre>
 *
 * As alternative (e.g. for &lt;cfapplication&gt;) the settings can also be defined as
 * this.samlsettings.
 */
public final class SAMLSettings {

	private final Map<String, IdPConfig> idps;
	private final Map<String, SPConfig> sps;

	private SAMLSettings(Map<String, IdPConfig> idps, Map<String, SPConfig> sps) {
		this.idps = Collections.unmodifiableMap(idps);
		this.sps = Collections.unmodifiableMap(sps);
	}

	/**
	 * Server level configurations (Lucee Administrator) are loaded first, configurations from the
	 * Application.cfc replace server level configurations with the same name.
	 */
	public static SAMLSettings load(PageContext pc) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();

		Map<String, IdPConfig> idps = new LinkedHashMap<>();
		Map<String, SPConfig> sps = new LinkedHashMap<>();

		Struct server = ServerConfigStore.read(pc);
		if (server != null) addAll(pc, engine, server, idps, sps, "Lucee Administrator");

		Map<String, IdPConfig> appIdps = new LinkedHashMap<>();
		Map<String, SPConfig> appSps = new LinkedHashMap<>();
		Struct app = findSAMLSettings(pc, engine);
		if (app != null) addAll(pc, engine, app, appIdps, appSps, "Application");
		idps.putAll(appIdps);
		sps.putAll(appSps);

		return new SAMLSettings(idps, sps);
	}

	private static void addAll(PageContext pc, CFMLEngine engine, Struct samlSettings, Map<String, IdPConfig> idps, Map<String, SPConfig> sps, String source) throws PageException {
		// IdP
		int i = 0;
		for (Struct sct: toStructList(engine, samlSettings.get("idp", null), "idp")) {
			i++;
			IdPConfig idp = IdPConfig.fromStruct(pc, sct, "SAML IdP configuration at position [" + i + "] (" + source + ")");
			String key = idp.getName().toLowerCase(Locale.ROOT);
			if (idps.containsKey(key))
				throw engine.getExceptionUtil().createApplicationException("there are multiple SAML IdP configurations with the name [" + idp.getName() + "] (" + source + ")");
			idps.put(key, idp);
		}

		// SP
		i = 0;
		for (Struct sct: toStructList(engine, samlSettings.get("sp", null), "sp")) {
			i++;
			SPConfig sp = SPConfig.fromStruct(pc, sct, "SAML SP configuration at position [" + i + "] (" + source + ")", true);
			String key = sp.getName().toLowerCase(Locale.ROOT);
			if (sps.containsKey(key))
				throw engine.getExceptionUtil().createApplicationException("there are multiple SAML SP configurations with the name [" + sp.getName() + "] (" + source + ")");
			sps.put(key, sp);
		}
	}

	public IdPConfig getIdP(String name) throws PageException {
		IdPConfig idp = Util.isEmpty(name, true) ? null : idps.get(name.trim().toLowerCase(Locale.ROOT));
		if (idp == null) throw notFound("IdP", name, idps.keySet());
		return idp;
	}

	public SPConfig getSP(String name) throws PageException {
		SPConfig sp = Util.isEmpty(name, true) ? null : sps.get(name.trim().toLowerCase(Locale.ROOT));
		if (sp == null) throw notFound("SP", name, sps.keySet());
		return sp;
	}
	//

	public Map<String, IdPConfig> getIdPs() {
		return idps;
	}

	public Map<String, SPConfig> getSPs() {
		return sps;
	}

	private static PageException notFound(String type, String name, java.util.Set<String> names) {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (names.isEmpty()) {
			return engine.getExceptionUtil().createApplicationException("there is no SAML " + type + " configuration [" + name + "], no " + type
					+ " configurations are defined. Define them in the Lucee Administrator (Security > " + type + " Configuration) or in the Application.cfc with this.security.samlsettings."
					+ type.toLowerCase(Locale.ROOT) + " = [{name:\"...\", ...}]");
		}
		return engine.getExceptionUtil().createApplicationException("there is no SAML " + type + " configuration [" + name + "], available configurations are " + names);
	}

	// ----------------------------------------------------------------------------------------------

	/**
	 * Lucee's getApplicationSettings() replaces the key [security] with its own struct, so for a
	 * Application.cfc we read the settings directly from the component's this scope.
	 */
	private static Struct findSAMLSettings(PageContext pc, CFMLEngine engine) throws PageException {
		ApplicationContext ac = pc.getApplicationContext();
		if (ac == null) return null;

		// Application.cfc
		Struct cfc = getApplicationComponent(ac);
		if (cfc != null) {
			Struct sct = samlSettingsFrom(engine, cfc);
			if (sct != null) return sct;
		}

		// <cfapplication> or fallback
		try {
			BIF bif = engine.getClassUtil().loadBIF(pc, "lucee.runtime.functions.system.GetApplicationSettings");
			Struct settings = (Struct) bif.invoke(pc, new Object[] { Boolean.TRUE });
			return samlSettingsFrom(engine, settings);
		}
		catch (PageException pe) {
			throw pe;
		}
		catch (Exception e) {
			throw engine.getCastUtil().toPageException(e);
		}
	}

	private static Struct samlSettingsFrom(CFMLEngine engine, Struct scope) throws PageException {
		Object security = scope.get("security", null);
		if (security instanceof Struct) {
			Object o = ((Struct) security).get("samlsettings", null);
			if (o != null) return toSettingsStruct(engine, o);
		}
		Object o = scope.get("samlsettings", null);
		if (o != null) return toSettingsStruct(engine, o);
		return null;
	}

	private static Struct toSettingsStruct(CFMLEngine engine, Object o) throws PageException {
		if (!engine.getDecisionUtil().isStruct(o)) throw engine.getExceptionUtil().createApplicationException("the setting [samlsettings] must be a struct with the keys [idp] and [sp]");
		return engine.getCastUtil().toStruct(o);
	}

	/**
	 * ModernApplicationContext.getComponent() is not part of the loader API, so we use reflection.
	 */
	private static Struct getApplicationComponent(ApplicationContext ac) {
		try {
			Method m = ac.getClass().getMethod("getComponent");
			Object o = m.invoke(ac);
			if (o instanceof Struct) return (Struct) o;
		}
		catch (Exception e) {
			// not a ModernApplicationContext (e.g. <cfapplication>)
		}
		return null;
	}

	/**
	 * accepts an array of structs or a single struct
	 */
	private static List<Struct> toStructList(CFMLEngine engine, Object value, String key) throws PageException {
		List<Struct> list = new ArrayList<>();
		if (value == null) return list;
		if (engine.getDecisionUtil().isStruct(value) && !engine.getDecisionUtil().isArray(value)) {
			list.add(engine.getCastUtil().toStruct(value));
			return list;
		}
		if (!engine.getDecisionUtil().isArray(value)) throw engine.getExceptionUtil()
				.createApplicationException("the setting [samlsettings." + key + "] must be an array of structs, but got [" + engine.getCastUtil().toTypeName(value) + "]");

		Array arr = engine.getCastUtil().toArray(value);
		for (int i = 1; i <= arr.size(); i++) {
			Object item = arr.get(i, null);
			if (!engine.getDecisionUtil().isStruct(item)) throw engine.getExceptionUtil()
					.createApplicationException("the setting [samlsettings." + key + "] must be an array of structs, the element at position [" + i + "] is not a struct");
			list.add(engine.getCastUtil().toStruct(item));
		}
		return list;
	}
}
