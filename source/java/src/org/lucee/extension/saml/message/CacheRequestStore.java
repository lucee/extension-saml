package org.lucee.extension.saml.message;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;

import org.lucee.extension.saml.config.SPConfig;

import lucee.commons.io.cache.Cache;
import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.loader.util.Util;
import lucee.runtime.PageContext;
import lucee.runtime.cache.CacheConnection;
import lucee.runtime.config.Config;
import lucee.runtime.exp.PageException;
import lucee.runtime.listener.ApplicationContext;

/**
 * Request store kept in a Lucee cache, so every node of a cluster sees the requests the others sent
 * (SP setting [requestStore]):
 * <ul>
 * <li>"cache": the default object cache of the application (this.cache.object), otherwise the
 * default object cache of the server</li>
 * <li>"redis": the cache the application stores its sessions in (this.sessionStorage), normally a
 * Redis cache shared by the cluster</li>
 * </ul>
 *
 * Values are plain strings, so any cache (also one that serializes its values) can hold them. Keys
 * are hashed: the InResponseTo of an incoming message is chosen by the sender.
 *
 * Using up a request relies on {@link Cache#remove(String)} reporting whether this call removed the
 * entry (true for the Redis and RAM caches): of several nodes that receive the same answer only the
 * one whose remove succeeds accepts it. Received message IDs are remembered with a check followed by
 * a put; the memory store of this node is checked as well, so a replay to the same node is always
 * caught, a replay to another node within the same few milliseconds is not.
 */
public final class CacheRequestStore implements RequestStore.Store {

	private static final String PREFIX_REQUEST = "lucee-saml:request:";
	private static final String PREFIX_RECEIVED = "lucee-saml:received:";

	private final Cache cache;
	private final String cacheName;

	private CacheRequestStore(Cache cache, String cacheName) {
		this.cache = cache;
		this.cacheName = cacheName;
	}

	/**
	 * the cache selected by the [requestStore] setting of the SP, resolved for the current request
	 */
	static CacheRequestStore resolve(SPConfig sp) throws PageException {
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		PageContext pc = engine.getThreadPageContext();
		if (pc == null) throw error(engine, sp, "there is no current request to read the cache settings from");
		ApplicationContext ac = pc.getApplicationContext();
		Config config = pc.getConfig();

		String type = sp.getRequestStore();
		String name;
		CacheConnection cc;
		if ("redis".equals(type)) {
			name = ac == null ? null : ac.getSessionstorage();
			if (Util.isEmpty(name, true) || "memory".equalsIgnoreCase(name) || "cookie".equalsIgnoreCase(name)) {
				throw error(engine, sp, "[redis] uses the cache the sessions are stored in, but the session storage of this application is [" + (name == null ? "" : name)
						+ "]. Set this.sessionStorage to the name of a Redis cache connection");
			}
			cc = findConnection(ac, config, name.trim());
			if (cc == null) throw error(engine, sp, "[redis] uses the cache the sessions are stored in, but the session storage [" + name + "] is not a cache connection");
		}
		else if ("cache".equals(type)) {
			name = ac == null ? null : ac.getDefaultCacheName(Config.CACHE_TYPE_OBJECT);
			if (!Util.isEmpty(name, true)) {
				cc = findConnection(ac, config, name.trim());
				if (cc == null) throw error(engine, sp, "the default object cache of the application [" + name + "] does not exist");
			}
			else {
				cc = config.getCacheDefaultConnection(Config.CACHE_TYPE_OBJECT);
				if (cc == null) throw error(engine, sp, "[cache] needs a default object cache: define this.cache.object in the application or a default object cache in the Lucee Administrator");
				name = cc.getName();
			}
		}
		else {
			throw error(engine, sp, "unknown request store [" + type + "]");
		}
		try {
			return new CacheRequestStore(cc.getInstance(config), name);
		}
		catch (IOException e) {
			throw error(engine, sp, "the cache [" + name + "] cannot be opened: " + e.getMessage());
		}
	}

	private static CacheConnection findConnection(ApplicationContext ac, Config config, String name) {
		CacheConnection cc = ac == null ? null : ac.getCacheConnection(name, null);
		if (cc == null) cc = ac == null ? null : ac.getCacheConnection(name.toLowerCase(), null);
		if (cc != null) return cc;
		Map<String, CacheConnection> all = config.getCacheConnections();
		if (all == null) return null;
		cc = all.get(name);
		if (cc != null) return cc;
		for (Map.Entry<String, CacheConnection> e: all.entrySet()) {
			if (e.getKey().equalsIgnoreCase(name)) return e.getValue();
		}
		return null;
	}

	private static PageException error(CFMLEngine engine, SPConfig sp, String msg) {
		return engine.getExceptionUtil().createApplicationException("SAML request store of the SP [" + sp.getName() + "]: " + msg);
	}

	@Override
	public void put(String type, String requestId, String idp, String sp, long lifetimeSeconds, String relayState, String subject) throws PageException {
		long expires = System.currentTimeMillis() + lifetimeSeconds * 1000L;
		String value = String.join("\n", enc(type), enc(idp), enc(sp), Long.toString(expires), enc(relayState), enc(subject));
		try {
			cache.put(PREFIX_REQUEST + hash(requestId), value, null, lifetimeSeconds * 1000L);
		}
		catch (IOException e) {
			throw ioError(e);
		}
	}

	@Override
	public RequestStore.Entry consume(String requestId, String type, String idp, String sp) throws PageException {
		if (requestId == null) return null;
		String key = PREFIX_REQUEST + hash(requestId);
		try {
			Object value = cache.getValue(key, null);
			if (value == null) return null;
			RequestStore.Entry e = decode(value.toString());
			if (e == null || !e.matches(type, idp, sp)) return null;
			if (!cache.remove(key)) return null; // used concurrently, possibly on another node
			return e.expires < System.currentTimeMillis() ? null : e;
		}
		catch (IOException e) {
			throw ioError(e);
		}
	}

	@Override
	public boolean registerReceived(String type, String idp, String sp, String messageId, long lifetimeSeconds) throws PageException {
		// this node first: atomic, catches every replay to the same node
		if (!RequestStore.registerReceived(type, idp, sp, messageId, lifetimeSeconds)) return false;
		String key = PREFIX_RECEIVED + hash(type + "|" + idp.toLowerCase() + "|" + sp.toLowerCase() + "|" + messageId);
		try {
			if (cache.contains(key)) return false;
			cache.put(key, "1", null, lifetimeSeconds * 1000L);
			return true;
		}
		catch (IOException e) {
			throw ioError(e);
		}
	}

	private PageException ioError(IOException e) {
		return CFMLEngineFactory.getInstance().getExceptionUtil().createApplicationException("SAML request store: the cache [" + cacheName + "] failed: " + e.getMessage());
	}

	private static RequestStore.Entry decode(String value) {
		String[] parts = value.split("\n", -1);
		if (parts.length != 6) return null;
		try {
			return new RequestStore.Entry(dec(parts[0]), dec(parts[1]), dec(parts[2]), Long.parseLong(parts[3]), dec(parts[4]), dec(parts[5]));
		}
		catch (IllegalArgumentException e) {
			return null;
		}
	}

	private static String enc(String s) {
		return Base64.getEncoder().encodeToString((s == null ? "" : s).getBytes(StandardCharsets.UTF_8));
	}

	private static String dec(String s) {
		return new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8);
	}

	static String hash(String s) {
		try {
			byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
			StringBuilder sb = new StringBuilder(d.length * 2);
			for (byte b: d) {
				sb.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
			}
			return sb.toString();
		}
		catch (java.security.NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}
}
