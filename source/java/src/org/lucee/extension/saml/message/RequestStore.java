package org.lucee.extension.saml.message;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.lucee.extension.saml.config.SPConfig;

import lucee.runtime.exp.PageException;

/**
 * Remembers the requests sent by InitSAMLAuthRequest / InitSAMLLogoutRequest until the IdP answers,
 * so the answer can be checked (InResponseTo): it must belong to a request this server sent, of the
 * same type, for the same IdP/SP, within its lifetime, and can only be used once (replay
 * protection).
 *
 * It also remembers the IDs of validated messages the IdP sent on its own (LogoutRequest), so the
 * same message cannot be processed twice. These are kept apart from the sent requests: a forged
 * InResponseTo can never remove them.
 *
 * The number of pending requests is bounded ({@link #MAX_REQUESTS}): anybody can start a login, so
 * when the limit is reached the requests that expire first are dropped.
 *
 * The static methods are the "default" request store (memory of this server). On a cluster the
 * IdP's answer can reach another node than the one that sent the request, so the SP setting
 * [requestStore] can keep the requests in a Lucee cache all nodes share instead, see
 * {@link #of(SPConfig)} and {@link CacheRequestStore}.
 */
public final class RequestStore {

	public static final String TYPE_AUTHN = "authn";
	public static final String TYPE_LOGOUT = "logout";

	/** the operations every request store offers, see the static methods of {@link RequestStore} */
	public interface Store {
		void put(String type, String requestId, String idp, String sp, long lifetimeSeconds, String relayState, String subject) throws PageException;

		Entry consume(String requestId, String type, String idp, String sp) throws PageException;

		boolean registerReceived(String type, String idp, String sp, String messageId, long lifetimeSeconds) throws PageException;

		/** remembers an AuthnRequest */
		default void put(String requestId, String idp, String sp, long lifetimeSeconds) throws PageException {
			put(TYPE_AUTHN, requestId, idp, sp, lifetimeSeconds, null, null);
		}
	}

	/** the "default" store: memory of this server */
	public static final Store MEMORY = new Store() {
		@Override
		public void put(String type, String requestId, String idp, String sp, long lifetimeSeconds, String relayState, String subject) {
			RequestStore.put(type, requestId, idp, sp, lifetimeSeconds, relayState, subject);
		}

		@Override
		public Entry consume(String requestId, String type, String idp, String sp) {
			return RequestStore.consume(requestId, type, idp, sp);
		}

		@Override
		public boolean registerReceived(String type, String idp, String sp, String messageId, long lifetimeSeconds) {
			return RequestStore.registerReceived(type, idp, sp, messageId, lifetimeSeconds);
		}
	};

	/**
	 * the store selected by the SP setting [requestStore]: "default" keeps the requests in memory of
	 * this server, "cache" and "redis" in a Lucee cache ({@link CacheRequestStore#resolve})
	 */
	public static Store of(SPConfig sp) throws PageException {
		String type = sp.getRequestStore();
		if (type == null || type.isEmpty() || "default".equals(type)) return MEMORY;
		return CacheRequestStore.resolve(sp);
	}

	public static final class Entry {
		public final String type;
		public final String idp;
		public final String sp;
		public final long expires;
		/** RelayState sent with the request, "" if none: the trusted value to return with the answer */
		public final String relayState;
		/**
		 * logout requests: fingerprint of the session login the request logs out
		 * ({@link SessionStore#fingerprint}), "" if none. Only a successful answer to this request removes
		 * that login, and only while the session still holds the same login.
		 */
		public final String subject;

		Entry(String type, String idp, String sp, long expires, String relayState, String subject) {
			this.type = type;
			this.idp = idp;
			this.sp = sp;
			this.expires = expires;
			this.relayState = relayState == null ? "" : relayState;
			this.subject = subject == null ? "" : subject;
		}

		boolean matches(String type, String idp, String sp) {
			return this.type.equals(type) && this.idp.equalsIgnoreCase(idp) && this.sp.equalsIgnoreCase(sp);
		}
	}

	/** most pending requests kept in memory */
	public static final int MAX_REQUESTS = 100_000;

	private static final Map<String, Entry> REQUESTS = new ConcurrentHashMap<>();
	/** received message (type|idp|sp|ID) -&gt; expiry in ms */
	private static final Map<String, Long> RECEIVED = new ConcurrentHashMap<>();

	private RequestStore() {}

	/**
	 * remembers an AuthnRequest
	 */
	public static void put(String requestId, String idp, String sp, long lifetimeSeconds) {
		put(TYPE_AUTHN, requestId, idp, sp, lifetimeSeconds);
	}

	public static void put(String type, String requestId, String idp, String sp, long lifetimeSeconds) {
		put(type, requestId, idp, sp, lifetimeSeconds, null);
	}

	/**
	 * @param relayState RelayState sent with the request, returned (instead of the value in the answer)
	 *            when the answer is processed
	 */
	public static void put(String type, String requestId, String idp, String sp, long lifetimeSeconds, String relayState) {
		put(type, requestId, idp, sp, lifetimeSeconds, relayState, null);
	}

	/**
	 * @param subject logout requests: fingerprint of the session login the request logs out, see
	 *            {@link Entry#subject}
	 */
	public static void put(String type, String requestId, String idp, String sp, long lifetimeSeconds, String relayState, String subject) {
		removeExpired();
		if (REQUESTS.size() >= MAX_REQUESTS) evict(REQUESTS.size() - MAX_REQUESTS + 1);
		REQUESTS.put(requestId, new Entry(type, idp, sp, System.currentTimeMillis() + lifetimeSeconds * 1000L, relayState, subject));
	}

	/**
	 * removes and returns the request, null if unknown, already used or expired
	 */
	public static Entry consume(String requestId) {
		Entry e = REQUESTS.remove(requestId);
		if (e == null || e.expires < System.currentTimeMillis()) return null;
		return e;
	}

	/**
	 * Removes and returns the request if it is of the given type and IdP/SP; a request of another
	 * type or IdP/SP is left untouched. Atomic: of several concurrent calls for the same request,
	 * exactly one gets it.
	 *
	 * @return the request, null if unknown, of another type or IdP/SP, already used or expired
	 */
	public static Entry consume(String requestId, String type, String idp, String sp) {
		if (requestId == null) return null;
		Entry e = REQUESTS.get(requestId);
		if (e == null || !e.matches(type, idp, sp)) return null;
		if (!REQUESTS.remove(requestId, e)) return null; // used concurrently
		return e.expires < System.currentTimeMillis() ? null : e;
	}

	/**
	 * Remembers the ID of a received and validated message (replay protection). Atomic: of several
	 * concurrent calls with the same type, IdP, SP and ID exactly one returns true.
	 *
	 * @return true the first time, false if the message was already registered and has not expired
	 */
	public static boolean registerReceived(String type, String idp, String sp, String messageId, long lifetimeSeconds) {
		long now = System.currentTimeMillis();
		RECEIVED.values().removeIf(expires -> expires < now);
		String key = type + "|" + idp.toLowerCase() + "|" + sp.toLowerCase() + "|" + messageId;
		long expires = now + lifetimeSeconds * 1000L;
		boolean[] first = new boolean[1];
		RECEIVED.compute(key, (k, old) -> {
			if (old != null && old >= now) return old;
			first[0] = true;
			return expires;
		});
		return first[0];
	}

	/** drops the requests that expire first */
	private static void evict(int count) {
		List<Map.Entry<String, Entry>> all = new ArrayList<>(REQUESTS.entrySet());
		all.sort(Comparator.comparingLong(en -> en.getValue().expires));
		for (int i = 0; i < count && i < all.size(); i++) {
			REQUESTS.remove(all.get(i).getKey(), all.get(i).getValue());
		}
	}

	private static void removeExpired() {
		long now = System.currentTimeMillis();
		Iterator<Entry> it = REQUESTS.values().iterator();
		while (it.hasNext()) {
			if (it.next().expires < now) it.remove();
		}
	}
}
