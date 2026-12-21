package org.lucee.extension.saml.message;

import java.io.StringReader;

import javax.xml.parsers.DocumentBuilder;

import org.lucee.extension.saml.SAMLConstants;
import org.lucee.extension.saml.config.Binding;
import org.lucee.extension.saml.util.XMLUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.ErrorHandler;
import org.xml.sax.InputSource;
import org.xml.sax.SAXParseException;

import lucee.loader.engine.CFMLEngine;
import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;

/**
 * Reads a SAML message (parameter SAMLResponse or SAMLRequest) from the current request, without
 * validating it. Used to find out which kind of message arrived (IsSAMLLogoutResponse, ...) and as
 * first step of the processing functions; trust decisions (signature, issuer, destination,
 * InResponseTo, ...) belong to the processing functions.
 *
 * Bindings (SAML bindings 3.4 / 3.5): a form field is an HTTP-POST message (base64), a URL parameter
 * an HTTP-Redirect message (DEFLATE + base64).
 *
 * Every problem (no message, ambiguous message, SAMLRequest and SAMLResponse at the same time, too
 * large, not decodable, not well-formed XML, DOCTYPE) is rejected: {@link #readRoot} returns null,
 * {@link #read} throws an IllegalArgumentException whose message never contains the payload. Nothing
 * is logged and nothing in the request, session or request store is changed.
 */
public final class IncomingMessage {

	public static final String PARAM_RESPONSE = "SAMLResponse";
	public static final String PARAM_REQUEST = "SAMLRequest";

	/** largest decoded message accepted (the HTTP-Redirect inflater has the same limit) */
	public static final int MAX_MESSAGE_BYTES = 1024 * 1024;
	/** largest encoded parameter accepted: base64 of MAX_MESSAGE_BYTES plus room for line breaks */
	public static final int MAX_ENCODED_LENGTH = MAX_MESSAGE_BYTES / 3 * 4 + 64 * 1024;

	private static final ErrorHandler SILENT = new ErrorHandler() {
		@Override
		public void warning(SAXParseException e) {}

		@Override
		public void error(SAXParseException e) throws SAXParseException {
			throw e;
		}

		@Override
		public void fatalError(SAXParseException e) throws SAXParseException {
			throw e;
		}
	};

	/**
	 * a decoded, well-formed SAML message (not validated)
	 */
	public static final class Message {
		/** POST (form field) or REDIRECT (URL parameter) */
		public final Binding binding;
		/** the parameter value as received (URL decoded by the servlet container, still base64) */
		public final String encoded;
		/** the decoded XML as received (signatures are verified on the parsed document) */
		public final String xml;
		public final Document document;

		private Message(Binding binding, String encoded, String xml, Document document) {
			this.binding = binding;
			this.encoded = encoded;
			this.xml = xml;
			this.document = document;
		}
	}

	private IncomingMessage() {}

	/**
	 * @return true if the request contains exactly one SAML message in [param] whose root element is
	 *         the SAML protocol element [localName]
	 */
	public static boolean isProtocolMessage(PageContext pc, String param, String localName) {
		Element root = readRoot(pc, param);
		return root != null && SAMLConstants.NS_PROTOCOL.equals(root.getNamespaceURI()) && localName.equals(root.getLocalName());
	}

	/**
	 * @return the root element of the message in [param], or null (see class description)
	 */
	public static Element readRoot(PageContext pc, String param) {
		try {
			return read(pc, param).document.getDocumentElement();
		}
		catch (Exception | StackOverflowError e) {
			return null;
		}
	}

	/**
	 * reads and parses the message in [param]
	 *
	 * @throws IllegalArgumentException if there is no usable message, with a reason that never
	 *             contains the message itself
	 */
	public static Message read(PageContext pc, String param) {
		String fromForm, fromUrl;
		boolean otherPresent;
		try {
			fromForm = singleValue(pc.formScope().get(param, null), param);
			fromUrl = singleValue(pc.urlScope().get(param, null), param);
			otherPresent = isPresent(pc, PARAM_RESPONSE.equals(param) ? PARAM_REQUEST : PARAM_RESPONSE);
		}
		catch (IllegalArgumentException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IllegalArgumentException("the parameter [" + param + "] cannot be read");
		}
		if (fromForm != null && fromUrl != null) throw new IllegalArgumentException("the parameter [" + param + "] was sent as form field and as URL parameter");
		if (fromForm == null && fromUrl == null) throw new IllegalArgumentException("there is no [" + param + "] in the request");
		// a request and a response at the same time is ambiguous
		if (otherPresent) throw new IllegalArgumentException("the request contains [SAMLRequest] and [SAMLResponse], only one SAML message is allowed");

		Binding binding = fromForm != null ? Binding.POST : Binding.REDIRECT;
		String encoded = fromForm != null ? fromForm : fromUrl;
		String xml;
		try {
			if (binding == Binding.POST) xml = SAMLEncoding.decodeBase64(encoded);
			else xml = SAMLEncoding.inflateBase64(encoded); // inflater stops at 1 MB
		}
		catch (Exception e) {
			throw new IllegalArgumentException(
					"the parameter [" + param + "] is not valid " + (binding == Binding.POST ? "base64" : "base64/DEFLATE") + " data or larger than " + MAX_MESSAGE_BYTES + " bytes");
		}
		if (xml.isEmpty()) throw new IllegalArgumentException("the parameter [" + param + "] is empty after decoding");
		if (xml.length() > MAX_MESSAGE_BYTES) throw new IllegalArgumentException("the SAML message is larger than " + MAX_MESSAGE_BYTES + " bytes");

		try {
			DocumentBuilder db = XMLUtil.newDocumentBuilderFactory().newDocumentBuilder(); // no DOCTYPE: no XXE, no entity expansion
			db.setErrorHandler(SILENT); // the default handler prints parse errors to stderr
			return new Message(binding, encoded, xml, db.parse(new InputSource(new StringReader(xml))));
		}
		catch (Exception | StackOverflowError e) {
			throw new IllegalArgumentException("the SAML message is not well-formed XML or contains a DOCTYPE");
		}
	}

	/**
	 * @return true if [param] has a non-empty value (of any kind) in the form or URL scope
	 */
	private static boolean isPresent(PageContext pc, String param) {
		return present(pc.formScope().get(param, null)) || present(pc.urlScope().get(param, null));
	}

	private static boolean present(Object o) {
		if (o == null) return false;
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (!engine.getDecisionUtil().isSimpleValue(o)) return true;
		return !engine.getCastUtil().toString(o, "").trim().isEmpty();
	}

	/**
	 * @return the value, null if missing or empty
	 * @throws IllegalArgumentException if the parameter was sent more than once (Lucee joins duplicate
	 *             fields with a comma or returns an array; base64 has no comma) or is too long
	 */
	private static String singleValue(Object o, String param) throws Exception {
		if (o == null) return null;
		CFMLEngine engine = CFMLEngineFactory.getInstance();
		if (!engine.getDecisionUtil().isSimpleValue(o)) throw new IllegalArgumentException("the parameter [" + param + "] was sent more than once");
		String s = engine.getCastUtil().toString(o);
		if (s.trim().isEmpty()) return null;
		if (s.indexOf(',') != -1) throw new IllegalArgumentException("the parameter [" + param + "] was sent more than once");
		if (s.length() > MAX_ENCODED_LENGTH) throw new IllegalArgumentException("the SAML message is larger than " + MAX_MESSAGE_BYTES + " bytes");
		return s;
	}
}
