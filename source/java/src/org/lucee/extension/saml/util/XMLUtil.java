package org.lucee.extension.saml.util;

import java.io.StringWriter;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import org.w3c.dom.Document;

public final class XMLUtil {

	private static final SecureRandom RANDOM = new SecureRandom();
	private static final char[] HEX = "0123456789abcdef".toCharArray();

	private XMLUtil() {}

	/**
	 * namespace aware DocumentBuilderFactory hardened against XXE (DOCTYPEs are not allowed in SAML
	 * messages)
	 */
	public static DocumentBuilderFactory newDocumentBuilderFactory() throws Exception {
		DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
		dbf.setNamespaceAware(true);
		dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
		dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
		dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
		dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
		dbf.setXIncludeAware(false);
		dbf.setExpandEntityReferences(false);
		return dbf;
	}

	public static Document newDocument() throws Exception {
		return newDocumentBuilderFactory().newDocumentBuilder().newDocument();
	}
	//

	public static String toString(Document doc, boolean xmlDeclaration, boolean indent) throws Exception {
		TransformerFactory tf = TransformerFactory.newInstance();
		tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
		Transformer t = tf.newTransformer();
		t.setOutputProperty(OutputKeys.ENCODING, "UTF-8");
		t.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, xmlDeclaration ? "no" : "yes");
		t.setOutputProperty(OutputKeys.INDENT, indent ? "yes" : "no");
		if (indent) t.setOutputProperty("{http://xml.apache.org/xslt}indent-amount", "2");
		StringWriter sw = new StringWriter();
		t.transform(new DOMSource(doc), new StreamResult(sw));
		return sw.toString();
	}

	/**
	 * SAML IDs must be xs:ID (NCName), so they cannot start with a digit; 160 bits of randomness as
	 * recommended by the SAML spec.
	 */
	public static String newID() {
		byte[] bytes = new byte[20];
		RANDOM.nextBytes(bytes);
		char[] chars = new char[bytes.length * 2];
		for (int i = 0; i < bytes.length; i++) {
			chars[i * 2] = HEX[(bytes[i] >> 4) & 0xF];
			chars[i * 2 + 1] = HEX[bytes[i] & 0xF];
		}
		return "_" + new String(chars);
	}

	/**
	 * xs:dateTime in UTC, e.g. 2026-11-26T10:15:30Z
	 */
	public static String now() {
		return Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
	}
}
