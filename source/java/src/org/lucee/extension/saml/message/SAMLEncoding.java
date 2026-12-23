package org.lucee.extension.saml.message;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * Encodings of the SAML HTTP bindings: HTTP-Redirect uses raw DEFLATE + base64 + URL encoding,
 * HTTP-POST plain base64.
 */
public final class SAMLEncoding {

	private SAMLEncoding() {}

	public static String deflateBase64(String xml) {
		Deflater deflater = new Deflater(Deflater.DEFLATED, true); // nowrap = raw DEFLATE
		try {
			deflater.setInput(xml.getBytes(StandardCharsets.UTF_8));
			deflater.finish();
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			byte[] buffer = new byte[4096];
			while (!deflater.finished()) {
				out.write(buffer, 0, deflater.deflate(buffer));
			}
			return Base64.getEncoder().encodeToString(out.toByteArray());
		}
		finally {
			deflater.end();
		}
	}

	/**
	 * A '+' in base64 that was not URL encoded (%2B) arrives as a space after URL decoding. The MIME decoder
	 * would skip the space and return corrupt data. A space is never valid base64, so restore it. Line breaks
	 * (some IdPs wrap base64 at 64 or 76 characters) are removed; any other character that is not base64 is
	 * rejected (IllegalArgumentException) instead of being skipped like the MIME decoder does.
	 */
	private static byte[] decode(String value) {
		return Base64.getDecoder().decode(value.replace(' ', '+').replaceAll("[\\r\\n\\t]", ""));
	}

	public static String inflateBase64(String value) throws Exception {
		byte[] data = decode(value);
		Inflater inflater = new Inflater(true);
		try {
			inflater.setInput(data);
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			byte[] buffer = new byte[4096];
			while (!inflater.finished()) {
				int n = inflater.inflate(buffer);
				if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) break;
				out.write(buffer, 0, n);
				if (out.size() > 1024 * 1024) throw new IllegalStateException("SAML message too large");
			}
			return new String(out.toByteArray(), StandardCharsets.UTF_8);
		}
		finally {
			inflater.end();
		}
	}

	public static String base64(String xml) {
		return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
	}

	public static String decodeBase64(String value) {
		return new String(decode(value), StandardCharsets.UTF_8);
	}

	public static String urlEncode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

	public static String htmlEncode(String value) {
		StringBuilder sb = new StringBuilder(value.length() + 16);
		for (char c: value.toCharArray()) {
			switch (c) {
			case '<':
				sb.append("&lt;");
				break;
			case '>':
				sb.append("&gt;");
				break;
			case '&':
				sb.append("&amp;");
				break;
			case '"':
				sb.append("&quot;");
				break;
			case '\'':
				sb.append("&#39;");
				break;
			default:
				sb.append(c);
			}
		}
		return sb.toString();
	}
}
