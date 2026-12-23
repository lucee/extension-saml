package org.lucee.extension.saml.util;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

import lucee.loader.engine.CFMLEngineFactory;
import lucee.runtime.PageContext;
import lucee.runtime.exp.PageException;

/**
 * Access to the HTTP response without compiling against the servlet API: Lucee 7 uses
 * jakarta.servlet, Lucee 6 javax.servlet, so PageContext.getHttpServletResponse() has a different
 * return type in each version. Calling it through a method handle keeps one bundle working on both.
 */
public final class ServletSupport {

	private ServletSupport() {}

	/**
	 * sends a 302 redirect and stops the request (like &lt;cflocation&gt;)
	 */
	public static PageException redirect(PageContext pc, String url) throws PageException {
		Response rsp = response(pc);
		rsp.call("setHeader", new Class[] { String.class, String.class }, "Cache-Control", "no-cache, no-store");
		rsp.call("setStatus", new Class[] { int.class }, 302);
		rsp.call("setHeader", new Class[] { String.class, String.class }, "Location", url);
		pc.clear();
		return CFMLEngineFactory.getInstance().getExceptionUtil().createAbort();
	}

	/**
	 * replaces the output with the given HTML and stops the request
	 */
	public static PageException writeHTML(PageContext pc, String html) throws PageException {
		Response rsp = response(pc);
		rsp.call("setHeader", new Class[] { String.class, String.class }, "Cache-Control", "no-cache, no-store");
		rsp.call("setContentType", new Class[] { String.class }, "text/html; charset=UTF-8");
		pc.clear();
		try {
			pc.forceWrite(html);
		}
		catch (Exception e) {
			throw CFMLEngineFactory.getInstance().getCastUtil().toPageException(e);
		}
		return CFMLEngineFactory.getInstance().getExceptionUtil().createAbort();
	}

	/**
	 * PageContext.getHttpServletResponse() of this Lucee version, looked up with a method handle: a
	 * plain reflection lookup (Class.getMethod) resolves every public method of the PageContext
	 * implementation, including the JSP methods that reference jakarta.el, and fails with a
	 * NoClassDefFoundError where no expression language API is installed (for example the Lucee script
	 * runner). The method handle only resolves the one method.
	 */
	private static Response response(PageContext pc) throws PageException {
		Throwable last = null;
		for (String name: RESPONSE_CLASSES) {
			try {
				Class<?> rspClass = Class.forName(name, false, PageContext.class.getClassLoader());
				MethodHandle mh = MethodHandles.publicLookup().findVirtual(PageContext.class, "getHttpServletResponse", MethodType.methodType(rspClass));
				return new Response(mh.invoke(pc), rspClass);
			}
			catch (ClassNotFoundException | NoSuchMethodException e) {
				last = e; // the other servlet API
			}
			catch (Throwable t) {
				last = t;
				break;
			}
		}
		throw CFMLEngineFactory.getInstance().getExceptionUtil().createApplicationException("cannot access the HTTP response: " + last);
	}

	private static final String[] RESPONSE_CLASSES = { "jakarta.servlet.http.HttpServletResponse", "javax.servlet.http.HttpServletResponse" };

	/** the response object and the servlet API interface its methods are called through */
	private static final class Response {
		final Object rsp;
		final Class<?> api;

		Response(Object rsp, Class<?> api) {
			this.rsp = rsp;
			this.api = api;
		}

		void call(String name, Class<?>[] types, Object... args) throws PageException {
			try {
				// the servlet interface only declares servlet types, unlike the implementation class
				api.getMethod(name, types).invoke(rsp, args);
			}
			catch (Exception e) {
				throw CFMLEngineFactory.getInstance().getCastUtil().toPageException(e);
			}
		}
	}
}
