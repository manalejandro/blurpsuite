package com.blurpsuite.tests;

import burp.IParameter;
import burp.IRequestInfo;
import burp.IResponseInfo;
import com.blurpsuite.api.ExtensionHelpersImpl;
import com.blurpsuite.core.HttpParser;
import com.blurpsuite.core.ProxyServer;
import com.blurpsuite.core.Scope;
import com.blurpsuite.core.Service;
import com.blurpsuite.util.ByteUtil;
import com.blurpsuite.util.Json;

import java.io.ByteArrayInputStream;
import java.net.URL;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static com.blurpsuite.tests.TestRunner.check;
import static com.blurpsuite.tests.TestRunner.eq;
import static com.blurpsuite.tests.TestRunner.eqBytes;
import static com.blurpsuite.tests.TestRunner.throwsIllegalArgument;

/** Tests for the dependency-free HTTP parser, scope model and JSON codec. */
public final class CoreTests {

    public void testByteUtilRoundTrip() {
        byte[] bytes = ByteUtil.toBytes("caf\u00e9");
        eq(ByteUtil.toString(bytes), "caf\u00e9", "ISO-8859-1 round trip");
        eqBytes(ByteUtil.concat(ByteUtil.toBytes("ab"), ByteUtil.toBytes("cd")),
                ByteUtil.toBytes("abcd"), "concat");
    }

    public void testByteUtilIndexOfCaseInsensitive() {
        byte[] haystack = ByteUtil.toBytes("Host: Example.COM\r\n");
        check(ByteUtil.indexOf(haystack, ByteUtil.toBytes("example.com"), false, 0, haystack.length) == 6,
                "case-insensitive indexOf");
        check(ByteUtil.indexOf(haystack, ByteUtil.toBytes("example.com"), true, 0, haystack.length) == -1,
                "case-sensitive indexOf");
    }

    public void testByteUtilCopyOfRangeClamps() {
        byte[] data = ByteUtil.toBytes("abcd");
        eqBytes(ByteUtil.copyOfRange(data, -4, 2), ByteUtil.toBytes("ab"), "clamp low");
        eqBytes(ByteUtil.copyOfRange(data, 2, 99), ByteUtil.toBytes("cd"), "clamp high");
    }

    public void testBodyOffsetCrLfAndLf() {
        eq(HttpParser.bodyOffset(ByteUtil.toBytes("GET / HTTP/1.1\r\nHost: a\r\n\r\nbody")), 27,
                "CRLFCRLF body offset");
        eq(HttpParser.bodyOffset(ByteUtil.toBytes("GET / HTTP/1.1\nHost: a\n\nbody")), 24,
                "LFLF body offset");
    }

    public void testStartLineAndHeader() {
        byte[] request = ByteUtil.toBytes("POST /submit?a=1 HTTP/1.1\r\nHost: example.org\r\n"
                + "X-Test: yes\r\n\r\nbody");
        eq(ArraysToString(HttpParser.startLine(request)), "POST|/submit?a=1|HTTP/1.1", "start line");
        eq(HttpParser.header(request, "host"), "example.org", "case-insensitive header lookup");
        eq(HttpParser.header(request, "x-test"), "yes", "second header lookup");
        check(HttpParser.header(request, "missing") == null, "missing header is null");
    }

    public void testResolveService() {
        byte[] absolute = ByteUtil.toBytes("GET https://example.net:8443/a HTTP/1.1\r\n\r\n");
        Service absoluteService = HttpParser.resolveService(absolute, null);
        eq(absoluteService.getHost(), "example.net", "absolute URL host");
        eq(absoluteService.getPort(), 8443, "absolute URL port");
        eq(absoluteService.getProtocol(), "https", "absolute URL protocol");

        byte[] relative = ByteUtil.toBytes("GET /a HTTP/1.1\r\nHost: example.org:8080\r\n\r\n");
        Service relativeService = HttpParser.resolveService(relative, new Service("fallback", 80, "http"));
        eq(relativeService.getHost(), "example.org", "Host host");
        eq(relativeService.getPort(), 8080, "Host port");
    }

    public void testRequestUrl() {
        byte[] request = ByteUtil.toBytes("GET /path?q=1 HTTP/1.1\r\nHost: example.org:8080\r\n\r\n");
        eq(HttpParser.requestUrl(request, new Service("example.org", 8080, "http")).toExternalForm(),
                "http://example.org:8080/path?q=1", "request URL");
    }

    public void testAnalyzeRequestQueryAndForm() {
        byte[] request = ByteUtil.toBytes("POST /submit?a=1&b=two HTTP/1.1\r\n"
                + "Host: example.org\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                + "\r\nx=3&y=hello%20world");
        IRequestInfo info = new ExtensionHelpersImpl().analyzeRequest(request);
        eq(info.getMethod(), "POST", "method");
        eq((int) info.getContentType(), (int) IRequestInfo.CONTENT_TYPE_URL_ENCODED, "content type");
        eq(info.getParameters().size(), 4, "parameter count");
        eq(parameterMap(info).get("a"), "1", "query parameter a");
        eq(parameterMap(info).get("y"), "hello world", "form decoded parameter");
    }

    public void testJsonBodyParameters() {
        byte[] request = ByteUtil.toBytes("POST /api HTTP/1.1\r\nHost: example.org\r\n"
                + "Content-Type: application/json\r\n\r\n{\"name\": \"value\", \"n\": 2}");
        IRequestInfo info = new ExtensionHelpersImpl().analyzeRequest(request);
        eq((int) info.getContentType(), (int) IRequestInfo.CONTENT_TYPE_JSON, "json content type");
        Map<String, String> params = parameterMap(info);
        eq(params.get("name"), "value", "json string parameter");
        eq(params.get("n"), "2", "json number parameter");
    }

    public void testAnalyzeResponseCookiesAndMime() {
        byte[] response = ByteUtil.toBytes("HTTP/1.1 200 OK\r\n"
                + "Set-Cookie: sid=abc; Path=/; HttpOnly\r\n"
                + "Content-Type: text/html; charset=utf-8\r\n\r\n<html>ok</html>");
        IResponseInfo info = new ExtensionHelpersImpl().analyzeResponse(response);
        eq(info.getStatusCode(), (short) 200, "status code");
        eq(info.getStatedMimeType(), "text/html", "stated mime type");
        eq(info.getCookies().size(), 1, "cookie count");
        eq(info.getCookies().get(0).getName(), "sid", "cookie name");
        eq(info.getCookies().get(0).getValue(), "abc", "cookie value");
        eq(info.getCookies().get(0).getPath(), "/", "cookie path");
    }

    public void testInferMimeType() {
        IResponseInfo html = new ExtensionHelpersImpl().analyzeResponse(
                ByteUtil.toBytes("HTTP/1.1 200 OK\r\n\r\n<!doctype html><html>x</html>"));
        eq(html.getInferredMimeType(), "HTML", "inferred HTML");
        IResponseInfo json = new ExtensionHelpersImpl().analyzeResponse(
                ByteUtil.toBytes("HTTP/1.1 200 OK\r\n\r\n{\"a\":1}"));
        eq(json.getInferredMimeType(), "JSON", "inferred JSON");
    }

    public void testScopeRules() throws Exception {
        Scope scope = new Scope();
        AtomicInteger changes = new AtomicInteger();
        scope.addChangeListener(changes::incrementAndGet);

        scope.include("http://example.org");
        check(scope.isInScope(new URL("http://example.org/a")), "included host");
        check(!scope.isInScope(new URL("http://other.org/a")), "other host excluded");
        eq(changes.get(), 1, "one change event");
        scope.include("http://example.org");
        eq(changes.get(), 1, "duplicate include does not fire");

        scope.exclude("http://example.org/admin");
        check(!scope.isInScope(new URL("http://example.org/admin")), "exclude wins");
        check(scope.isInScope(new URL("http://example.org/home")), "include still applies");

        scope.clear();
        check(scope.isInScope(new URL("http://anything.test/")), "empty scope includes all");
    }

    public void testScopeWildcardSubdomain() throws Exception {
        Scope scope = new Scope();
        scope.include("*.example.org");
        check(scope.isInScope(new URL("http://api.example.org/")), "wildcard matches subdomain");
        check(scope.isInScope(new URL("http://example.org/")), "wildcard matches apex");
        check(!scope.isInScope(new URL("http://example.com/")), "wildcard rejects other domain");
    }

    public void testScopeHostSuffixBoundary() throws Exception {
        Scope exact = new Scope();
        exact.include("http://example.org");
        check(!exact.isInScope(new URL("http://evil-example.org/")),
                "exact rule rejects hyphen lookalike");
        check(!exact.isInScope(new URL("http://notexample.org/")),
                "exact rule rejects suffix lookalike");
        check(!exact.isInScope(new URL("http://example.org.attacker.test/")),
                "exact rule rejects lookalike parent domain");
        check(exact.isInScope(new URL("http://example.org/home")),
                "exact rule still matches the real host");

        Scope wildcard = new Scope();
        wildcard.include("*.example.org");
        check(!wildcard.isInScope(new URL("http://evil-example.org/")),
                "wildcard rejects hyphen lookalike");
        check(!wildcard.isInScope(new URL("http://notexample.org/")),
                "wildcard rejects suffix lookalike");
        check(wildcard.isInScope(new URL("http://api.example.org/")),
                "wildcard still matches a real subdomain");
        check(wildcard.isInScope(new URL("http://a.b.example.org/")),
                "wildcard still matches nested subdomains");
    }

    public void testScopeIpv6HostsMatchWithOrWithoutBrackets() throws Exception {
        Scope scope = new Scope();
        scope.include("::1");
        check(scope.isInScope(new URL("http://[::1]/")), "bare IPv6 rule matches bracketed URL");
        scope.clear();
        scope.include("[::1]");
        check(scope.isInScope(new URL("http://[::1]/")), "bracketed IPv6 rule matches");
        check(!scope.isInScope(new URL("http://[::2]/")), "other IPv6 host rejected");
    }

    public void testJsonRoundTrip() {
        Map<String, Object> object = Json.obj();
        object.put("text", "line\n\"quoted\"");
        object.put("count", 7L);
        object.put("ok", true);
        object.put("nothing", null);
        object.put("items", List.of("a", "b"));

        String encoded = Json.write(object);
        Object decoded = Json.parse(encoded);
        check(decoded instanceof Map<?, ?>, "decoded object is a map");
        Map<?, ?> map = (Map<?, ?>) decoded;
        eq(map.get("text"), "line\n\"quoted\"", "escaped string round trip");
        eq(map.get("count"), 7L, "integer round trip");
        eq(map.get("ok"), Boolean.TRUE, "boolean round trip");
        check(map.get("nothing") == null, "null round trip");
        eq(map.get("items"), List.of("a", "b"), "array round trip");
    }

    public void testJsonUnicodeEscapes() {
        eq(Json.parse("\"\\u00e9\""), "\u00e9", "unicode escape");
        eq(Json.parse("\"a\\tb\""), "a\tb", "tab escape");
        throwsIllegalArgument(() -> Json.parse("{\"a\":1} trailing"), "trailing characters");
        throwsIllegalArgument(() -> Json.parse("{\"a\" 1}"), "missing colon");
    }

    public void testJsonAccessors() {
        eq(Json.string("x", "fallback"), "x", "string accessor");
        eq(Json.string(42, "fallback"), "fallback", "string accessor fallback");
        eq(Json.integer(9L, -1), 9, "integer accessor");
        eq(Json.integer("9", -1), -1, "integer accessor fallback");
    }

    public void testChunkedResponseIsReframed() throws Exception {
        String raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "5\r\nhello\r\n0\r\n\r\n";
        String text = ByteUtil.toString(ProxyServer.readMessage(
                new ByteArrayInputStream(ByteUtil.toBytes(raw)), true));

        eq(text, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                "chunked body is dechunked and re-framed");
        check(!text.toLowerCase(java.util.Locale.ROOT).contains("transfer-encoding"),
                "Transfer-Encoding header is removed");
    }

    public void testCloseDelimitedResponseIsReframed() throws Exception {
        String raw = "HTTP/1.1 200 OK\r\n\r\nclose-delimited-body";
        String text = ByteUtil.toString(ProxyServer.readMessage(
                new ByteArrayInputStream(ByteUtil.toBytes(raw)), true));

        eq(text, "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nclose-delimited-body",
                "close-delimited body is read to EOF and re-framed");
    }

    public void testConflictingDuplicateContentLengthIsRejected() {
        String raw = "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 1\r\n"
                + "Content-Length: 2\r\n\r\nab";
        boolean rejected = false;
        try {
            ProxyServer.readMessage(new ByteArrayInputStream(ByteUtil.toBytes(raw)));
        } catch (java.io.IOException expected) {
            rejected = true;
        }
        check(rejected, "differing duplicate Content-Length headers are rejected");
    }

    public void testOversizedChunkedBodyIsRejected() {
        StringBuilder raw = new StringBuilder("POST / HTTP/1.1\r\nHost: example.org\r\n"
                + "Transfer-Encoding: chunked\r\n\r\n");
        String chunk = "100000\r\n" + "a".repeat(0x100000) + "\r\n"; // 1 MiB
        raw.append(chunk.repeat(17)); // more than the 16 MiB aggregate limit
        raw.append("0\r\n\r\n");
        boolean rejected = false;
        try {
            ProxyServer.readMessage(new ByteArrayInputStream(ByteUtil.toBytes(raw.toString())));
        } catch (java.io.IOException expected) {
            rejected = true;
        }
        check(rejected, "aggregate chunked body larger than the limit is rejected");
    }

    public void testForceConnectionCloseReplacesHopHeaders() {
        String response = "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n"
                + "Content-Length: 2\r\n\r\nok";
        String updated = ByteUtil.toString(
                ProxyServer.forceConnectionClose(ByteUtil.toBytes(response)));
        check(updated.contains("Connection: close"), "close header added: " + updated);
        check(!updated.toLowerCase(java.util.Locale.ROOT).contains("keep-alive"),
                "keep-alive header removed: " + updated);
        check(updated.endsWith("\r\n\r\nok"), "body preserved: " + updated);

        String lfOnly = "HTTP/1.1 200 OK\nContent-Length: 2\n\nok";
        String lfUpdated = ByteUtil.toString(
                ProxyServer.forceConnectionClose(ByteUtil.toBytes(lfOnly)));
        check(lfUpdated.contains("Connection: close\n"), "LF-only line endings preserved");
        check(lfUpdated.endsWith("\n\nok"), "LF-only body preserved");
    }

    public void testIpv6HostsAreUnbracketedForSockets() throws Exception {
        byte[] request = ByteUtil.toBytes(
                "GET /x HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n");
        Service service = HttpParser.resolveService(request, null);
        eq(service.getHost(), "::1", "Host header brackets removed for sockets");
        eq(service.getPort(), 8080, "IPv6 Host header port");
        check(HttpParser.requestUrl(request, service).toExternalForm()
                .contains("[::1]:8080/x"), "request URL keeps IPv6 brackets");

        Service absolute = HttpParser.resolveService(ByteUtil.toBytes(
                "GET http://[2001:db8::1]:8080/x HTTP/1.1\r\n\r\n"), null);
        eq(absolute.getHost(), "2001:db8::1", "absolute IPv6 target is unbracketed");
    }

    public void testValuelessQueryParametersAreReported() {
        Map<String, String> params = parameterMap(new ExtensionHelpersImpl().analyzeRequest(
                ByteUtil.toBytes("GET /?flag&a=1 HTTP/1.1\r\nHost: example.org\r\n\r\n")));
        eq(params.get("flag"), "", "valueless parameter has an empty value");
        eq(params.get("a"), "1", "following parameter still parsed");
    }

    public void testQueryParametersStopAtRequestLine() {
        byte[] request = ByteUtil.toBytes(
                "GET /search?q=hello&lang=en HTTP/1.1\r\nHost: example.org\r\n\r\n");
        IRequestInfo info = new ExtensionHelpersImpl().analyzeRequest(request);
        Map<String, String> params = parameterMap(info);
        eq(params.get("q"), "hello", "first query parameter");
        eq(params.get("lang"), "en", "last query parameter must not swallow the request line");
    }

    public void testLfOnlyQueryParametersStopAtRequestLine() {
        byte[] request = ByteUtil.toBytes(
                "GET /search?q=hello&lang=en HTTP/1.1\nHost: example.org\n\n");
        Map<String, String> params = parameterMap(
                new ExtensionHelpersImpl().analyzeRequest(request));
        eq(params.get("lang"), "en", "LF-only query parsing stops at the request line");
    }

    public void testJsonParameterValuesAreNotUrlDecoded() {
        byte[] request = ByteUtil.toBytes("POST /api HTTP/1.1\r\nHost: example.org\r\n"
                + "Content-Type: application/json\r\n\r\n{\"q\":\"x+y\",\"pct\":\"50%25\"}");
        Map<String, String> params = parameterMap(
                new ExtensionHelpersImpl().analyzeRequest(request));
        eq(params.get("q"), "x+y", "JSON values keep literal plus signs");
        eq(params.get("pct"), "50%25", "JSON values keep percent sequences");
    }

    public void testRemoveParameterDropsTheWholePair() {
        ExtensionHelpersImpl helpers = new ExtensionHelpersImpl();
        String raw = "GET /search?a=1&b=2&c=3 HTTP/1.1\r\nHost: example.org\r\n\r\n";
        byte[] request = ByteUtil.toBytes(raw);

        eq(ByteUtil.toString(helpers.removeParameter(request, findParameter(helpers, request, "b"))),
                "GET /search?a=1&c=3 HTTP/1.1\r\nHost: example.org\r\n\r\n",
                "middle query parameter removed with its separator");
        eq(ByteUtil.toString(helpers.removeParameter(request, findParameter(helpers, request, "a"))),
                "GET /search?b=2&c=3 HTTP/1.1\r\nHost: example.org\r\n\r\n",
                "first query parameter removed with the following separator");
        eq(ByteUtil.toString(helpers.removeParameter(request, findParameter(helpers, request, "c"))),
                "GET /search?a=1&b=2 HTTP/1.1\r\nHost: example.org\r\n\r\n",
                "last query parameter removed with the preceding separator");
        eq(ByteUtil.toString(helpers.removeParameter(request,
                        helpers.buildParameter("b", "2", IParameter.PARAM_URL))),
                "GET /search?a=1&c=3 HTTP/1.1\r\nHost: example.org\r\n\r\n",
                "built parameter is located by name and type");
    }

    public void testRemoveBodyParameterUpdatesContentLength() {
        ExtensionHelpersImpl helpers = new ExtensionHelpersImpl();
        byte[] request = ByteUtil.toBytes("POST /save HTTP/1.1\r\nHost: example.org\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n"
                + "Content-Length: 7\r\n\r\na=1&b=2");
        String updated = ByteUtil.toString(
                helpers.removeParameter(request, findParameter(helpers, request, "b")));
        check(updated.endsWith("\r\n\r\na=1"), "body parameter removed: " + updated);
        check(updated.contains("Content-Length: 3"), "Content-Length updated: " + updated);
    }

    public void testUpdateParameterKeepsJsonValuesRaw() {
        ExtensionHelpersImpl helpers = new ExtensionHelpersImpl();
        byte[] request = ByteUtil.toBytes("POST /api HTTP/1.1\r\nHost: example.org\r\n"
                + "Content-Type: application/json\r\n\r\n{\"q\":\"old\"}");
        String updated = ByteUtil.toString(helpers.updateParameter(request,
                helpers.buildParameter("q", "new value", IParameter.PARAM_JSON)));
        check(updated.contains("\"new value\""),
                "JSON parameter value is not form-encoded: " + updated);
    }

    public void testCookieParametersAreParsedAndRemovable() {
        ExtensionHelpersImpl helpers = new ExtensionHelpersImpl();
        byte[] request = ByteUtil.toBytes("GET / HTTP/1.1\r\nHost: example.org\r\n"
                + "Cookie: session=abc; theme=dark\r\n\r\n");
        Map<String, IParameter> parameters = new java.util.LinkedHashMap<>();
        for (IParameter parameter : helpers.analyzeRequest(request).getParameters()) {
            parameters.put(parameter.getName(), parameter);
        }
        eq(parameters.get("session").getValue(), "abc", "cookie value parsed");
        eq((int) parameters.get("theme").getType(), (int) IParameter.PARAM_COOKIE,
                "cookie parameter type");
        eq(ByteUtil.toString(helpers.removeParameter(request, parameters.get("session"))),
                "GET / HTTP/1.1\r\nHost: example.org\r\nCookie: theme=dark\r\n\r\n",
                "first cookie removed");
        eq(ByteUtil.toString(helpers.removeParameter(request, parameters.get("theme"))),
                "GET / HTTP/1.1\r\nHost: example.org\r\nCookie: session=abc\r\n\r\n",
                "last cookie removed with its separator");
    }

    public void testAddStructuredParametersKeepSyntaxValid() {
        ExtensionHelpersImpl helpers = new ExtensionHelpersImpl();
        byte[] json = ByteUtil.toBytes("POST /api HTTP/1.1\r\nHost: example.org\r\n"
                + "Content-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}");
        String jsonText = ByteUtil.toString(helpers.addParameter(json,
                helpers.buildParameter("q", "2", IParameter.PARAM_JSON)));
        check(jsonText.endsWith("{\"a\":1,\"q\":\"2\"}"), "JSON parameter inserted: " + jsonText);
        check(jsonText.contains("Content-Length: 15"), "JSON Content-Length updated: " + jsonText);

        byte[] xml = ByteUtil.toBytes("POST /api HTTP/1.1\r\nHost: example.org\r\n"
                + "Content-Type: application/xml\r\nContent-Length: 13\r\n\r\n<root></root>");
        String xmlText = ByteUtil.toString(helpers.addParameter(xml,
                helpers.buildParameter("name", "Alice", IParameter.PARAM_XML)));
        check(xmlText.endsWith("<root><name>Alice</name></root>"),
                "XML parameter inserted: " + xmlText);
    }

    public void testXmlParametersIncludeNestedElements() {
        byte[] request = ByteUtil.toBytes("POST /api HTTP/1.1\r\nHost: example.org\r\n"
                + "Content-Type: application/xml\r\n\r\n<root><name>Alice</name></root>");
        Map<String, String> params = parameterMap(
                new ExtensionHelpersImpl().analyzeRequest(request));
        eq(params.get("name"), "Alice", "nested XML parameter is extracted");
    }

    public void testHelperEncodingMatchesThePythonBridge() {
        ExtensionHelpersImpl helpers = new ExtensionHelpersImpl();
        eq(helpers.urlEncode("a b+c/d"), "a+b%2Bc%2Fd", "urlEncode uses form encoding for spaces");
        eq(helpers.urlDecode("a+b%2Bc"), "a b+c", "urlDecode reverses form encoding");
        eq(helpers.base64Encode("caf\u00e9"), "Y2Fm6Q==", "base64Encode(String) uses latin-1 like Burp");
    }

    private static IParameter findParameter(ExtensionHelpersImpl helpers, byte[] request, String name) {
        for (IParameter parameter : helpers.analyzeRequest(request).getParameters()) {
            if (parameter.getName().equals(name)) {
                return parameter;
            }
        }
        throw new AssertionError("parameter not found: " + name);
    }

    private static Map<String, String> parameterMap(IRequestInfo info) {
        Map<String, String> result = new java.util.LinkedHashMap<>();
        for (IParameter parameter : info.getParameters()) {
            result.put(parameter.getName(), parameter.getValue());
        }
        return result;
    }

    private static String ArraysToString(String[] values) {
        return String.join("|", values);
    }
}
