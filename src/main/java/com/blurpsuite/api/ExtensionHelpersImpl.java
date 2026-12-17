package com.blurpsuite.api;

import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IParameter;
import burp.IRequestInfo;
import burp.IResponseInfo;
import burp.IScannerInsertionPoint;
import com.blurpsuite.core.HttpParser;
import com.blurpsuite.core.Service;
import com.blurpsuite.util.ByteUtil;
import com.blurpsuite.util.Json;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/** Working implementation of the extension helper surface. */
public final class ExtensionHelpersImpl implements IExtensionHelpers {
    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    @Override
    public IRequestInfo analyzeRequest(byte[] request) {
        return HttpParser.analyzeRequest(request, HttpParser.resolveService(request, null), null);
    }

    @Override
    public IRequestInfo analyzeRequest(IHttpRequestResponse request) {
        return HttpParser.analyzeRequest(request.getRequest(), request.getHttpService(), request);
    }

    @Override
    public IRequestInfo analyzeRequest(IHttpService httpService, byte[] request) {
        return HttpParser.analyzeRequest(request, httpService, null);
    }

    @Override
    public IResponseInfo analyzeResponse(byte[] response) {
        return HttpParser.analyzeResponse(response);
    }

    @Override
    public burp.IResponseKeywords analyzeResponseKeywords(List<String> keywords, byte[]... responses) {
        return new ResponseKeywordsImpl(keywords, responses);
    }

    @Override
    public burp.IResponseVariations analyzeResponseVariations(byte[]... responses) {
        return new ResponseVariationsImpl(responses);
    }

    @Override
    public byte[] base64Decode(byte[] data) {
        return Base64.getDecoder().decode(data);
    }

    @Override
    public byte[] base64Decode(String data) {
        return Base64.getDecoder().decode(data);
    }

    @Override
    public String base64Encode(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    @Override
    public String base64Encode(String data) {
        return base64Encode(ByteUtil.toBytes(data));
    }

    @Override
    public burp.IHttpHeader buildHeader(String name, String value) {
        return new HttpHeaderImpl(name, value);
    }

    @Override
    public byte[] buildHttpMessage(List<String> headers, byte[] body) {
        StringBuilder message = new StringBuilder();
        for (String header : headers) {
            message.append(header).append("\r\n");
        }
        message.append("\r\n");
        return ByteUtil.concat(ByteUtil.toBytes(message.toString()), body == null ? new byte[0] : body);
    }

    @Override
    public byte[] buildHttpRequest(URL url) {
        String path = url.getPath() == null || url.getPath().isEmpty() ? "/" : url.getPath();
        if (url.getQuery() != null) {
            path += "?" + url.getQuery();
        }
        int port = url.getPort() >= 0 ? url.getPort() : ("https".equals(url.getProtocol()) ? 443 : 80);
        String host = url.getHost();
        if (host.contains(":") && !host.startsWith("[")) {
            host = "[" + host + "]";
        }
        boolean defaultPort = ("https".equals(url.getProtocol()) && port == 443)
                || ("http".equals(url.getProtocol()) && port == 80);
        String authority = host + (defaultPort ? "" : ":" + port);
        return ByteUtil.toBytes("GET " + path + " HTTP/1.1\r\nHost: " + authority
                + "\r\nUser-Agent: Blurp Suite\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    }

    @Override
    public IHttpService buildHttpService(String host, int port, boolean useHttps) {
        return new Service(host, port, useHttps ? "https" : "http");
    }

    @Override
    public IHttpService buildHttpService(String host, int port, String protocol) {
        return new Service(host, port, protocol);
    }

    @Override
    public IParameter buildParameter(String name, String value, byte type) {
        return new ParameterImpl(name, value, type, -1, -1, -1, -1);
    }

    @Override
    public String bytesToString(byte[] data) {
        return ByteUtil.toString(data);
    }

    @Override
    public IParameter getRequestParameter(byte[] request, String parameterName) {
        for (IParameter parameter : analyzeRequest(request).getParameters()) {
            if (parameter.getName().equals(parameterName)) {
                return parameter;
            }
        }
        return null;
    }

    @Override
    public int indexOf(byte[] data, byte[] pattern, boolean caseSensitive, int from, int to) {
        return ByteUtil.indexOf(data, pattern, caseSensitive, from, to);
    }

    @Override
    public IScannerInsertionPoint makeScannerInsertionPoint(String name, byte[] baseRequest, int from, int to) {
        return new ScannerInsertionPointImpl(name, baseRequest, from, to,
                IScannerInsertionPoint.INS_USER_PROVIDED);
    }

    @Override
    public byte[] addParameter(byte[] request, IParameter parameter) {
        String text = ByteUtil.toString(request);
        int headerEnd = headerEndIndex(text);
        String head = text.substring(0, headerEnd);
        String body = text.substring(headerEnd);
        String encoded = urlEncode(parameter.getName()) + "=" + urlEncode(parameter.getValue());

        if (parameter.getType() == IParameter.PARAM_URL) {
            int lineEnd = head.indexOf('\n');
            String firstLine = head.substring(0, lineEnd).replace("\r", "");
            String remainder = head.substring(lineEnd);
            firstLine += (firstLine.contains("?") ? "&" : "?") + encoded;
            return ByteUtil.toBytes(firstLine + remainder + body);
        }
        if (parameter.getType() == IParameter.PARAM_COOKIE) {
            String cookieHeader = HttpParser.header(request, "Cookie");
            if (cookieHeader == null) {
                head = insertHeader(head, "Cookie: " + encoded);
            } else {
                head = head.replaceFirst("(?i)(Cookie:)([^\\r\\n]*)", "$1" + encoded + "; $2");
            }
            return ByteUtil.toBytes(head + body);
        }
        if (parameter.getType() == IParameter.PARAM_JSON) {
            return addStructuredParameter(head, body, parameter, true);
        }
        if (parameter.getType() == IParameter.PARAM_XML) {
            return addStructuredParameter(head, body, parameter, false);
        }
        String newBody = body.isEmpty() ? encoded : body + "&" + encoded;
        head = updateContentLength(head, ByteUtil.toBytes(newBody).length);
        return ByteUtil.toBytes(head + newBody);
    }

    private static byte[] addStructuredParameter(String head, String body, IParameter parameter,
                                                 boolean json) {
        String trimmed = body.stripTrailing();
        String trailing = body.substring(trimmed.length());
        String member;
        String updatedBody;
        if (json) {
            int close = trimmed.lastIndexOf('}');
            if (close < 0) {
                return ByteUtil.toBytes(head + body);
            }
            member = Json.write(parameter.getName()) + ":" + Json.write(parameter.getValue());
            String before = trimmed.substring(0, close);
            String separator = before.stripTrailing().endsWith("{") ? "" : ",";
            updatedBody = before + separator + member + trimmed.substring(close) + trailing;
        } else {
            int close = trimmed.lastIndexOf("</");
            if (close < 0) {
                return ByteUtil.toBytes(head + body);
            }
            String name = xmlEscape(parameter.getName());
            member = "<" + name + ">" + xmlEscape(parameter.getValue()) + "</" + name + ">";
            updatedBody = trimmed.substring(0, close) + member + trimmed.substring(close) + trailing;
        }
        head = updateContentLength(head, ByteUtil.toBytes(updatedBody).length);
        return ByteUtil.toBytes(head + updatedBody);
    }

    private static String xmlEscape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    @Override
    public byte[] updateParameter(byte[] request, IParameter parameter) {
        IParameter target = parameter;
        if (parameter.getValueStart() < 0 || parameter.getValueEnd() < 0) {
            IParameter located = locateParameter(request, parameter);
            if (located != null) {
                target = located;
            }
        }
        byte type = target.getType();
        boolean literal = type == IParameter.PARAM_JSON || type == IParameter.PARAM_XML
                || type == IParameter.PARAM_XML_ATTR || type == IParameter.PARAM_MULTIPART_ATTR;
        return replaceParameter(request, target,
                literal ? parameter.getValue() : urlEncode(parameter.getValue()));
    }

    private static IParameter locateParameter(byte[] request, IParameter parameter) {
        for (IParameter candidate : HttpParser.analyzeRequest(request,
                HttpParser.resolveService(request, null), null).getParameters()) {
            if (candidate.getName().equals(parameter.getName())
                    && candidate.getType() == parameter.getType()) {
                return candidate;
            }
        }
        return null;
    }

    @Override
    public byte[] removeParameter(byte[] request, IParameter parameter) {
        IParameter target = parameter;
        if (target.getNameStart() < 0 || target.getValueEnd() < 0) {
            IParameter located = locateParameter(request, target);
            if (located != null) {
                target = located;
            }
        }
        byte type = target.getType();
        if (type == IParameter.PARAM_URL || type == IParameter.PARAM_BODY) {
            int start = target.getNameStart();
            int end = target.getValueEnd();
            if (start >= 0 && end >= start && end <= request.length) {
                int removeStart = start;
                int removeEnd = end;
                if (removeEnd < request.length && request[removeEnd] == '&') {
                    removeEnd++;
                } else if (removeStart > 0 && request[removeStart - 1] == '&') {
                    removeStart--;
                }
                byte[] updated = ByteUtil.concat(
                        ByteUtil.copyOfRange(request, 0, removeStart),
                        ByteUtil.copyOfRange(request, removeEnd, request.length));
                return refreshContentLength(updated);
            }
        }
        if (type == IParameter.PARAM_COOKIE) {
            int start = target.getNameStart();
            int end = target.getValueEnd();
            if (start >= 0 && end >= start && end <= request.length) {
                int removeStart = start;
                int removeEnd = end;
                if (removeEnd < request.length && request[removeEnd] == ';') {
                    removeEnd++;
                    while (removeEnd < request.length && (request[removeEnd] == ' '
                            || request[removeEnd] == '\t')) {
                        removeEnd++;
                    }
                } else if (removeStart > 0 && request[removeStart - 1] == ';') {
                    removeStart--;
                    while (removeStart > 0 && (request[removeStart - 1] == ' '
                            || request[removeStart - 1] == '\t')) {
                        removeStart--;
                    }
                } else {
                    int probe = removeStart;
                    while (probe > 0 && (request[probe - 1] == ' ' || request[probe - 1] == '\t')) {
                        probe--;
                    }
                    if (probe > 0 && request[probe - 1] == ';') {
                        removeStart = probe - 1;
                        while (removeStart > 0 && (request[removeStart - 1] == ' '
                                || request[removeStart - 1] == '\t')) {
                            removeStart--;
                        }
                    }
                }
                byte[] updated = ByteUtil.concat(
                        ByteUtil.copyOfRange(request, 0, removeStart),
                        ByteUtil.copyOfRange(request, removeEnd, request.length));
                return refreshContentLength(updated);
            }
        }
        return replaceParameter(request, target, "");
    }

    @Override
    public byte[] stringToBytes(String data) {
        return ByteUtil.toBytes(data);
    }

    @Override
    public byte[] toggleRequestMethod(byte[] request) {
        String text = ByteUtil.toString(request);
        int lineEnd = text.indexOf('\n');
        if (lineEnd < 0) {
            return request;
        }
        String firstLine = text.substring(0, lineEnd).replace("\r", "");
        String[] parts = firstLine.split("\\s+", 3);
        if (parts.length < 2) {
            return request;
        }
        boolean toPost = parts[0].equalsIgnoreCase("GET");
        parts[0] = toPost ? "POST" : "GET";
        String head = parts[0] + " " + parts[1] + " " + (parts.length > 2 ? parts[2] : "HTTP/1.1")
                + text.substring(lineEnd);
        int headerEnd = headerEndIndex(head);
        String headers = head.substring(0, headerEnd);
        String body = head.substring(headerEnd);
        if (toPost) {
            headers = updateContentLength(headers, body.length());
            if (!headers.toLowerCase(Locale.ROOT).contains("content-type:")) {
                headers = insertHeader(headers, "Content-Type: application/x-www-form-urlencoded");
            }
        } else {
            headers = headers.replaceAll("(?im)^(Content-Length|Content-Type):.*\\r?\\n?", "");
        }
        return ByteUtil.toBytes(headers + body);
    }

    @Override
    public byte[] urlDecode(byte[] data) {
        return ByteUtil.toBytes(urlDecode(ByteUtil.toString(data)));
    }

    @Override
    public String urlDecode(String data) {
        try {
            return java.net.URLDecoder.decode(data, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return data;
        }
    }

    @Override
    public byte[] urlEncode(byte[] data) {
        return ByteUtil.toBytes(urlEncode(ByteUtil.toString(data)));
    }

    @Override
    public String urlEncode(String data) {
        StringBuilder encoded = new StringBuilder();
        for (byte value : data.getBytes(StandardCharsets.UTF_8)) {
            int c = value & 0xFF;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '~') {
                encoded.append((char) c);
            } else if (c == ' ') {
                encoded.append('+');
            } else {
                encoded.append('%').append(HEX[c >> 4]).append(HEX[c & 0x0F]);
            }
        }
        return encoded.toString();
    }

    private static byte[] replaceParameter(byte[] request, IParameter parameter, String replacement) {
        if (parameter.getValueStart() < 0 || parameter.getValueEnd() > request.length) {
            return request;
        }
        byte[] prefix = ByteUtil.copyOfRange(request, 0, parameter.getValueStart());
        byte[] suffix = ByteUtil.copyOfRange(request, parameter.getValueEnd(), request.length);
        byte[] result = ByteUtil.concat(ByteUtil.concat(prefix, ByteUtil.toBytes(replacement)), suffix);
        return refreshContentLength(result);
    }

    private static byte[] refreshContentLength(byte[] message) {
        String text = ByteUtil.toString(message);
        int index = text.indexOf("\r\n\r\n");
        int separatorLength = 4;
        if (index < 0) {
            index = text.indexOf("\n\n");
            separatorLength = 2;
        }
        if (index < 0) {
            return message;
        }
        int bodyStart = index + separatorLength;
        String head = updateContentLength(text.substring(0, bodyStart),
                message.length - bodyStart);
        return ByteUtil.toBytes(head + text.substring(bodyStart));
    }

    private static int headerEndIndex(String text) {
        int index = text.indexOf("\r\n\r\n");
        if (index >= 0) {
            return index + 4;
        }
        index = text.indexOf("\n\n");
        return index >= 0 ? index + 2 : text.length();
    }

    private static String insertHeader(String headers, String header) {
        String separator = headers.endsWith("\r\n") ? "" : "\r\n";
        int firstLineEnd = headers.indexOf('\n');
        if (firstLineEnd < 0) {
            return headers + separator + header + "\r\n";
        }
        return headers.substring(0, firstLineEnd + 1) + header + "\r\n"
                + headers.substring(firstLineEnd + 1);
    }

    private static String updateContentLength(String headers, int bodyLength) {
        if (!headers.toLowerCase(Locale.ROOT).contains("content-length:")) {
            return headers;
        }
        return headers.replaceAll("(?im)^(Content-Length:)\\s*\\d+", "$1 " + bodyLength);
    }
}
