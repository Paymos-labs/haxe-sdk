package paymos;

import haxe.io.Bytes;
import haxe.io.BytesOutput;
import haxe.io.Encoding;
import paymos.Errors.PaymosConfigurationError;
import paymos.Errors.PaymosTransportError;
import paymos.Transport.HttpRequest;
import paymos.Transport.HttpResponse;

/**
	Bounded `BytesOutput` sink that fails fast on oversized `Content-Length` (`prepare`)
	or streaming body reads (`writeByte` / `writeBytes`) and preserves `overflowError`
	even when an underlying HTTP reader catches arbitrary exceptions.
**/
class BoundedBytesOutput extends BytesOutput {
	public final maxBytes:Int;
	public var overflowError(default, null):Null<PaymosTransportError> = null;

	var written:Int = 0;

	public function new(maxBytes:Int) {
		super();
		if (maxBytes <= 0) {
			throw new PaymosConfigurationError("maxBytes must be positive.");
		}
		this.maxBytes = maxBytes;
	}

	override public function prepare(nbytes:Int):Void {
		if (nbytes > maxBytes) {
			var err = new PaymosTransportError('Paymos HTTP response Content-Length (${nbytes} bytes) exceeded maximum size (${maxBytes} bytes).');
			overflowError = err;
			throw err;
		}
		if (nbytes > 0) {
			super.prepare(nbytes);
		}
	}

	override public function writeByte(c:Int):Void {
		if (written + 1 > maxBytes) {
			var err = new PaymosTransportError('Paymos HTTP response exceeded maximum size (${maxBytes} bytes).');
			overflowError = err;
			throw err;
		}
		written += 1;
		super.writeByte(c);
	}

	override public function writeBytes(s:Bytes, pos:Int, len:Int):Int {
		if (len < 0 || len > maxBytes - written) {
			var err = new PaymosTransportError('Paymos HTTP response exceeded maximum size (${maxBytes} bytes).');
			overflowError = err;
			throw err;
		}
		var n = super.writeBytes(s, pos, len);
		written += n;
		return n;
	}
}

/**
	Synchronous HTTPS `Transport` backed by Haxe 4.3 stdlib `sys.Http` (`haxe.Http`) on `sys` targets
	(Eval, HashLink, C++, JVM, Python, PHP, Neko).

	On JavaScript / Node.js targets, inject a custom `paymos.Transport` implementation into `PaymosClient`.
	Never embed Paymos API secrets (`sk_*`) or webhook secrets (`whsec_*`) in browser JavaScript.

	Enforces:
	- strict `https://` scheme before any socket is opened
	- RFC 7230 header name validation and header injection protection (rejects CR/LF and control characters)
	- explicit socket timeout (`cnxTimeout`)
	- fail-fast bounded response body capture (default 10 MiB, guarding both `Content-Length` and chunked/unbounded reads)
	- strict separation between normal non-2xx `"Http Error #<status>"` responses and mid-body truncation / transport errors
	- zero automatic redirects (credentials are never forwarded across redirect hops)
**/
class HttpTransport implements Transport {
	static final HEADER_NAME_RE = ~/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
	static final METHOD_RE = ~/^[A-Z]+$/;

	public final maxResponseBytes:Int;

	public function new(maxResponseBytes:Int = PaymosConfig.MAX_RESPONSE_BODY_BYTES) {
		if (maxResponseBytes <= 0) {
			throw new PaymosConfigurationError("maxResponseBytes must be positive.");
		}
		this.maxResponseBytes = maxResponseBytes;
	}

	/**
		Return `true` strictly when `errorMsg` is the normal `sys.Http` non-2xx/3xx status sentinel
		(`"Http Error #<status>"` for 1xx or 4xx/5xx) rather than a socket, TLS, timeout, or mid-body
		truncation error.
	**/
	public static function isHttpStatusSentinel(statusCode:Int, errorMsg:Null<String>):Bool {
		var isErrorStatus = (statusCode >= 100 && statusCode < 200) || (statusCode >= 400 && statusCode <= 599);
		return isErrorStatus && errorMsg == 'Http Error #${statusCode}';
	}

	/**
		Validate and canonicalize an `https://` request URL before passing to `sys.Http`.
		Lowercases the 8-character scheme prefix (`HTTPS://` -> `https://`) so `sys.Http`'s
		case-sensitive TLS check can never downgrade to cleartext port 80, and rejects control
		characters, whitespace, and backslashes.
	**/
	public static function canonicalizeHttpsUrl(rawUrl:Null<String>):String {
		if (rawUrl == null || rawUrl.length <= 8) {
			throw new PaymosConfigurationError("HttpTransport requires a non-empty https:// URL.");
		}
		if (Signer.hasControlChars(rawUrl) || rawUrl.indexOf(" ") >= 0 || rawUrl.indexOf("\\") >= 0) {
			throw new PaymosConfigurationError("HttpTransport URL must not contain control characters, whitespace, or backslashes.");
		}
		if (!StringTools.startsWith(rawUrl.toLowerCase(), "https://")) {
			throw new PaymosConfigurationError("HttpTransport only permits clean https:// URLs.");
		}
		return "https://" + rawUrl.substr(8);
	}

	/**
		Validate an HTTP header name against RFC 7230 token characters and reject control characters
		(including trailing newlines) in both header names and values.
	**/
	public static function validateHeader(name:Null<String>, value:Null<String>):Void {
		if (name == null || name.length == 0 || Signer.hasControlChars(name) || !HEADER_NAME_RE.match(name)) {
			throw new PaymosConfigurationError('HttpRequest contains invalid RFC 7230 header name: "${name}".');
		}
		if (value != null && Signer.hasControlChars(value)) {
			throw new PaymosConfigurationError('HttpRequest header "${name}" value must not contain control characters.');
		}
	}

	public function request(req:HttpRequest):HttpResponse {
		if (req == null) {
			throw new PaymosConfigurationError("HttpRequest is required.");
		}
		var safeUrl = canonicalizeHttpsUrl(req.url);
		var method = req.method == null ? "GET" : req.method.toUpperCase();
		if (method.length == 0 || Signer.hasControlChars(method) || !METHOD_RE.match(method)) {
			throw new PaymosConfigurationError('HttpRequest contains invalid HTTP method: "${req.method}".');
		}
		if (req.headers != null) {
			for (k => v in req.headers) {
				validateHeader(k, v);
			}
		}

		#if sys
		return requestSys(safeUrl, req, method);
		#else
		throw new PaymosTransportError(
			"Default synchronous HttpTransport requires a sys target (Eval, HashLink, C++, JVM, Python, PHP, Neko). On JS/Node.js, inject a custom paymos.Transport implementation."
		);
		#end
	}

	#if sys
	function requestSys(safeUrl:String, req:HttpRequest, method:String):HttpResponse {
		var http = new haxe.Http(safeUrl);
		http.cnxTimeout = req.timeoutSeconds;

		if (req.headers != null) {
			for (k => v in req.headers) {
				if (v != null) {
					http.setHeader(k, v);
				}
			}
		}

		var isPost = method == "POST";
		if (req.body != null && req.body.length > 0) {
			http.setPostBytes(Bytes.ofString(req.body, Encoding.UTF8));
		} else if (isPost) {
			http.setPostBytes(Bytes.alloc(0));
		}

		var output = new BoundedBytesOutput(maxResponseBytes);
		var statusCode = 0;
		var transportError:Null<String> = null;

		http.onStatus = function(status:Int) {
			statusCode = status;
		};
		http.onError = function(msg:String) {
			transportError = msg;
		};

		try {
			http.customRequest(isPost, output, null, method);
		} catch (e:PaymosTransportError) {
			throw e;
		} catch (e:Dynamic) {
			if (output.overflowError != null) {
				throw output.overflowError;
			}
			var msg = Std.string(e);
			if (!isHttpStatusSentinel(statusCode, msg)) {
				throw new PaymosTransportError('Paymos HTTPS request failed: ${msg}');
			}
		}

		if (output.overflowError != null) {
			throw output.overflowError;
		}
		if (statusCode == 0) {
			throw new PaymosTransportError(transportError != null ? 'Paymos HTTPS request failed: ${transportError}' : "Paymos HTTPS request failed.");
		}
		if (transportError != null && !isHttpStatusSentinel(statusCode, transportError)) {
			throw new PaymosTransportError('Paymos HTTPS request failed: ${transportError}');
		}

		var resHeaders = new Map<String, String>();
		if (http.responseHeaders != null) {
			for (k => v in http.responseHeaders) {
				if (k != null && v != null) {
					resHeaders.set(k.toLowerCase(), v);
				}
			}
		}

		var rawBytes = output.getBytes();
		var bodyStr = rawBytes.length == 0 ? "" : rawBytes.getString(0, rawBytes.length, Encoding.UTF8);
		return {
			status: statusCode,
			body: bodyStr,
			headers: resHeaders
		};
	}
	#end
}
