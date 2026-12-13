package paymos;

import haxe.crypto.Base64;
import haxe.crypto.Hmac;
import haxe.crypto.Sha256;
import haxe.io.Bytes;
import haxe.io.Encoding;
import paymos.Errors.PaymosConfigurationError;
import paymos.Errors.PaymosValidationError;

/**
	Single query parameter entry for canonical RFC 3986 query string generation.
**/
typedef QueryParam = {
	var key:String;
	var value:String;
}

/**
	Canonical Paymos Merchant API v1 HMAC-SHA256 request signing, RFC 3986 query
	canonicalization, path-segment validation, and constant-time digest comparison.

	Zero external dependencies: built strictly on Haxe 4.3 stdlib `haxe.crypto.Sha256`,
	`haxe.crypto.Hmac`, `haxe.crypto.Base64`, and UTF-8 `haxe.io.Bytes`.
**/
class Signer {
	/** Maximum supported Unix timestamp in seconds (9999-12-31T23:59:59Z). **/
	public static inline var MAX_UNIX_TIMESTAMP:Float = 253402300799.0;

	static inline var UPPER_HEX:String = "0123456789ABCDEF";
	static final CANONICAL_TS_RE = ~/^[1-9][0-9]{0,11}$/;
	static final ASCII_METHOD_RE = ~/^[A-Za-z]+$/;
	static final PATH_SEGMENT_RE = ~/^[A-Za-z0-9_-]{1,128}$/;

	/**
		Format a finite positive integer Unix timestamp (in seconds) as a canonical
		base-10 string without scientific notation or Y2038 32-bit overflow.
	**/
	public static function formatTimestamp(timestamp:Float):String {
		if (Math.isNaN(timestamp) || !Math.isFinite(timestamp)) {
			throw new PaymosValidationError("Timestamp must be a finite integer.", "timestamp");
		}
		if (timestamp < 1.0 || timestamp > MAX_UNIX_TIMESTAMP || Math.ffloor(timestamp) != timestamp) {
			throw new PaymosValidationError("Timestamp must be an integer Unix seconds value in 1..253402300799.", "timestamp");
		}
		var digits:Array<String> = [];
		var n = timestamp;
		while (n > 0.0) {
			var q = Math.ffloor(n / 10.0);
			var r = Std.int(Math.fround(n - q * 10.0));
			digits.push(String.fromCharCode("0".code + r));
			n = q;
		}
		digits.reverse();
		return digits.join("");
	}

	/**
		Validate and parse a canonical positive integer Unix seconds string
		(`^[1-9][0-9]{0,11}$`, value in `1..253402300799`).
	**/
	public static function parseStrictTimestamp(raw:Null<String>):Null<Float> {
		if (raw == null || raw.length == 0 || raw.length > 12 || hasControlChars(raw)) {
			return null;
		}
		if (!CANONICAL_TS_RE.match(raw)) {
			return null;
		}
		var acc = 0.0;
		for (i in 0...raw.length) {
			var c = raw.charCodeAt(i);
			if (c == null || c < "0".code || c > "9".code) {
				return null;
			}
			acc = acc * 10.0 + (c - "0".code);
		}
		if (acc < 1.0 || acc > MAX_UNIX_TIMESTAMP) {
			return null;
		}
		return acc;
	}

	/**
		Validate a timestamp string according to Paymos `X-Request-Timestamp` rules.
	**/
	public static function validateTimestampString(raw:Null<String>):String {
		var parsed = parseStrictTimestamp(raw);
		if (parsed == null) {
			throw new PaymosValidationError(
				"Timestamp must be a canonical positive integer Unix seconds string (1..253402300799).",
				"timestamp"
			);
		}
		return raw;
	}

	/**
		Compute the lowercase 64-character hexadecimal SHA-256 digest of UTF-8 string `data`.
	**/
	public static function sha256Hex(data:String):String {
		return sha256HexBytes(Bytes.ofString(data == null ? "" : data, Encoding.UTF8));
	}

	/**
		Compute the lowercase 64-character hexadecimal SHA-256 digest of raw `bytes`.
	**/
	public static function sha256HexBytes(bytes:Bytes):String {
		return Sha256.make(bytes).toHex().toLowerCase();
	}

	/**
		Compute raw 32-byte HMAC-SHA256 digest using pure Haxe 4.3 stdlib.
	**/
	public static function hmacSha256Bytes(secretBytes:Bytes, messageBytes:Bytes):Bytes {
		return new Hmac(HashMethod.SHA256).make(secretBytes, messageBytes);
	}

	/**
		Compute lowercase hexadecimal HMAC-SHA256 of UTF-8 `message` under UTF-8 `secret`.
	**/
	public static function hmacSha256Hex(secret:String, message:String):String {
		var digest = hmacSha256Bytes(
			Bytes.ofString(secret, Encoding.UTF8),
			Bytes.ofString(message, Encoding.UTF8)
		);
		return digest.toHex().toLowerCase();
	}

	/**
		Compute standard Base64-encoded HMAC-SHA256 of UTF-8 `message` under UTF-8 `secret`.
	**/
	public static function hmacSha256Base64(secret:String, message:String):String {
		var digest = hmacSha256Bytes(
			Bytes.ofString(secret, Encoding.UTF8),
			Bytes.ofString(message, Encoding.UTF8)
		);
		return Base64.encode(digest, true);
	}

	/**
		Percent-encode UTF-8 string `value` per RFC 3986 (leaving only `A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`
		unencoded, and encoding all other UTF-8 bytes as uppercase `%XX`).
	**/
	public static function encodeRfc3986(value:String):String {
		var bytes = Bytes.ofString(value, Encoding.UTF8);
		var buf = new StringBuf();
		for (i in 0...bytes.length) {
			var b = bytes.get(i);
			var unreserved = (b >= 0x41 && b <= 0x5A)
				|| (b >= 0x61 && b <= 0x7A)
				|| (b >= 0x30 && b <= 0x39)
				|| b == 0x2D
				|| b == 0x2E
				|| b == 0x5F
				|| b == 0x7E;
			if (unreserved) {
				buf.addChar(b);
			} else {
				buf.addChar("%".code);
				buf.addChar(UPPER_HEX.charCodeAt((b >> 4) & 0x0F));
				buf.addChar(UPPER_HEX.charCodeAt(b & 0x0F));
			}
		}
		return buf.toString();
	}

	/**
		Build a deterministic RFC 3986 query string with a leading `?` when non-empty (or `""` when empty).
		Keys and repeated values are sorted lexicographically to match the Paymos signing contract.
	**/
	public static function buildQuery(params:Null<Array<QueryParam>>):String {
		if (params == null || params.length == 0) {
			return "";
		}
		var normalized:Array<QueryParam> = [];
		for (entry in params) {
			if (entry == null || entry.value == null) {
				continue;
			}
			if (entry.key == null || entry.key.length == 0 || hasControlChars(entry.key)) {
				throw new PaymosValidationError("Query parameter key must be non-empty without control characters.");
			}
			if (entry.value.length == 0 || hasControlChars(entry.value)) {
				throw new PaymosValidationError('Query parameter "${entry.key}" must be non-empty without control characters.', entry.key);
			}
			normalized.push({key: entry.key, value: entry.value});
		}
		if (normalized.length == 0) {
			return "";
		}
		normalized.sort((a, b) -> {
			if (a.key < b.key) {
				return -1;
			}
			if (a.key > b.key) {
				return 1;
			}
			if (a.value < b.value) {
				return -1;
			}
			if (a.value > b.value) {
				return 1;
			}
			return 0;
		});
		var parts:Array<String> = [];
		for (p in normalized) {
			parts.push(encodeRfc3986(p.key) + "=" + encodeRfc3986(p.value));
		}
		return "?" + parts.join("&");
	}

	/**
		Strictly validate a Merchant API path identifier (`^[A-Za-z0-9_-]{1,128}$`) before URL interpolation
		to prevent path traversal, query injection, and header splitting.
	**/
	public static function validatePathSegment(value:Null<String>, field:String = "id"):String {
		if (value == null || value.length == 0 || value.length > 128) {
			throw new PaymosValidationError('${field} must be 1 to 128 ASCII characters.', field);
		}
		if (hasControlChars(value) || !PATH_SEGMENT_RE.match(value)) {
			throw new PaymosValidationError('${field} contains invalid path characters (allowed: A-Z, a-z, 0-9, _, -).', field);
		}
		return value;
	}

	/**
		Build the canonical Paymos Merchant API v1 string-to-sign:
		`{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}`

		When `body` is empty (`""`), `body_hash` is the empty string `""` (never `sha256("")`),
		so bodyless requests sign a trailing newline with nothing after it.
	**/
	public static function buildStringToSign(
		timestamp:String,
		method:String,
		path:String,
		query:String = "",
		body:String = ""
	):String {
		var ts = validateTimestampString(timestamp);

		if (method == null || method.length == 0 || hasControlChars(method) || !ASCII_METHOD_RE.match(method)) {
			throw new PaymosValidationError("HTTP method must contain only ASCII letters.", "method");
		}
		var methodUp = method.toUpperCase();

		if (path == null
			|| path.length == 0
			|| !StringTools.startsWith(path, "/")
			|| hasControlChars(path)
			|| hasWhitespace(path)
			|| path.indexOf("?") >= 0
			|| path.indexOf("#") >= 0) {
			throw new PaymosValidationError("Request path must start with '/' and contain no whitespace, control chars, '?', or '#'.", "path");
		}

		var q = query == null ? "" : query;
		if (q.length > 0) {
			if (!StringTools.startsWith(q, "?")
				|| hasControlChars(q)
				|| hasWhitespace(q)
				|| q.indexOf("#") >= 0) {
				throw new PaymosValidationError("Non-empty query must start with '?' and contain no whitespace, control chars, or '#'.", "query");
			}
		}

		var b = body == null ? "" : body;
		var bodyBytes = Bytes.ofString(b, Encoding.UTF8);
		var bodyHash = bodyBytes.length == 0 ? "" : sha256HexBytes(bodyBytes);
		return ts + "\n" + methodUp + "\n" + path + "\n" + q + "\n" + bodyHash;
	}

	/**
		Compute the Base64-encoded HMAC-SHA256 request signature.
	**/
	public static function signRequest(
		apiSecret:String,
		timestamp:String,
		method:String,
		path:String,
		query:String = "",
		body:String = ""
	):String {
		var cleanSecret = PaymosConfig.validateApiSecret(apiSecret);
		var canonical = buildStringToSign(timestamp, method, path, query, body);
		return hmacSha256Base64(cleanSecret, canonical);
	}

	/**
		Compute the canonical `Authorization` header value (`HMAC-SHA256 {api_key}:{base64_signature}`).
	**/
	public static function authorizationHeader(
		apiKey:String,
		apiSecret:String,
		timestamp:String,
		method:String,
		path:String,
		query:String = "",
		body:String = ""
	):String {
		var cleanKey = PaymosConfig.validateApiKey(apiKey);
		var sig = signRequest(apiSecret, timestamp, method, path, query, body);
		return 'HMAC-SHA256 ${cleanKey}:${sig}';
	}

	/**
		Constant-time comparison of two `Bytes` buffers without short-circuiting on byte mismatches.
	**/
	public static function constantTimeEqualsBytes(a:Null<Bytes>, b:Null<Bytes>):Bool {
		if (a == null || b == null) {
			return false;
		}
		var lenA = a.length;
		var lenB = b.length;
		var maxLen = lenA > lenB ? lenA : lenB;
		var diff = lenA ^ lenB;
		for (i in 0...maxLen) {
			var ba = i < lenA ? a.get(i) : 0;
			var bb = i < lenB ? b.get(i) : 0;
			diff |= (ba ^ bb);
		}
		return diff == 0;
	}

	/**
		Constant-time comparison of two UTF-8 strings without short-circuiting.
	**/
	public static function constantTimeEquals(a:Null<String>, b:Null<String>):Bool {
		if (a == null || b == null) {
			return false;
		}
		return constantTimeEqualsBytes(
			Bytes.ofString(a, Encoding.UTF8),
			Bytes.ofString(b, Encoding.UTF8)
		);
	}

	@:allow(paymos)
	static function hasControlChars(s:String):Bool {
		var bytes = Bytes.ofString(s, Encoding.UTF8);
		for (i in 0...bytes.length) {
			var b = bytes.get(i);
			if (b < 0x20 || b == 0x7F) {
				return true;
			}
		}
		return false;
	}

	static function hasWhitespace(s:String):Bool {
		var bytes = Bytes.ofString(s, Encoding.UTF8);
		for (i in 0...bytes.length) {
			var b = bytes.get(i);
			if (b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D) {
				return true;
			}
		}
		return false;
	}
}
