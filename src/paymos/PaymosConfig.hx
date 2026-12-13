package paymos;

import haxe.io.Bytes;
import haxe.io.Encoding;
import paymos.Errors.PaymosConfigurationError;

/**
	Immutable, hardened configuration for `PaymosClient`.

	Enforces strict public `https://` base URLs (no cleartext `http://`, embedded credentials,
	query/fragment, non-root paths, control characters, loopback/private/reserved IPs, or internal
	hostnames). Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`)
	credentials share `https://api.paymos.io`.
**/
class PaymosConfig {
	public static inline var SDK_VERSION:String = "1.0.0";
	public static inline var DEFAULT_BASE_URL:String = "https://api.paymos.io";
	public static inline var DEFAULT_USER_AGENT:String = "paymos-haxe/1.0.0";
	public static inline var DEFAULT_TIMEOUT_SECONDS:Float = 30.0;
	public static inline var MAX_TIMEOUT_SECONDS:Float = 300.0;
	public static inline var DEFAULT_MAX_RETRIES:Int = 2;
	public static inline var MAX_RETRIES_LIMIT:Int = 10;
	public static inline var DEFAULT_BASE_DELAY_MS:Int = 150;
	public static inline var MAX_BASE_DELAY_MS:Int = 60000;
	public static inline var MAX_RETRY_DELAY_SECONDS:Float = 60.0;
	public static inline var DEFAULT_MAX_PAGES:Int = 100;
	public static inline var MAX_RESPONSE_BODY_BYTES:Int = 10485760;

	public final apiKey:String;
	final apiSecret:String;
	public final baseUrl:String;
	public final timeoutSeconds:Float;
	public final maxRetries:Int;
	public final baseDelayMs:Int;
	public final userAgent:String;

	public function new(
		apiKey:String,
		apiSecret:String,
		?baseUrl:String,
		timeoutSeconds:Float = DEFAULT_TIMEOUT_SECONDS,
		maxRetries:Int = DEFAULT_MAX_RETRIES,
		baseDelayMs:Int = DEFAULT_BASE_DELAY_MS,
		?userAgent:String
	) {
		this.apiKey = validateApiKey(apiKey);
		this.apiSecret = validateApiSecret(apiSecret);
		this.baseUrl = validateBaseUrl(baseUrl == null || StringTools.trim(baseUrl).length == 0 ? DEFAULT_BASE_URL : baseUrl);

		if (Math.isNaN(timeoutSeconds) || !Math.isFinite(timeoutSeconds) || timeoutSeconds <= 0 || timeoutSeconds > MAX_TIMEOUT_SECONDS) {
			throw new PaymosConfigurationError('timeoutSeconds must be in (0, ${MAX_TIMEOUT_SECONDS}].');
		}
		if (maxRetries < 0 || maxRetries > MAX_RETRIES_LIMIT) {
			throw new PaymosConfigurationError('maxRetries must be in [0, ${MAX_RETRIES_LIMIT}].');
		}
		if (baseDelayMs < 0 || baseDelayMs > MAX_BASE_DELAY_MS) {
			throw new PaymosConfigurationError('baseDelayMs must be in [0, ${MAX_BASE_DELAY_MS}].');
		}

		var ua = userAgent == null ? DEFAULT_USER_AGENT : StringTools.trim(userAgent);
		if (ua.length == 0 || !isPrintableAscii(ua)) {
			throw new PaymosConfigurationError("userAgent must be non-empty printable ASCII without control characters.");
		}

		this.timeoutSeconds = timeoutSeconds;
		this.maxRetries = maxRetries;
		this.baseDelayMs = baseDelayMs;
		this.userAgent = ua;
	}

	/** Return the API secret for internal request signing. Never log or serialize this value. **/
	@:allow(paymos)
	public function getApiSecret():String {
		return apiSecret;
	}

	/** Return `true` when `apiKey` is a Sandbox credential (`pk_test_*` or `rk_test_*`). **/
	public function isSandboxKey():Bool {
		return StringTools.startsWith(apiKey, "pk_test_") || StringTools.startsWith(apiKey, "rk_test_");
	}

	/** Return `true` when `apiKey` is a Payment credential (`pk_live_*` or `pk_test_*`). **/
	public function isPaymentKey():Bool {
		return StringTools.startsWith(apiKey, "pk_live_") || StringTools.startsWith(apiKey, "pk_test_");
	}

	/** Return `true` when `apiKey` is a Payout credential (`rk_live_*` or `rk_test_*`). **/
	public function isPayoutKey():Bool {
		return StringTools.startsWith(apiKey, "rk_live_") || StringTools.startsWith(apiKey, "rk_test_");
	}

	/** Safe string representation that strictly redacts `apiSecret`. **/
	public function toString():String {
		return 'PaymosConfig(baseUrl=${baseUrl}, apiKey=${maskApiKey(apiKey)}, apiSecret=[REDACTED])';
	}

	static function maskApiKey(key:String):String {
		if (key.length <= 12) {
			return "[REDACTED]";
		}
		return key.substr(0, 8) + "..." + key.substr(key.length - 4);
	}

	/** Validate an API key (`pk_*` or `rk_*`): non-empty visible ASCII without `:`, whitespace, or control chars. **/
	public static function validateApiKey(raw:Null<String>):String {
		if (raw == null || raw.length == 0) {
			throw new PaymosConfigurationError("apiKey is required.");
		}
		if (!isVisibleAscii(raw) || raw.indexOf(":") >= 0) {
			throw new PaymosConfigurationError("apiKey must be non-empty visible ASCII without ':', whitespace, or control characters.");
		}
		return raw;
	}

	/** Validate an API secret (`sk_*`): non-empty visible ASCII without whitespace or control chars. **/
	public static function validateApiSecret(raw:Null<String>):String {
		if (raw == null || raw.length == 0) {
			throw new PaymosConfigurationError("apiSecret is required.");
		}
		if (!isVisibleAscii(raw)) {
			throw new PaymosConfigurationError("apiSecret must be non-empty visible ASCII without whitespace or control characters.");
		}
		return raw;
	}

	/**
		Strictly validate `raw` as a public HTTPS origin (`https://host[:port]`).

		Rejects:
		- non-`https://` schemes (including `http://`, `file://`, `javascript:`)
		- control characters, CRLF, whitespace, backslashes
		- embedded userinfo (`user:pass@`)
		- query strings (`?`), fragments (`#`), and non-root paths
		- malformed or out-of-range ports
		- `localhost`, internal hostnames (`*.local`, `*.localhost`, `*.localdomain`, `*.internal`, `metadata*`)
		- loopback, private, link-local, carrier-grade NAT, documentation, multicast, or malformed IPv4/IPv6 literals
	**/
	public static function validateBaseUrl(raw:Null<String>):String {
		if (raw == null) {
			throw new PaymosConfigurationError("baseUrl is required.");
		}
		if (hasControlChars(raw)) {
			throw new PaymosConfigurationError("baseUrl must not contain control characters.");
		}
		var trimmed = StringTools.trim(raw);
		if (trimmed.length == 0) {
			throw new PaymosConfigurationError("baseUrl must not be empty.");
		}
		if (trimmed != raw) {
			throw new PaymosConfigurationError("baseUrl must not contain leading or trailing whitespace.");
		}

		// Strip at most a single trailing slash (baseUrl must be an origin without a path)
		var normalized = trimmed;
		if (StringTools.endsWith(normalized, "/") && normalized.length > "https://".length) {
			normalized = normalized.substr(0, normalized.length - 1);
		}

		var lower = normalized.toLowerCase();
		if (!StringTools.startsWith(lower, "https://")) {
			throw new PaymosConfigurationError("baseUrl must use the https:// scheme.");
		}

		var rest = normalized.substr("https://".length);
		if (rest.length == 0) {
			throw new PaymosConfigurationError("baseUrl must specify a host.");
		}
		if (rest.indexOf("?") >= 0
			|| rest.indexOf("#") >= 0
			|| rest.indexOf("\\") >= 0
			|| rest.indexOf(" ") >= 0
			|| rest.indexOf("/") >= 0) {
			throw new PaymosConfigurationError("baseUrl must be an HTTPS origin without path, query, fragment, backslash, or whitespace.");
		}

		var authority = rest;
		if (authority.indexOf("@") >= 0) {
			throw new PaymosConfigurationError("baseUrl must not embed userinfo credentials.");
		}

		var host:String;
		var portStr:String = "";
		var isIpv6Literal = false;

		if (authority.charCodeAt(0) == "[".code) {
			isIpv6Literal = true;
			var closeIdx = authority.indexOf("]");
			if (closeIdx <= 1) {
				throw new PaymosConfigurationError("baseUrl contains malformed IPv6 host.");
			}
			host = authority.substr(1, closeIdx - 1).toLowerCase();
			var tail = authority.substr(closeIdx + 1);
			if (tail.length > 0) {
				if (tail.charCodeAt(0) != ":".code || tail.length == 1) {
					throw new PaymosConfigurationError("baseUrl contains invalid port.");
				}
				portStr = tail.substr(1);
			}
			var groups = parseIpv6Groups(host);
			if (groups == null || isNonPublicIpv6Groups(groups)) {
				throw new PaymosConfigurationError("baseUrl must not target malformed, loopback, private, link-local, Teredo, 6to4, or reserved IPv6 addresses.");
			}
			throw new PaymosConfigurationError("baseUrl must use a public DNS hostname (bracketed IPv6 literals are not supported by Haxe sys.Http).");
		} else {
			var lastColon = authority.lastIndexOf(":");
			if (lastColon >= 0) {
				if (authority.indexOf(":") != lastColon) {
					throw new PaymosConfigurationError("baseUrl contains malformed host/port.");
				}
				host = authority.substr(0, lastColon).toLowerCase();
				portStr = authority.substr(lastColon + 1);
				if (portStr.length == 0) {
					throw new PaymosConfigurationError("baseUrl contains empty port.");
				}
			} else {
				host = authority.toLowerCase();
			}

			if (host.length == 0 || host.length > 253) {
				throw new PaymosConfigurationError("baseUrl host must be 1..253 characters.");
			}
			if (StringTools.endsWith(host, ".")) {
				throw new PaymosConfigurationError("baseUrl host must not have trailing dots.");
			}
			if (isAllNumericOrHexLabels(host)) {
				if (isNonPublicIpv4Literal(host)) {
					throw new PaymosConfigurationError("baseUrl must not target loopback, private, link-local, documentation, or reserved IPv4 addresses.");
				}
			} else {
				if (!isValidPublicDnsHostname(host)) {
					throw new PaymosConfigurationError("baseUrl host must be a valid multi-label RFC 1123 public DNS hostname.");
				}
				if (host == "metadata.google.internal"
					|| host == "home.arpa"
					|| StringTools.endsWith(host, ".localhost")
					|| StringTools.endsWith(host, ".local")
					|| StringTools.endsWith(host, ".localdomain")
					|| StringTools.endsWith(host, ".internal")
					|| StringTools.endsWith(host, ".home.arpa")) {
					throw new PaymosConfigurationError("baseUrl must not target localhost or internal hostnames.");
				}
			}
		}

		if (portStr.length > 0) {
			if (portStr.length > 5 || !~/^[0-9]+$/.match(portStr)) {
				throw new PaymosConfigurationError("baseUrl port must be a valid integer in 1..65535.");
			}
			var port = Std.parseInt(portStr);
			if (port == null || port < 1 || port > 65535) {
				throw new PaymosConfigurationError("baseUrl port out of range (1..65535).");
			}
		}

		// Return canonicalized scheme, lowercase host, and optional numeric port
		return "https://" + (isIpv6Literal ? '[${host}]' : host) + (portStr.length > 0 ? ':${portStr}' : "");
	}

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

	static function isVisibleAscii(s:String):Bool {
		var bytes = Bytes.ofString(s, Encoding.UTF8);
		if (bytes.length == 0) {
			return false;
		}
		for (i in 0...bytes.length) {
			var b = bytes.get(i);
			if (b < 0x21 || b > 0x7E) {
				return false;
			}
		}
		return true;
	}

	static function isPrintableAscii(s:String):Bool {
		var bytes = Bytes.ofString(s, Encoding.UTF8);
		if (bytes.length == 0) {
			return false;
		}
		for (i in 0...bytes.length) {
			var b = bytes.get(i);
			if (b < 0x20 || b > 0x7E) {
				return false;
			}
		}
		return true;
	}

	static final RFC1123_LABEL_RE = ~/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

	static function isValidPublicDnsHostname(host:String):Bool {
		if (host.length == 0 || host.length > 253 || host.indexOf(".") < 0) {
			return false;
		}
		var labels = host.split(".");
		if (labels.length < 2) {
			return false;
		}
		for (label in labels) {
			if (!RFC1123_LABEL_RE.match(label)) {
				return false;
			}
		}
		// Reject all-numeric TLD (RFC 1123 / ICANN)
		if (isNumericOrHexLabel(labels[labels.length - 1])) {
			return false;
		}
		return true;
	}

	static function isAllNumericOrHexLabels(host:String):Bool {
		var parts = host.split(".");
		if (parts.length == 0) {
			return false;
		}
		for (part in parts) {
			if (!isNumericOrHexLabel(part)) {
				return false;
			}
		}
		return true;
	}

	static function isNumericOrHexLabel(label:String):Bool {
		if (label.length == 0) {
			return false;
		}
		if (label.length > 2 && label.charCodeAt(0) == "0".code && (label.charCodeAt(1) == "x".code || label.charCodeAt(1) == "X".code)) {
			for (i in 2...label.length) {
				var c = label.charCodeAt(i);
				var hex = (c >= "0".code && c <= "9".code)
					|| (c >= "a".code && c <= "f".code)
					|| (c >= "A".code && c <= "F".code);
				if (!hex) {
					return false;
				}
			}
			return true;
		}
		for (i in 0...label.length) {
			var c = label.charCodeAt(i);
			if (c < "0".code || c > "9".code) {
				return false;
			}
		}
		return true;
	}

	static function isNonPublicIpv4Literal(host:String):Bool {
		var parts = host.split(".");
		if (parts.length == 0) {
			return true;
		}
		for (part in parts) {
			if (!isNumericOrHexLabel(part)) {
				return false;
			}
		}
		// Reject short-form IPv4 (e.g. 127.1, 2130706433) and hex/octal octets
		if (parts.length != 4) {
			return true;
		}
		var octets:Array<Int> = [];
		for (part in parts) {
			if (part.length == 0 || part.length > 3 || (part.length > 1 && part.charCodeAt(0) == "0".code)) {
				return true;
			}
			var val = 0;
			for (i in 0...part.length) {
				var c = part.charCodeAt(i);
				if (c < "0".code || c > "9".code) {
					return true;
				}
				val = val * 10 + (c - "0".code);
			}
			if (val > 255) {
				return true;
			}
			octets.push(val);
		}
		var b0 = octets[0];
		var b1 = octets[1];
		var b2 = octets[2];
		return b0 == 0
			|| b0 == 10
			|| (b0 == 100 && (b1 & 0xC0) == 64)
			|| b0 == 127
			|| (b0 == 169 && b1 == 254)
			|| (b0 == 172 && b1 >= 16 && b1 <= 31)
			|| (b0 == 192 && b1 == 0 && b2 == 0)
			|| (b0 == 192 && b1 == 0 && b2 == 2)
			|| (b0 == 192 && b1 == 88 && b2 == 99)
			|| (b0 == 192 && b1 == 168)
			|| (b0 == 198 && (b1 == 18 || b1 == 19))
			|| (b0 == 198 && b1 == 51 && b2 == 100)
			|| (b0 == 203 && b1 == 0 && b2 == 113)
			|| b0 >= 224;
	}

	static function parseIpv6Groups(host:String):Null<Array<Int>> {
		if (host.length == 0 || host.indexOf(".") >= 0 || host.indexOf("%") >= 0) {
			return null;
		}
		var parsePart = function(part:String):Null<Array<Int>> {
			var dst:Array<Int> = [];
			if (part.length == 0) {
				return dst;
			}
			for (seg in part.split(":")) {
				if (seg.length == 0 || seg.length > 4) {
					return null;
				}
				var val = 0;
				for (i in 0...seg.length) {
					var c = seg.charCodeAt(i);
					var d:Int;
					if (c >= "0".code && c <= "9".code) {
						d = c - "0".code;
					} else if (c >= "a".code && c <= "f".code) {
						d = 10 + (c - "a".code);
					} else if (c >= "A".code && c <= "F".code) {
						d = 10 + (c - "A".code);
					} else {
						return null;
					}
					val = (val << 4) | d;
				}
				dst.push(val);
			}
			return dst;
		};

		var dbl = host.indexOf("::");
		if (dbl < 0) {
			var all = parsePart(host);
			if (all == null || all.length != 8) {
				return null;
			}
			return all;
		}
		var rightStr = host.substr(dbl + 2);
		if (rightStr.indexOf("::") >= 0) {
			return null;
		}
		var left = parsePart(host.substr(0, dbl));
		var right = parsePart(rightStr);
		if (left == null || right == null || left.length + right.length >= 8) {
			return null;
		}
		var groups = [0, 0, 0, 0, 0, 0, 0, 0];
		for (i in 0...left.length) {
			groups[i] = left[i];
		}
		var offset = 8 - right.length;
		for (i in 0...right.length) {
			groups[offset + i] = right[i];
		}
		return groups;
	}

	static function isNonPublicIpv6Groups(g:Array<Int>):Bool {
		var first4Zero = g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0;
		if (first4Zero && g[4] == 0 && (g[5] == 0 || g[5] == 0xFFFF)) {
			return true;
		}
		if (first4Zero && g[4] == 0xFFFF && g[5] == 0) {
			return true;
		}
		if (g[0] == 0x0064 && g[1] == 0xFF9B) {
			return true;
		}
		if ((g[0] & 0xFFC0) == 0xFE80 || (g[0] & 0xFFC0) == 0xFEC0) {
			return true;
		}
		if ((g[0] & 0xFE00) == 0xFC00 || (g[0] & 0xFF00) == 0xFF00) {
			return true;
		}
		// Teredo (2001::/32), Documentation (2001:db8::/32), Benchmarking (2001:2::/48), ORCHID (2001:10::/28, 2001:20::/28)
		if (g[0] == 0x2001 && (g[1] == 0x0000 || g[1] == 0x0002 || g[1] == 0x0DB8 || (g[1] & 0xFFF0) == 0x0010 || (g[1] & 0xFFF0) == 0x0020)) {
			return true;
		}
		// 6to4 (2002::/16)
		if (g[0] == 0x2002) {
			return true;
		}
		if (g[0] == 0x0100 && g[1] == 0 && g[2] == 0 && g[3] == 0) {
			return true;
		}
		return false;
	}
}
