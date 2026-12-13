package paymos;

import haxe.Exception;
import haxe.Json;
import haxe.io.Bytes;
import haxe.io.Encoding;

/**
	Single-field validation detail returned inside RFC 9457 `errors[]`.
**/
typedef ValidationFieldError = {
	var code:String;
	var field:String;
	var message:String;
}

/**
	Parsed RFC 9457 Problem Details envelope (`application/problem+json`).
**/
typedef ProblemDetails = {
	var type:String;
	var title:String;
	var status:Int;
	var detail:String;
	var code:String;
	var ?field:String;
	var ?errors:Array<ValidationFieldError>;
}

/**
	Base exception for all Paymos SDK errors.
**/
class PaymosError extends Exception {
	public final kind:String;

	public function new(message:String, kind:String = "paymos_error", ?previous:Exception) {
		super(message, previous);
		this.kind = kind;
	}

	/**
		Return `true` strictly when `value` is a JSON object (excluding `null`, `Array`, and `String`,
		since `Reflect.isObject(String)` returns `true` on Haxe targets).
	**/
	public static function isJsonObject(value:Dynamic):Bool {
		return value != null && Reflect.isObject(value) && !Std.isOfType(value, Array) && !Std.isOfType(value, String);
	}

	/**
		Replace any known secret values inside `text` with `[REDACTED]`.
	**/
	public static function redactSecrets(text:String, ?secrets:Array<String>):String {
		if (text == null || text.length == 0 || secrets == null || secrets.length == 0) {
			return text == null ? "" : text;
		}
		var out = text;
		for (secret in secrets) {
			if (secret != null && secret.length > 0) {
				out = StringTools.replace(out, secret, "[REDACTED]");
			}
		}
		return out;
	}
}

/**
	Raised when client or transport configuration is invalid (for example, non-HTTPS base URL or empty credentials).
**/
class PaymosConfigurationError extends PaymosError {
	public function new(message:String, ?previous:Exception) {
		super(message, "configuration", previous);
	}
}

/**
	Raised when caller-supplied parameters fail client-side validation before a request is sent.
**/
class PaymosValidationError extends PaymosError {
	public final field:Null<String>;

	public function new(message:String, ?field:String, ?previous:Exception) {
		super(message, "validation", previous);
		this.field = field;
	}
}

/**
	Base exception for webhook signature, timestamp, and payload verification failures.
**/
class PaymosWebhookError extends PaymosError {
	public function new(message:String, kind:String = "webhook", ?previous:Exception) {
		super(message, kind, previous);
	}
}

/**
	Raised when an `X-Webhook-Signature` header is missing, malformed, or does not match the payload.
**/
class PaymosSignatureMismatchError extends PaymosWebhookError {
	public function new(message:String = "Webhook signature does not match payload", ?previous:Exception) {
		super(message, "signature_mismatch", previous);
	}
}

/**
	Raised when a webhook timestamp falls outside the configured replay/future-skew tolerance window.
**/
class PaymosTimestampSkewError extends PaymosWebhookError {
	public function new(message:String = "Webhook timestamp is outside the allowed tolerance", ?previous:Exception) {
		super(message, "timestamp_skew", previous);
	}
}

/**
	Raised when the underlying HTTP transport fails (connection error, TLS error, or timeout).
**/
class PaymosTransportError extends PaymosError {
	public function new(message:String, ?previous:Exception) {
		super(message, "transport", previous);
	}
}

/**
	Structured error returned by the Paymos Merchant API for non-2xx HTTP responses,
	with RFC 9457 `ProblemDetails` parsing and `Retry-After` extraction.
**/
class PaymosApiError extends PaymosError {
	public static inline var MAX_RAW_BODY_BYTES:Int = 4096;

	public final status:Int;
	public final problem:Null<ProblemDetails>;
	public final code:String;
	public final field:Null<String>;
	public final detail:String;
	public final errors:Array<ValidationFieldError>;
	public final headers:Map<String, String>;
	public final retryAfterSeconds:Null<Int>;
	public final rawBody:String;

	public function new(
		status:Int,
		rawBody:String,
		?headers:Map<String, String>,
		kind:String = "api",
		?secretsToRedact:Array<String>,
		?nowUnix:Float
	) {
		var safeHeaders = normalizeHeaders(headers);
		var redactedBody = PaymosError.redactSecrets(rawBody == null ? "" : rawBody, secretsToRedact);
		// Parse RFC 9457 Problem Details from the full redacted body BEFORE truncating rawBody
		var parsed = parseProblem(status, redactedBody);
		var safeBody = truncateUtf8(redactedBody, MAX_RAW_BODY_BYTES);
		var resolvedCode = parsed != null ? parsed.code : "";
		var resolvedField = parsed != null ? parsed.field : null;
		var resolvedErrors = (parsed != null && parsed.errors != null) ? parsed.errors : [];
		var resolvedDetail = resolveDetail(parsed, resolvedCode, safeBody);
		var resolvedRetryAfter = parseRetryAfter(safeHeaders.get("retry-after"), nowUnix);

		super('Paymos API ${status}: ${resolvedDetail}', kind);
		this.status = status;
		this.problem = parsed;
		this.code = resolvedCode;
		this.field = resolvedField;
		this.detail = resolvedDetail;
		this.errors = resolvedErrors;
		this.headers = safeHeaders;
		this.retryAfterSeconds = resolvedRetryAfter;
		this.rawBody = safeBody;
	}

	/**
		Construct the most specific `PaymosApiError` subclass for an HTTP status code.
	**/
	public static function fromResponse(
		status:Int,
		rawBody:String,
		?headers:Map<String, String>,
		?secretsToRedact:Array<String>,
		?nowUnix:Float
	):PaymosApiError {
		return switch (status) {
			case 400: new PaymosApiValidationError(status, rawBody, headers, secretsToRedact, nowUnix);
			case 401: new PaymosAuthenticationError(status, rawBody, headers, secretsToRedact, nowUnix);
			case 403: new PaymosPermissionError(status, rawBody, headers, secretsToRedact, nowUnix);
			case 404: new PaymosNotFoundError(status, rawBody, headers, secretsToRedact, nowUnix);
			case 409: new PaymosConflictError(status, rawBody, headers, secretsToRedact, nowUnix);
			case 410: new PaymosGoneError(status, rawBody, headers, secretsToRedact, nowUnix);
			case 429: new PaymosRateLimitError(status, rawBody, headers, secretsToRedact, nowUnix);
			case 503: new PaymosUnavailableError(status, rawBody, headers, secretsToRedact, nowUnix);
			case _ if (status >= 500): new PaymosServerError(status, rawBody, headers, secretsToRedact, nowUnix);
			default: new PaymosApiError(status, rawBody, headers, "api", secretsToRedact, nowUnix);
		};
	}

	/**
		Parse an HTTP `Retry-After` header value (delta-seconds or IMF-fixdate) into non-negative seconds.
	**/
	public static function parseRetryAfter(value:Null<String>, ?nowUnix:Float):Null<Int> {
		if (value == null) {
			return null;
		}
		var trimmed = StringTools.trim(value);
		if (trimmed.length == 0) {
			return null;
		}
		if (~/^[0-9]+$/.match(trimmed)) {
			var parsed = Std.parseInt(trimmed);
			if (parsed == null || parsed < 0) {
				return null;
			}
			return parsed;
		}
		var httpDateUnix = parseHttpDateUnix(trimmed);
		if (httpDateUnix == null) {
			return null;
		}
		var current = nowUnix != null ? nowUnix : Math.ffloor(Date.now().getTime() / 1000.0);
		var diff = Math.fceil(httpDateUnix - current);
		if (diff <= 0.0) {
			return 0;
		}
		if (diff > 2147483647.0) {
			return 2147483647;
		}
		return Std.int(diff);
	}

	static function parseHttpDateUnix(raw:String):Null<Float> {
		// IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
		var re = ~/^[A-Za-z]{3}, +([0-9]{2}) +([A-Za-z]{3}) +([0-9]{4}) +([0-9]{2}):([0-9]{2}):([0-9]{2}) +GMT$/;
		if (!re.match(raw)) {
			return null;
		}
		var day = Std.parseInt(re.matched(1));
		var monthStr = re.matched(2).toLowerCase();
		var year = Std.parseInt(re.matched(3));
		var hour = Std.parseInt(re.matched(4));
		var minute = Std.parseInt(re.matched(5));
		var second = Std.parseInt(re.matched(6));
		if (day == null || year == null || hour == null || minute == null || second == null) {
			return null;
		}
		var month = switch (monthStr) {
			case "jan": 1;
			case "feb": 2;
			case "mar": 3;
			case "apr": 4;
			case "may": 5;
			case "jun": 6;
			case "jul": 7;
			case "aug": 8;
			case "sep": 9;
			case "oct": 10;
			case "nov": 11;
			case "dec": 12;
			default: -1;
		};
		if (month < 1 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59 || year < 1970) {
			return null;
		}
		// Howard Hinnant civil-from-days inverse for UTC epoch seconds (cross-target, timezone-independent)
		var y = month <= 2 ? year - 1 : year;
		var era = Math.floor(y / 400);
		var yoe = y - era * 400;
		var doy = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
		var doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
		var days = era * 146097 + doe - 719468;
		return days * 86400.0 + hour * 3600.0 + minute * 60.0 + second;
	}

	static function normalizeHeaders(?headers:Map<String, String>):Map<String, String> {
		var out = new Map<String, String>();
		if (headers != null) {
			for (k => v in headers) {
				if (k != null && v != null) {
					out.set(k.toLowerCase(), v);
				}
			}
		}
		return out;
	}

	static function truncateUtf8(text:String, maxBytes:Int):String {
		var bytes = Bytes.ofString(text, Encoding.UTF8);
		if (bytes.length <= maxBytes) {
			return text;
		}
		var end = maxBytes;
		// Avoid splitting a multi-byte UTF-8 sequence (continuation bytes: 10xxxxxx)
		while (end > 0 && (bytes.get(end) & 0xC0) == 0x80) {
			end--;
		}
		return bytes.sub(0, end).getString(0, end, Encoding.UTF8);
	}

	static function parseProblem(expectedStatus:Int, rawBody:String):Null<ProblemDetails> {
		if (rawBody == null || StringTools.trim(rawBody).length == 0) {
			return null;
		}
		var parsed:Dynamic = try {
			Json.parse(rawBody);
		} catch (_:Dynamic) {
			return null;
		};
		if (!PaymosError.isJsonObject(parsed)) {
			return null;
		}
		var typeVal:Dynamic = Reflect.field(parsed, "type");
		var titleVal:Dynamic = Reflect.field(parsed, "title");
		var statusVal:Dynamic = Reflect.field(parsed, "status");
		var detailVal:Dynamic = Reflect.field(parsed, "detail");
		var codeVal:Dynamic = Reflect.field(parsed, "code");

		if (!Std.isOfType(typeVal, String)
			|| !Std.isOfType(titleVal, String)
			|| !Std.isOfType(statusVal, Int)
			|| (cast statusVal : Int) != expectedStatus
			|| !Std.isOfType(detailVal, String)
			|| !Std.isOfType(codeVal, String)) {
			return null;
		}

		var fieldVal:Dynamic = Reflect.field(parsed, "field");
		var parsedField:Null<String> = Std.isOfType(fieldVal, String) ? (cast fieldVal : String) : null;

		var parsedErrors:Null<Array<ValidationFieldError>> = null;
		var errorsVal:Dynamic = Reflect.field(parsed, "errors");
		if (errorsVal != null && Std.isOfType(errorsVal, Array)) {
			var arr:Array<Dynamic> = cast errorsVal;
			var list:Array<ValidationFieldError> = [];
			for (entry in arr) {
				if (PaymosError.isJsonObject(entry)) {
					var eCode:Dynamic = Reflect.field(entry, "code");
					var eField:Dynamic = Reflect.field(entry, "field");
					var eMsg:Dynamic = Reflect.field(entry, "message");
					list.push({
						code: Std.isOfType(eCode, String) ? (cast eCode : String) : "",
						field: Std.isOfType(eField, String) ? (cast eField : String) : "",
						message: Std.isOfType(eMsg, String) ? (cast eMsg : String) : ""
					});
				}
			}
			parsedErrors = list;
		}

		var problem:ProblemDetails = {
			type: cast typeVal,
			title: cast titleVal,
			status: cast statusVal,
			detail: cast detailVal,
			code: cast codeVal
		};
		if (parsedField != null) {
			problem.field = parsedField;
		}
		if (parsedErrors != null) {
			problem.errors = parsedErrors;
		}
		return problem;
	}

	static function resolveDetail(problem:Null<ProblemDetails>, code:String, rawBody:String):String {
		if (problem != null && problem.detail != null && problem.detail.length > 0) {
			return problem.detail;
		}
		if (code.length > 0) {
			return code;
		}
		if (problem != null && problem.title != null && problem.title.length > 0) {
			return problem.title;
		}
		if (rawBody.length > 0) {
			return rawBody;
		}
		return "empty response";
	}
}

/** HTTP 400 validation error from the Paymos Merchant API. **/
class PaymosApiValidationError extends PaymosApiError {
	public function new(status:Int, rawBody:String, ?headers:Map<String, String>, ?secretsToRedact:Array<String>, ?nowUnix:Float) {
		super(status, rawBody, headers, "validation", secretsToRedact, nowUnix);
	}
}

/** HTTP 401 authentication error (absent, malformed, expired, or invalid HMAC signature). **/
class PaymosAuthenticationError extends PaymosApiError {
	public function new(
		status:Int,
		rawBody:String,
		?headers:Map<String, String>,
		?secretsToRedact:Array<String>,
		?nowUnix:Float,
		kind:String = "authentication"
	) {
		super(status, rawBody, headers, kind, secretsToRedact, nowUnix);
	}
}

/**
	HTTP 403 permission / policy refusal error.

	Deliberately extends `PaymosAuthenticationError` per the Paymos SDK conformance contract
	so existing authentication catch blocks continue to match while callers can distinguish
	key-scope or business-policy refusals (`payout_key_required`, `payment_key_required`,
	`whitelist_required`, `ip_allowlist_required`, `not_sandbox`, etc.) via `code`.
**/
class PaymosPermissionError extends PaymosAuthenticationError {
	public function new(status:Int, rawBody:String, ?headers:Map<String, String>, ?secretsToRedact:Array<String>, ?nowUnix:Float) {
		super(status, rawBody, headers, secretsToRedact, nowUnix, "permission");
	}
}

/** HTTP 404 resource not found error. **/
class PaymosNotFoundError extends PaymosApiError {
	public function new(status:Int, rawBody:String, ?headers:Map<String, String>, ?secretsToRedact:Array<String>, ?nowUnix:Float) {
		super(status, rawBody, headers, "not_found", secretsToRedact, nowUnix);
	}
}

/** HTTP 409 conflict error (for example, idempotency mismatch or invalid state transition). **/
class PaymosConflictError extends PaymosApiError {
	public function new(status:Int, rawBody:String, ?headers:Map<String, String>, ?secretsToRedact:Array<String>, ?nowUnix:Float) {
		super(status, rawBody, headers, "conflict", secretsToRedact, nowUnix);
	}
}

/** HTTP 410 gone error. **/
class PaymosGoneError extends PaymosApiError {
	public function new(status:Int, rawBody:String, ?headers:Map<String, String>, ?secretsToRedact:Array<String>, ?nowUnix:Float) {
		super(status, rawBody, headers, "gone", secretsToRedact, nowUnix);
	}
}

/** HTTP 429 rate-limit exceeded error (check `retryAfterSeconds`). **/
class PaymosRateLimitError extends PaymosApiError {
	public function new(status:Int, rawBody:String, ?headers:Map<String, String>, ?secretsToRedact:Array<String>, ?nowUnix:Float) {
		super(status, rawBody, headers, "rate_limit", secretsToRedact, nowUnix);
	}
}

/** HTTP 5xx server error. **/
class PaymosServerError extends PaymosApiError {
	public function new(
		status:Int,
		rawBody:String,
		?headers:Map<String, String>,
		?secretsToRedact:Array<String>,
		?nowUnix:Float,
		kind:String = "server"
	) {
		super(status, rawBody, headers, kind, secretsToRedact, nowUnix);
	}
}

/** HTTP 503 service unavailable error. **/
class PaymosUnavailableError extends PaymosServerError {
	public function new(status:Int, rawBody:String, ?headers:Map<String, String>, ?secretsToRedact:Array<String>, ?nowUnix:Float) {
		super(status, rawBody, headers, secretsToRedact, nowUnix, "unavailable");
	}
}
