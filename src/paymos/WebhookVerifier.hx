package paymos;

import haxe.DynamicAccess;
import haxe.Json;
import haxe.ds.ReadOnlyArray;
import haxe.io.Bytes;
import haxe.io.BytesBuffer;
import haxe.io.Encoding;
import paymos.Errors.PaymosConfigurationError;
import paymos.Errors.PaymosError;
import paymos.Errors.PaymosSignatureMismatchError;
import paymos.Errors.PaymosTimestampSkewError;
import paymos.Errors.PaymosWebhookError;
import paymos.Models.WebhookEvent;

/**
	All 18 official Paymos webhook event types across Invoices (9), Withdrawals (6),
	and Payment Channels (3).
**/
class WebhookEventTypes {
	// Invoice events (9)
	public static inline var INVOICE_AWAITING_PAYMENT:String = "invoice.awaiting_payment";
	public static inline var INVOICE_CONFIRMING:String = "invoice.confirming";
	public static inline var INVOICE_PAID:String = "invoice.paid";
	public static inline var INVOICE_PAID_OVER:String = "invoice.paid_over";
	public static inline var INVOICE_UNDERPAID:String = "invoice.underpaid";
	public static inline var INVOICE_UNDERPAID_WAITING:String = "invoice.underpaid_waiting";
	public static inline var INVOICE_EXPIRED:String = "invoice.expired";
	public static inline var INVOICE_CANCELLED:String = "invoice.cancelled";
	public static inline var INVOICE_PAID_LATE:String = "invoice.paid_late";

	// Withdrawal events (6)
	public static inline var WITHDRAWAL_CREATED:String = "withdrawal.created";
	public static inline var WITHDRAWAL_PROCESSING:String = "withdrawal.processing";
	public static inline var WITHDRAWAL_COMPLETED:String = "withdrawal.completed";
	public static inline var WITHDRAWAL_FAILED:String = "withdrawal.failed";
	public static inline var WITHDRAWAL_CANCELLED:String = "withdrawal.cancelled";
	public static inline var WITHDRAWAL_COMPLETION_REWOUND:String = "withdrawal.completion_rewound";

	// Payment Channel deposit events (3)
	public static inline var PAYMENT_CHANNEL_DEPOSIT_CONFIRMING:String = "payment_channel.deposit.confirming";
	public static inline var PAYMENT_CHANNEL_DEPOSIT_CONFIRMED:String = "payment_channel.deposit.confirmed";
	public static inline var PAYMENT_CHANNEL_DEPOSIT_REORGED:String = "payment_channel.deposit.reorged";

	/** Exact 18 official Paymos webhook event types (immutable view). **/
	public static final ALL:ReadOnlyArray<String> = [
		INVOICE_AWAITING_PAYMENT,
		INVOICE_CONFIRMING,
		INVOICE_PAID,
		INVOICE_PAID_OVER,
		INVOICE_UNDERPAID,
		INVOICE_UNDERPAID_WAITING,
		INVOICE_EXPIRED,
		INVOICE_CANCELLED,
		INVOICE_PAID_LATE,
		WITHDRAWAL_CREATED,
		WITHDRAWAL_PROCESSING,
		WITHDRAWAL_COMPLETED,
		WITHDRAWAL_FAILED,
		WITHDRAWAL_CANCELLED,
		WITHDRAWAL_COMPLETION_REWOUND,
		PAYMENT_CHANNEL_DEPOSIT_CONFIRMING,
		PAYMENT_CHANNEL_DEPOSIT_CONFIRMED,
		PAYMENT_CHANNEL_DEPOSIT_REORGED
	];

	/** Return `true` if `eventType` is one of the 18 official Paymos webhook event types. **/
	public static function isKnown(eventType:Null<String>):Bool {
		if (eventType == null || eventType.length == 0) {
			return false;
		}
		return ALL.indexOf(eventType) >= 0;
	}
}

/**
	Fail-closed verifier for Paymos webhook deliveries (`X-Webhook-Signature: t={ts},v1={hex}`).

	Guarantees:
	- Verifies exact raw UTF-8 payload bytes BEFORE parsing JSON (`verifyBytes` / `assertValidBytes` / `constructEventBytes`,
	  plus string overloads `verify` / `assertValid` / `constructEvent`).
	- Supports dual-`v1=` signature headers during 24-hour webhook secret rotation and multi-secret receiver lists.
	- Enforces strict positive integer Unix timestamps and bounded replay/future-skew tolerance (default `300` seconds).
	- Uses constant-time byte comparison (`Signer.constantTimeEquals`) without short-circuiting.
	- Validates all 18 official Paymos webhook event types (`WebhookEventTypes.ALL`) with optional strict mode.
	- Never exposes webhook secrets in `toString()` or thrown exceptions.
**/
class WebhookVerifier {
	/** Canonical webhook signature HTTP header name. **/
	public static inline var SIGNATURE_HEADER:String = "X-Webhook-Signature";

	/** Delivery identifier header (logging only; always deduplicate on verified `event_id`). **/
	public static inline var ID_HEADER:String = "X-Webhook-Id";

	/** Delivery timestamp header. **/
	public static inline var TIMESTAMP_HEADER:String = "X-Webhook-Timestamp";

	public static inline var DEFAULT_TOLERANCE_SECONDS:Int = 300;
	public static inline var MAX_BODY_BYTES:Int = 1048576;
	public static inline var MAX_HEADER_BYTES:Int = 4096;
	public static inline var MAX_HEADER_SEGMENTS:Int = 32;
	public static inline var MAX_V1_SIGNATURES:Int = 16;

	static final HEX64_RE = ~/^[0-9a-fA-F]{64}$/;

	final secrets:Array<String>;
	public final toleranceSeconds:Int;
	public final strictEventTypes:Bool;
	final clock:() -> Float;

	public function new(
		secret:String,
		toleranceSeconds:Int = DEFAULT_TOLERANCE_SECONDS,
		?clock:() -> Float,
		strictEventTypes:Bool = false
	) {
		this.secrets = [validateSecret(secret)];
		if (toleranceSeconds < 0) {
			throw new PaymosConfigurationError("Webhook toleranceSeconds must be non-negative.");
		}
		this.toleranceSeconds = toleranceSeconds;
		this.strictEventTypes = strictEventTypes;
		this.clock = clock != null ? clock : () -> Math.ffloor(Date.now().getTime() / 1000.0);
	}

	/**
		Create a verifier configured with multiple active webhook secrets (for receiver-side rotation).
	**/
	public static function withSecrets(
		secrets:Array<String>,
		toleranceSeconds:Int = DEFAULT_TOLERANCE_SECONDS,
		?clock:() -> Float,
		strictEventTypes:Bool = false
	):WebhookVerifier {
		if (secrets == null || secrets.length == 0) {
			throw new PaymosConfigurationError("At least one webhook secret is required.");
		}
		var verifier = new WebhookVerifier(secrets[0], toleranceSeconds, clock, strictEventTypes);
		for (i in 1...secrets.length) {
			verifier.secrets.push(validateSecret(secrets[i]));
		}
		return verifier;
	}

	static function validateSecret(raw:Null<String>):String {
		if (raw == null || raw.length == 0) {
			throw new PaymosConfigurationError("Webhook secret must be a non-empty string.");
		}
		if (raw != StringTools.trim(raw)) {
			throw new PaymosConfigurationError("Webhook secret must not contain leading or trailing whitespace.");
		}
		if (Signer.hasControlChars(raw)) {
			throw new PaymosConfigurationError("Webhook secret must not contain control characters.");
		}
		return raw;
	}

	static function buildSignedPayloadBytes(timestampStr:String, rawBodyBytes:Bytes):Bytes {
		var prefix = Bytes.ofString(timestampStr + ".", Encoding.UTF8);
		var buf = new BytesBuffer();
		buf.addBytes(prefix, 0, prefix.length);
		buf.addBytes(rawBodyBytes, 0, rawBodyBytes.length);
		return buf.getBytes();
	}

	/**
		Compute the lowercase 64-char hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBodyBytes}`.
	**/
	public static function computeSignatureBytes(secret:String, timestamp:Float, rawBodyBytes:Null<Bytes>):String {
		var cleanSecret = validateSecret(secret);
		var tsStr = Signer.formatTimestamp(timestamp);
		var body = rawBodyBytes == null ? Bytes.alloc(0) : rawBodyBytes;
		var signedBytes = buildSignedPayloadBytes(tsStr, body);
		return Signer.hmacSha256Bytes(Bytes.ofString(cleanSecret, Encoding.UTF8), signedBytes).toHex().toLowerCase();
	}

	/**
		Compute the lowercase 64-char hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
	**/
	public static function computeSignature(secret:String, timestamp:Float, rawBody:String):String {
		return computeSignatureBytes(secret, timestamp, Bytes.ofString(rawBody == null ? "" : rawBody, Encoding.UTF8));
	}

	/**
		Verify `signatureHeader` against exact raw `Bytes`, returning `true` when valid and `false`
		on signature mismatch or timestamp skew.
	**/
	public function verifyBytes(signatureHeader:Null<String>, rawBodyBytes:Null<Bytes>, ?nowUnix:Float):Bool {
		return try {
			assertValidBytes(signatureHeader, rawBodyBytes, nowUnix);
			true;
		} catch (_:PaymosWebhookError) {
			false;
		};
	}

	/**
		Verify `signatureHeader` against UTF-8 `rawBody`, returning `true` when valid and `false`
		on signature mismatch or timestamp skew.
	**/
	public function verify(signatureHeader:Null<String>, rawBody:Null<String>, ?nowUnix:Float):Bool {
		if (rawBody == null) {
			return false;
		}
		return verifyBytes(signatureHeader, Bytes.ofString(rawBody, Encoding.UTF8), nowUnix);
	}

	/**
		Verify `signatureHeader` against exact raw `Bytes` and throw a typed `PaymosWebhookError`
		(`PaymosSignatureMismatchError` or `PaymosTimestampSkewError`) if invalid.
	**/
	public function assertValidBytes(signatureHeader:Null<String>, rawBodyBytes:Null<Bytes>, ?nowUnix:Float):Void {
		if (rawBodyBytes == null) {
			throw new PaymosSignatureMismatchError("Raw webhook body must not be null.");
		}
		if (rawBodyBytes.length > MAX_BODY_BYTES) {
			throw new PaymosWebhookError('Webhook payload exceeds maximum allowed size (${MAX_BODY_BYTES} bytes).');
		}

		var parsed = parseHeader(signatureHeader);
		var current = nowUnix != null ? nowUnix : clock();
		if (Math.isNaN(current) || !Math.isFinite(current) || current < 0.0) {
			throw new PaymosTimestampSkewError("Current clock timestamp is invalid.");
		}
		var diff = Math.abs(current - parsed.timestamp);
		if (diff > toleranceSeconds) {
			throw new PaymosTimestampSkewError("Webhook timestamp is outside the allowed tolerance.");
		}

		var signedBytes = buildSignedPayloadBytes(parsed.timestampStr, rawBodyBytes);
		var matched = false;
		// Evaluate all secrets and v1 candidates without short-circuiting
		for (secret in secrets) {
			var expected = Signer.hmacSha256Bytes(Bytes.ofString(secret, Encoding.UTF8), signedBytes).toHex().toLowerCase();
			for (candidate in parsed.signatures) {
				if (Signer.constantTimeEquals(expected, candidate)) {
					matched = true;
				}
			}
		}
		if (!matched) {
			throw new PaymosSignatureMismatchError("Webhook signature does not match payload.");
		}
	}

	/**
		Verify `signatureHeader` against UTF-8 `rawBody` and throw a typed `PaymosWebhookError` if invalid.
	**/
	public function assertValid(signatureHeader:Null<String>, rawBody:Null<String>, ?nowUnix:Float):Void {
		if (rawBody == null) {
			throw new PaymosSignatureMismatchError("Raw webhook body must not be null.");
		}
		assertValidBytes(signatureHeader, Bytes.ofString(rawBody, Encoding.UTF8), nowUnix);
	}

	/**
		Verify the webhook signature over exact raw `Bytes` BEFORE decoding UTF-8/JSON, then parse
		and validate the JSON event envelope.
	**/
	public function constructEventBytes(
		signatureHeader:Null<String>,
		rawBodyBytes:Null<Bytes>,
		?nowUnix:Float,
		?requireKnownEventType:Null<Bool>
	):WebhookEvent {
		assertValidBytes(signatureHeader, rawBodyBytes, nowUnix);

		var rawText = rawBodyBytes.length == 0 ? "" : rawBodyBytes.getString(0, rawBodyBytes.length, Encoding.UTF8);
		return parseEnvelope(rawText, requireKnownEventType);
	}

	/**
		Verify the webhook signature over `rawBody` first, then parse and validate the JSON event envelope.
	**/
	public function constructEvent(
		signatureHeader:Null<String>,
		rawBody:Null<String>,
		?nowUnix:Float,
		?requireKnownEventType:Null<Bool>
	):WebhookEvent {
		assertValid(signatureHeader, rawBody, nowUnix);
		return parseEnvelope(rawBody, requireKnownEventType);
	}

	function parseEnvelope(rawBody:String, ?requireKnownEventType:Null<Bool>):WebhookEvent {
		var parsed:Dynamic = try {
			Json.parse(rawBody);
		} catch (_:Dynamic) {
			throw new PaymosWebhookError("Webhook payload is invalid JSON.");
		};
		if (!PaymosError.isJsonObject(parsed)) {
			throw new PaymosWebhookError("Webhook payload must be a JSON object.");
		}
		var obj:DynamicAccess<Dynamic> = cast parsed;

		var eventIdRaw = obj.get("event_id");
		var eventTypeRaw = obj.get("event_type");
		var versionRaw = obj.get("version");
		var occurredAtRaw = obj.get("occurred_at");
		var dataRaw = obj.get("data");

		if (!Std.isOfType(eventIdRaw, String) || StringTools.trim(cast eventIdRaw).length == 0) {
			throw new PaymosWebhookError("Webhook event envelope is missing a non-empty event_id.");
		}
		if (!Std.isOfType(eventTypeRaw, String) || StringTools.trim(cast eventTypeRaw).length == 0) {
			throw new PaymosWebhookError("Webhook event envelope is missing a non-empty event_type.");
		}
		if (!Std.isOfType(versionRaw, Int) || (cast versionRaw : Int) <= 0) {
			throw new PaymosWebhookError("Webhook event envelope must carry a positive integer version.");
		}
		if ((!Std.isOfType(occurredAtRaw, Int) && !Std.isOfType(occurredAtRaw, Float))
			|| (occurredAtRaw : Float) < 0.0
			|| Math.ffloor((occurredAtRaw : Float)) != (occurredAtRaw : Float)) {
			throw new PaymosWebhookError("Webhook event envelope must carry a non-negative integer occurred_at.");
		}
		if (!PaymosError.isJsonObject(dataRaw)) {
			throw new PaymosWebhookError("Webhook event envelope must carry a JSON object data field.");
		}

		var eventType:String = cast eventTypeRaw;
		var known = WebhookEventTypes.isKnown(eventType);
		var enforceKnown = requireKnownEventType != null ? requireKnownEventType : strictEventTypes;
		if (enforceKnown && !known) {
			throw new PaymosWebhookError('Unknown Paymos webhook event type: ${eventType}');
		}

		return {
			eventId: cast eventIdRaw,
			eventType: eventType,
			version: cast versionRaw,
			occurredAt: (occurredAtRaw : Float),
			data: dataRaw,
			isKnownEventType: known
		};
	}

	/** Safe string representation that never reveals configured webhook secrets. **/
	public function toString():String {
		return 'WebhookVerifier(toleranceSeconds=${toleranceSeconds}, secrets=[REDACTED:${secrets.length}])';
	}

	static function parseHeader(header:Null<String>):{timestamp:Float, timestampStr:String, signatures:Array<String>} {
		if (header == null) {
			throw new PaymosSignatureMismatchError("Webhook signature header is missing or malformed.");
		}
		var headerBytes = Bytes.ofString(header, Encoding.UTF8);
		if (headerBytes.length == 0 || headerBytes.length > MAX_HEADER_BYTES) {
			throw new PaymosSignatureMismatchError("Webhook signature header is missing or exceeds maximum length.");
		}
		if (Signer.hasControlChars(header)) {
			throw new PaymosSignatureMismatchError("Webhook signature header contains control characters.");
		}

		var segments = header.split(",");
		if (segments.length > MAX_HEADER_SEGMENTS) {
			throw new PaymosSignatureMismatchError("Webhook signature header contains too many segments.");
		}

		var hasTimestamp = false;
		var timestamp = 0.0;
		var timestampStr = "";
		var signatures:Array<String> = [];

		for (rawSeg in segments) {
			var seg = StringTools.trim(rawSeg);
			if (seg.length == 0) {
				continue;
			}
			var eqIdx = seg.indexOf("=");
			if (eqIdx <= 0 || eqIdx == seg.length - 1) {
				throw new PaymosSignatureMismatchError("Webhook signature header contains a malformed segment.");
			}
			var key = StringTools.trim(seg.substr(0, eqIdx));
			var val = StringTools.trim(seg.substr(eqIdx + 1));
			if (key == "t") {
				if (hasTimestamp) {
					throw new PaymosSignatureMismatchError("Webhook signature header contains duplicate timestamp.");
				}
				var parsedTs = Signer.parseStrictTimestamp(val);
				if (parsedTs == null) {
					throw new PaymosSignatureMismatchError("Webhook signature header contains invalid timestamp.");
				}
				hasTimestamp = true;
				timestamp = parsedTs;
				timestampStr = val;
			} else if (key == "v1") {
				if (!HEX64_RE.match(val)) {
					throw new PaymosSignatureMismatchError("Webhook signature header contains malformed v1 digest.");
				}
				if (signatures.length >= MAX_V1_SIGNATURES) {
					throw new PaymosSignatureMismatchError("Webhook signature header contains too many v1 signatures.");
				}
				signatures.push(val.toLowerCase());
			}
		}

		if (!hasTimestamp || signatures.length == 0) {
			throw new PaymosSignatureMismatchError("Webhook signature header is missing required t or v1 fields.");
		}

		return {
			timestamp: timestamp,
			timestampStr: timestampStr,
			signatures: signatures
		};
	}
}
