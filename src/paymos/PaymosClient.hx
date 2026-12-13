package paymos;

import haxe.DynamicAccess;
import haxe.Json;
import paymos.Errors.PaymosApiError;
import paymos.Errors.PaymosConfigurationError;
import paymos.Errors.PaymosError;
import paymos.Errors.PaymosTransportError;
import paymos.Errors.PaymosValidationError;
import paymos.Models.Balance;
import paymos.Models.CreateInvoiceParams;
import paymos.Models.CreateWithdrawalParams;
import paymos.Models.Invoice;
import paymos.Models.InvoiceListItem;
import paymos.Models.InvoiceProduct;
import paymos.Models.ListInvoicesParams;
import paymos.Models.ListPaymentChannelsParams;
import paymos.Models.ListRefundsParams;
import paymos.Models.ListWithdrawalsParams;
import paymos.Models.ModelParser;
import paymos.Models.Page;
import paymos.Models.PaymentChannel;
import paymos.Models.PaymentChannelDeposit;
import paymos.Models.PaymentChannelDepositFeedPage;
import paymos.Models.ReadPaymentChannelDepositsParams;
import paymos.Models.Refund;
import paymos.Models.RefundMode;
import paymos.Models.ServerTime;
import paymos.Models.SimulatePaymentChannelDepositParams;
import paymos.Models.Withdrawal;
import paymos.Signer.QueryParam;
import paymos.Transport.HttpRequest;
import paymos.Transport.HttpResponse;

/**
	Official Paymos Merchant API v1 client for Haxe 4.3+.

	- Signs every request using canonical HMAC-SHA256 (`Authorization: HMAC-SHA256 {key}:{sig}`
	  and `X-Request-Timestamp`).
	- Parses RFC 9457 `application/problem+json` errors into typed `PaymosApiError` subclasses.
	- Retries `GET`/`HEAD`/`OPTIONS` on transport errors and 5xx responses, and retries
	  `GET`/`HEAD`/`OPTIONS`/`POST` on `429` honoring `Retry-After` (never retries mutating `POST`
	  requests on ambiguous transport or 5xx failures).
	- Redacts `apiSecret` in `toString()` and every thrown exception.
**/
class PaymosClient {
	static final SAFE_METHODS:Array<String> = ["GET", "HEAD", "OPTIONS"];
	static final INVOICE_SIM_STAGES:Array<String> = [
		"paid",
		"overpaid",
		"underpay",
		"cancel",
		"paid_late",
		"expire",
		"late_underpay",
		"underpaid_late",
		"other_token",
		"other_network",
		"closed_invoice"
	];
	static final REFUND_SIM_STATUSES:Array<String> = ["completed", "failed", "cancelled"];
	static final DEPOSIT_SIM_STAGES:Array<String> = ["confirming", "reorged", "confirmed"];
	static final RFC3339_RE = ~/^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})$/;
	static final HEADER_NAME_RE = ~/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
	static final RESERVED_HEADERS:Array<String> = [
		"authorization",
		"x-request-timestamp",
		"host",
		"content-length",
		"transfer-encoding",
		"connection"
	];

	public final config:PaymosConfig;
	final transport:Transport;
	final clock:() -> Float;
	final sleeper:(Float) -> Void;
	final random:() -> Float;

	public function new(
		config:PaymosConfig,
		?transport:Transport,
		?clock:() -> Float,
		?sleeper:(Float) -> Void,
		?random:() -> Float
	) {
		if (config == null) {
			throw new PaymosValidationError("PaymosConfig is required.", "config");
		}
		this.config = config;
		this.transport = transport != null ? transport : new HttpTransport();
		this.clock = clock != null ? clock : () -> Math.ffloor(Date.now().getTime() / 1000.0);
		this.sleeper = sleeper != null ? sleeper : defaultSleep;
		this.random = random != null ? random : Math.random;
	}

	/**
		Convenience factory constructing a `PaymosConfig` and `PaymosClient` in one step.
	**/
	public static function create(
		apiKey:String,
		apiSecret:String,
		?baseUrl:String,
		?transport:Transport
	):PaymosClient {
		return new PaymosClient(new PaymosConfig(apiKey, apiSecret, baseUrl), transport);
	}

	/** Safe string representation that strictly redacts `apiSecret`. **/
	public function toString():String {
		return 'PaymosClient(${config.toString()})';
	}

	// -------------------------------------------------------------------------
	// System & Balances
	// -------------------------------------------------------------------------

	/** Fetch Paymos server Unix time (`GET /v1/time`) for clock-skew alignment. **/
	public function getServerTime():ServerTime {
		return ModelParser.parseServerTime(requestJson("GET", "/v1/time"));
	}

	/** Fetch unified per-asset merchant balances (`GET /v1/balances`; requires Payout key `rk_*`). **/
	public function getBalances():Array<Balance> {
		return ModelParser.parseBalances(requestJson("GET", "/v1/balances"));
	}

	// -------------------------------------------------------------------------
	// Invoices
	// -------------------------------------------------------------------------

	/** Create a Paymos invoice (`POST /v1/invoices`). Idempotent via `externalOrderId`. **/
	public function createInvoice(params:CreateInvoiceParams):Invoice {
		if (params == null) {
			throw new PaymosValidationError("CreateInvoiceParams is required.");
		}
		var projectId = requireNonBlank(params.projectId, "project_id");
		var amount = requireNonBlank(params.amount, "amount");
		var currency = requireNonBlank(params.currency, "currency");
		var externalOrderId = requireNonBlank(params.externalOrderId, "external_order_id");

		if (params.customerFeePercent != null && (params.customerFeePercent < 0 || params.customerFeePercent > 100)) {
			throw new PaymosValidationError("customer_fee_percent must be between 0 and 100.", "customer_fee_percent");
		}

		var payload:DynamicAccess<Dynamic> = {};
		payload.set("project_id", projectId);
		payload.set("amount", amount);
		payload.set("currency", currency);
		payload.set("external_order_id", externalOrderId);

		if (params.network != null && StringTools.trim(params.network).length > 0) {
			payload.set("network", StringTools.trim(params.network));
		}
		if (params.customerFeePercent != null) {
			payload.set("customer_fee_percent", params.customerFeePercent);
		}
		if (params.clientId != null && StringTools.trim(params.clientId).length > 0) {
			payload.set("client_id", StringTools.trim(params.clientId));
		}
		if (params.products != null) {
			payload.set("products", serializeProducts(params.products));
		}

		return ModelParser.parseInvoice(requestJson("POST", "/v1/invoices", "", payload));
	}

	/** Fetch a single invoice by ID (`GET /v1/invoices/{id}`). **/
	public function getInvoice(invoiceId:String):Invoice {
		var id = Signer.validatePathSegment(invoiceId, "invoice_id");
		return ModelParser.parseInvoice(requestJson("GET", '/v1/invoices/${id}'));
	}

	/** Fetch one cursor-paginated page of invoices (`GET /v1/invoices`). **/
	public function listInvoices(?params:ListInvoicesParams):Page<InvoiceListItem> {
		var queryParams:Array<QueryParam> = [];
		if (params != null) {
			appendCommonListFilters(queryParams, params.limit, params.cursor, params.status);
			appendUnixPeriod(queryParams, params.createdFrom, params.createdTo);
			if (params.externalOrderId != null) {
				queryParams.push({key: "external_order_id", value: requireNonBlank(params.externalOrderId, "external_order_id")});
			}
			if (params.projectId != null) {
				queryParams.push({key: "project_id", value: requireNonBlank(params.projectId, "project_id")});
			}
		}
		var query = Signer.buildQuery(queryParams);
		return ModelParser.parsePage(requestJson("GET", "/v1/invoices", query), ModelParser.parseInvoiceListItem);
	}

	/** Traverse paginated invoice results with bounded pages and repeated-cursor cycle detection. **/
	public function iterateInvoices(?params:ListInvoicesParams, maxPages:Int = PaymosConfig.DEFAULT_MAX_PAGES):Array<InvoiceListItem> {
		var initialCursor = params != null ? params.cursor : null;
		return paginateAll(initialCursor, maxPages, function(cursor:Null<String>):Page<InvoiceListItem> {
			var p:ListInvoicesParams = params == null ? {} : {
				limit: params.limit,
				cursor: cursor,
				status: params.status,
				externalOrderId: params.externalOrderId,
				projectId: params.projectId,
				createdFrom: params.createdFrom,
				createdTo: params.createdTo
			};
			if (params == null && cursor != null) {
				p.cursor = cursor;
			}
			return listInvoices(p);
		});
	}

	/** Cancel an unpaid invoice (`POST /v1/invoices/{id}/cancel`). **/
	public function cancelInvoice(invoiceId:String, reason:String):Invoice {
		var id = Signer.validatePathSegment(invoiceId, "invoice_id");
		var cleanReason = validateReason(reason);
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("reason", cleanReason);
		return ModelParser.parseInvoice(requestJson("POST", '/v1/invoices/${id}/cancel', "", payload));
	}

	/** Lock payment asset and network for Host-to-Host checkout (`POST /v1/invoices/{id}/confirm-payment`). **/
	public function confirmPayment(invoiceId:String, currency:String, network:String):Invoice {
		var id = Signer.validatePathSegment(invoiceId, "invoice_id");
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("currency", requireNonBlank(currency, "currency"));
		payload.set("network", requireNonBlank(network, "network"));
		return ModelParser.parseInvoice(requestJson("POST", '/v1/invoices/${id}/confirm-payment', "", payload));
	}

	/** Simulate an invoice payment stage in Sandbox (`POST /v1/sandbox/invoices/{id}/simulate-payment`). **/
	public function simulatePayment(invoiceId:String, stage:String):Invoice {
		var id = Signer.validatePathSegment(invoiceId, "invoice_id");
		if (stage == null || INVOICE_SIM_STAGES.indexOf(stage) < 0) {
			throw new PaymosValidationError('Invalid invoice simulation stage: ${stage}', "stage");
		}
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("stage", stage);
		return ModelParser.parseInvoice(requestJson("POST", '/v1/sandbox/invoices/${id}/simulate-payment', "", payload));
	}

	// -------------------------------------------------------------------------
	// Payment Channels & Deposits
	// -------------------------------------------------------------------------

	/** Create or idempotently fetch a permanent Payment Channel (`POST /v1/payment-channels`). **/
	public function createPaymentChannel(projectId:String, externalId:String):PaymentChannel {
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("project_id", requireNonBlank(projectId, "project_id"));
		payload.set("external_id", requireNonBlank(externalId, "external_id"));
		return ModelParser.parsePaymentChannel(requestJson("POST", "/v1/payment-channels", "", payload));
	}

	/** Fetch a Payment Channel by ID (`GET /v1/payment-channels/{id}`). **/
	public function getPaymentChannel(paymentChannelId:String):PaymentChannel {
		var id = Signer.validatePathSegment(paymentChannelId, "payment_channel_id");
		return ModelParser.parsePaymentChannel(requestJson("GET", '/v1/payment-channels/${id}'));
	}

	/** Fetch one cursor-paginated page of Payment Channels (`GET /v1/payment-channels`). **/
	public function listPaymentChannels(?params:ListPaymentChannelsParams):Page<PaymentChannel> {
		var queryParams:Array<QueryParam> = [];
		if (params != null) {
			appendCommonListFilters(queryParams, params.limit, params.cursor, params.status);
			if (params.externalId != null) {
				queryParams.push({key: "external_id", value: requireNonBlank(params.externalId, "external_id")});
			}
			if (params.projectId != null) {
				queryParams.push({key: "project_id", value: requireNonBlank(params.projectId, "project_id")});
			}
		}
		var query = Signer.buildQuery(queryParams);
		return ModelParser.parsePage(requestJson("GET", "/v1/payment-channels", query), ModelParser.parsePaymentChannel);
	}

	/** Traverse paginated Payment Channel results with bounded pages and repeated-cursor cycle detection. **/
	public function iteratePaymentChannels(?params:ListPaymentChannelsParams, maxPages:Int = PaymosConfig.DEFAULT_MAX_PAGES):Array<PaymentChannel> {
		var initialCursor = params != null ? params.cursor : null;
		return paginateAll(initialCursor, maxPages, function(cursor:Null<String>):Page<PaymentChannel> {
			var p:ListPaymentChannelsParams = params == null ? {} : {
				limit: params.limit,
				cursor: cursor,
				status: params.status,
				externalId: params.externalId,
				projectId: params.projectId
			};
			if (params == null && cursor != null) {
				p.cursor = cursor;
			}
			return listPaymentChannels(p);
		});
	}

	/** Block a Payment Channel (`POST /v1/payment-channels/{id}/block`). **/
	public function blockPaymentChannel(paymentChannelId:String):PaymentChannel {
		var id = Signer.validatePathSegment(paymentChannelId, "payment_channel_id");
		return ModelParser.parsePaymentChannel(requestJson("POST", '/v1/payment-channels/${id}/block'));
	}

	/** Unblock a Payment Channel (`POST /v1/payment-channels/{id}/unblock`). **/
	public function unblockPaymentChannel(paymentChannelId:String):PaymentChannel {
		var id = Signer.validatePathSegment(paymentChannelId, "payment_channel_id");
		return ModelParser.parsePaymentChannel(requestJson("POST", '/v1/payment-channels/${id}/unblock'));
	}

	/** Simulate a Payment Channel deposit in Sandbox (`POST /v1/sandbox/payment-channels/{id}/simulate-deposit`). **/
	public function simulatePaymentChannelDeposit(
		paymentChannelId:String,
		params:SimulatePaymentChannelDepositParams
	):PaymentChannelDeposit {
		var id = Signer.validatePathSegment(paymentChannelId, "payment_channel_id");
		if (params == null) {
			throw new PaymosValidationError("SimulatePaymentChannelDepositParams is required.");
		}
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("amount", requireNonBlank(params.amount, "amount"));
		payload.set("currency", requireNonBlank(params.currency, "currency"));
		payload.set("network", requireNonBlank(params.network, "network"));
		if (params.stage != null) {
			if (DEPOSIT_SIM_STAGES.indexOf(params.stage) < 0) {
				throw new PaymosValidationError('Invalid deposit simulation stage: ${params.stage}', "stage");
			}
			payload.set("stage", params.stage);
		}
		return ModelParser.parsePaymentChannelDeposit(
			requestJson("POST", '/v1/sandbox/payment-channels/${id}/simulate-deposit', "", payload)
		);
	}

	/** Fetch a single Payment Channel deposit (`GET /v1/payment-channel-deposits/{id}`). **/
	public function getPaymentChannelDeposit(depositId:String):PaymentChannelDeposit {
		var id = Signer.validatePathSegment(depositId, "deposit_id");
		return ModelParser.parsePaymentChannelDeposit(requestJson("GET", '/v1/payment-channel-deposits/${id}'));
	}

	/** Read one page of the confirmed Payment Channel deposit feed (`GET /v1/payment-channel-deposits`). **/
	public function readPaymentChannelDeposits(?params:ReadPaymentChannelDepositsParams):PaymentChannelDepositFeedPage {
		var queryParams:Array<QueryParam> = [];
		if (params != null) {
			appendCommonListFilters(queryParams, params.limit, params.cursor, null);
			if (params.projectId != null) {
				queryParams.push({key: "project_id", value: requireNonBlank(params.projectId, "project_id")});
			}
			if (params.paymentChannelId != null) {
				queryParams.push({key: "payment_channel_id", value: requireNonBlank(params.paymentChannelId, "payment_channel_id")});
			}
			if (params.confirmedFrom != null) {
				if (params.confirmedFrom < 0.0 || Math.ffloor(params.confirmedFrom) != params.confirmedFrom) {
					throw new PaymosValidationError("confirmed_from must be a non-negative Unix seconds integer.", "confirmed_from");
				}
				var tsStr = params.confirmedFrom == 0.0 ? "0" : Signer.formatTimestamp(params.confirmedFrom);
				queryParams.push({key: "confirmed_from", value: tsStr});
			}
		}
		var query = Signer.buildQuery(queryParams);
		return ModelParser.parsePaymentChannelDepositFeedPage(requestJson("GET", "/v1/payment-channel-deposits", query));
	}

	// -------------------------------------------------------------------------
	// Refunds
	// -------------------------------------------------------------------------

	/**
		Create a server-calculated invoice refund (`POST /v1/refunds`).
		`mode` must be `"full"` or `"overpayment"`; amount, currency, network, and recipient
		are computed server-side from the invoice's first confirmed deposit sender.
	**/
	public function createRefund(invoiceId:String, mode:String, externalOrderId:String):Refund {
		var invId = requireNonBlank(invoiceId, "invoice_id");
		var extId = requireNonBlank(externalOrderId, "external_order_id");
		if (mode != RefundMode.FULL && mode != RefundMode.OVERPAYMENT) {
			throw new PaymosValidationError('Refund mode must be "full" or "overpayment".', "mode");
		}
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("invoice_id", invId);
		payload.set("mode", mode);
		payload.set("external_order_id", extId);
		return ModelParser.parseRefund(requestJson("POST", "/v1/refunds", "", payload));
	}

	/** Fetch a refund by withdrawal ID (`GET /v1/refunds/{id}`). **/
	public function getRefund(refundId:String):Refund {
		var id = Signer.validatePathSegment(refundId, "refund_id");
		return ModelParser.parseRefund(requestJson("GET", '/v1/refunds/${id}'));
	}

	/** Fetch one cursor-paginated page of refunds (`GET /v1/refunds`). **/
	public function listRefunds(?params:ListRefundsParams):Page<Refund> {
		var queryParams:Array<QueryParam> = [];
		if (params != null) {
			appendCommonListFilters(queryParams, params.limit, params.cursor, params.status);
			if (params.invoiceId != null) {
				queryParams.push({key: "invoice_id", value: requireNonBlank(params.invoiceId, "invoice_id")});
			}
			if (params.createdFrom != null) {
				if (Signer.hasControlChars(params.createdFrom) || !RFC3339_RE.match(params.createdFrom)) {
					throw new PaymosValidationError("created_from must be an RFC 3339 timestamp.", "created_from");
				}
				queryParams.push({key: "created_from", value: params.createdFrom});
			}
			if (params.createdTo != null) {
				if (Signer.hasControlChars(params.createdTo) || !RFC3339_RE.match(params.createdTo)) {
					throw new PaymosValidationError("created_to must be an RFC 3339 timestamp.", "created_to");
				}
				queryParams.push({key: "created_to", value: params.createdTo});
			}
		}
		var query = Signer.buildQuery(queryParams);
		return ModelParser.parsePage(requestJson("GET", "/v1/refunds", query), ModelParser.parseRefund);
	}

	/** Traverse paginated refund results with bounded pages and repeated-cursor cycle detection. **/
	public function iterateRefunds(?params:ListRefundsParams, maxPages:Int = PaymosConfig.DEFAULT_MAX_PAGES):Array<Refund> {
		var initialCursor = params != null ? params.cursor : null;
		return paginateAll(initialCursor, maxPages, function(cursor:Null<String>):Page<Refund> {
			var p:ListRefundsParams = params == null ? {} : {
				limit: params.limit,
				cursor: cursor,
				invoiceId: params.invoiceId,
				status: params.status,
				createdFrom: params.createdFrom,
				createdTo: params.createdTo
			};
			if (params == null && cursor != null) {
				p.cursor = cursor;
			}
			return listRefunds(p);
		});
	}

	/** Simulate a terminal refund status in Sandbox (`POST /v1/sandbox/refunds/{id}/simulate`). **/
	public function simulateRefund(refundId:String, status:String):Refund {
		var id = Signer.validatePathSegment(refundId, "refund_id");
		if (status == null || REFUND_SIM_STATUSES.indexOf(status) < 0) {
			throw new PaymosValidationError('Refund simulation status must be "completed", "failed", or "cancelled".', "status");
		}
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("status", status);
		return ModelParser.parseRefund(requestJson("POST", '/v1/sandbox/refunds/${id}/simulate', "", payload));
	}

	// -------------------------------------------------------------------------
	// Withdrawals
	// -------------------------------------------------------------------------

	/** Create a single-recipient withdrawal (`POST /v1/withdrawals`; requires Payout key `rk_*`). **/
	public function createWithdrawal(params:CreateWithdrawalParams):Withdrawal {
		if (params == null) {
			throw new PaymosValidationError("CreateWithdrawalParams is required.");
		}
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("destination_address", requireNonBlank(params.destinationAddress, "destination_address"));
		payload.set("network", requireNonBlank(params.network, "network"));
		payload.set("currency", requireNonBlank(params.currency, "currency"));
		payload.set("amount", requireNonBlank(params.amount, "amount"));
		payload.set("external_order_id", requireNonBlank(params.externalOrderId, "external_order_id"));
		return ModelParser.parseWithdrawal(requestJson("POST", "/v1/withdrawals", "", payload));
	}

	/** Fetch a withdrawal by ID (`GET /v1/withdrawals/{id}`). **/
	public function getWithdrawal(withdrawalId:String):Withdrawal {
		var id = Signer.validatePathSegment(withdrawalId, "withdrawal_id");
		return ModelParser.parseWithdrawal(requestJson("GET", '/v1/withdrawals/${id}'));
	}

	/** Fetch one cursor-paginated page of withdrawals (`GET /v1/withdrawals`). **/
	public function listWithdrawals(?params:ListWithdrawalsParams):Page<Withdrawal> {
		var queryParams:Array<QueryParam> = [];
		if (params != null) {
			appendCommonListFilters(queryParams, params.limit, params.cursor, params.status);
			appendUnixPeriod(queryParams, params.createdFrom, params.createdTo);
			if (params.externalOrderId != null) {
				queryParams.push({key: "external_order_id", value: requireNonBlank(params.externalOrderId, "external_order_id")});
			}
		}
		var query = Signer.buildQuery(queryParams);
		return ModelParser.parsePage(requestJson("GET", "/v1/withdrawals", query), ModelParser.parseWithdrawal);
	}

	/** Traverse paginated withdrawal results with bounded pages and repeated-cursor cycle detection. **/
	public function iterateWithdrawals(?params:ListWithdrawalsParams, maxPages:Int = PaymosConfig.DEFAULT_MAX_PAGES):Array<Withdrawal> {
		var initialCursor = params != null ? params.cursor : null;
		return paginateAll(initialCursor, maxPages, function(cursor:Null<String>):Page<Withdrawal> {
			var p:ListWithdrawalsParams = params == null ? {} : {
				limit: params.limit,
				cursor: cursor,
				status: params.status,
				externalOrderId: params.externalOrderId,
				createdFrom: params.createdFrom,
				createdTo: params.createdTo
			};
			if (params == null && cursor != null) {
				p.cursor = cursor;
			}
			return listWithdrawals(p);
		});
	}

	/** Cancel a withdrawal (`POST /v1/withdrawals/{id}/cancel`). **/
	public function cancelWithdrawal(withdrawalId:String, reason:String):Withdrawal {
		var id = Signer.validatePathSegment(withdrawalId, "withdrawal_id");
		var cleanReason = validateReason(reason);
		var payload:DynamicAccess<Dynamic> = {};
		payload.set("reason", cleanReason);
		return ModelParser.parseWithdrawal(requestJson("POST", '/v1/withdrawals/${id}/cancel', "", payload));
	}

	/** Simulate withdrawal completion in Sandbox (`POST /v1/sandbox/withdrawals/{id}/simulate-completion`). **/
	public function simulateWithdrawalCompletion(withdrawalId:String):Withdrawal {
		var id = Signer.validatePathSegment(withdrawalId, "withdrawal_id");
		return ModelParser.parseWithdrawal(requestJson("POST", '/v1/sandbox/withdrawals/${id}/simulate-completion'));
	}

	// -------------------------------------------------------------------------
	// Core Signed Request & Retry Engine
	// -------------------------------------------------------------------------

	/**
		Execute a signed Merchant API request and parse its JSON response.
	**/
	public function requestJson(
		method:String,
		path:String,
		query:String = "",
		?payload:Dynamic,
		?extraHeaders:Map<String, String>
	):Dynamic {
		var upperMethod = method == null ? "GET" : method.toUpperCase();
		var body:Null<String> = payload == null ? null : Json.stringify(payload);
		var signedBody = body == null ? "" : body;
		var secrets = [config.getApiSecret()];
		var attempt = 0;

		while (true) {
			var nowUnix = clock();
			var timestampStr = Signer.formatTimestamp(nowUnix);
			var authHeader = Signer.authorizationHeader(
				config.apiKey,
				config.getApiSecret(),
				timestampStr,
				upperMethod,
				path,
				query,
				signedBody
			);

			var headers = new Map<String, String>();
			headers.set("Authorization", authHeader);
			headers.set("X-Request-Timestamp", timestampStr);
			headers.set("Accept", "application/json");
			headers.set("User-Agent", config.userAgent);
			if (body != null) {
				headers.set("Content-Type", "application/json");
			}
			if (extraHeaders != null) {
				for (k => v in extraHeaders) {
					if (k == null || v == null) {
						continue;
					}
					if (k.length == 0 || Signer.hasControlChars(k) || !HEADER_NAME_RE.match(k)) {
						throw new PaymosValidationError('Invalid RFC 7230 HTTP header name: "${k}".', k);
					}
					if (Signer.hasControlChars(v)) {
						throw new PaymosValidationError('Header "${k}" must not contain control characters.', k);
					}
					var lower = k.toLowerCase();
					if (RESERVED_HEADERS.indexOf(lower) >= 0) {
						throw new PaymosValidationError('Cannot override reserved signing or framing header "${k}".', k);
					}
					// Case-insensitively deduplicate against existing/default headers
					var existingToRemove:Array<String> = [];
					for (existingKey in headers.keys()) {
						if (existingKey.toLowerCase() == lower) {
							existingToRemove.push(existingKey);
						}
					}
					for (rem in existingToRemove) {
						headers.remove(rem);
					}
					headers.set(k, v);
				}
			}

			var req:HttpRequest = {
				method: upperMethod,
				url: config.baseUrl + path + query,
				headers: headers,
				body: body,
				timeoutSeconds: config.timeoutSeconds
			};

			var response:HttpResponse;
			try {
				response = transport.request(req);
			} catch (e:PaymosError) {
				if (attempt < config.maxRetries && isSafeMethod(upperMethod) && Std.isOfType(e, PaymosTransportError)) {
					waitForRetry(attempt, null, nowUnix);
					attempt++;
					continue;
				}
				var safeMsg = PaymosError.redactSecrets(e.message, secrets);
				if (safeMsg != e.message) {
					if (Std.isOfType(e, PaymosConfigurationError)) {
						throw new PaymosConfigurationError(safeMsg);
					}
					if (Std.isOfType(e, PaymosValidationError)) {
						var ve:PaymosValidationError = cast e;
						throw new PaymosValidationError(safeMsg, ve.field);
					}
					if (Std.isOfType(e, PaymosTransportError)) {
						throw new PaymosTransportError(safeMsg);
					}
					throw new PaymosError(safeMsg, e.kind);
				}
				throw e;
			} catch (e:Dynamic) {
				if (attempt < config.maxRetries && isSafeMethod(upperMethod)) {
					waitForRetry(attempt, null, nowUnix);
					attempt++;
					continue;
				}
				var safeMsg = PaymosError.redactSecrets(Std.string(e), secrets);
				throw new PaymosTransportError('Paymos request failed: ${safeMsg}');
			}

			if (response == null) {
				throw new PaymosError("Paymos transport returned a null response.");
			}

			if (response.status < 200 || response.status >= 300) {
				var retryAfter = getHeaderCaseInsensitive(response.headers, "retry-after");
				if (attempt < config.maxRetries && shouldRetryStatus(upperMethod, response.status)) {
					waitForRetry(attempt, retryAfter, retryAfter != null ? clock() : nowUnix);
					attempt++;
					continue;
				}
				throw PaymosApiError.fromResponse(response.status, response.body, response.headers, secrets, clock());
			}

			if (response.body == null || StringTools.trim(response.body).length == 0) {
				throw new PaymosError("Paymos API returned an empty response body.");
			}

			return try {
				Json.parse(response.body);
			} catch (e:Dynamic) {
				var safeMsg = PaymosError.redactSecrets(Std.string(e), secrets);
				throw new PaymosError('Paymos API returned invalid JSON: ${safeMsg}');
			};
		}
	}

	// -------------------------------------------------------------------------
	// Internal Validation, Pagination & Backoff Helpers
	// -------------------------------------------------------------------------

	static function isSafeMethod(method:String):Bool {
		return SAFE_METHODS.indexOf(method) >= 0;
	}

	static function shouldRetryStatus(method:String, status:Int):Bool {
		if (status == 429) {
			return isSafeMethod(method) || method == "POST";
		}
		return status >= 500 && isSafeMethod(method);
	}

	function waitForRetry(attempt:Int, retryAfterHeader:Null<String>, nowUnix:Float):Void {
		var baseSec = config.baseDelayMs / 1000.0;
		var expFactor = Math.pow(2.0, attempt);
		var jitter = random() * baseSec;
		var delay = baseSec * expFactor + jitter;
		var retryAfter = PaymosApiError.parseRetryAfter(retryAfterHeader, nowUnix);
		if (retryAfter != null && retryAfter > delay) {
			delay = retryAfter;
		}
		if (delay > PaymosConfig.MAX_RETRY_DELAY_SECONDS) {
			delay = PaymosConfig.MAX_RETRY_DELAY_SECONDS;
		}
		if (delay > 0.0) {
			sleeper(delay);
		}
	}

	static function defaultSleep(seconds:Float):Void {
		#if sys
		Sys.sleep(seconds);
		#else
		// No blocking sleep available on single-threaded non-sys targets
		#end
	}

	static function getHeaderCaseInsensitive(headers:Null<Map<String, String>>, name:String):Null<String> {
		if (headers == null) {
			return null;
		}
		var target = name.toLowerCase();
		for (k => v in headers) {
			if (k != null && k.toLowerCase() == target) {
				return v;
			}
		}
		return null;
	}

	static function requireNonBlank(value:Null<String>, field:String):String {
		if (value == null || StringTools.trim(value).length == 0) {
			throw new PaymosValidationError('${field} is required.', field);
		}
		return StringTools.trim(value);
	}

	static function validateReason(reason:Null<String>):String {
		if (reason == null || StringTools.trim(reason).length == 0 || reason.length > 500) {
			throw new PaymosValidationError("Cancellation reason must contain 1 to 500 characters.", "reason");
		}
		return reason;
	}

	static function serializeProducts(products:Array<InvoiceProduct>):Array<Dynamic> {
		if (products.length < 1 || products.length > 50) {
			throw new PaymosValidationError("products must contain between 1 and 50 items.", "products");
		}
		var out:Array<Dynamic> = [];
		for (item in products) {
			if (item == null) {
				throw new PaymosValidationError("products item cannot be null.", "products");
			}
			var title = requireNonBlank(item.title, "products.title");
			if (item.quantity < 1) {
				throw new PaymosValidationError("products.quantity must be >= 1.", "products.quantity");
			}
			var unitAmount = requireNonBlank(item.unitAmount, "products.unit_amount");
			var obj:DynamicAccess<Dynamic> = {};
			obj.set("title", title);
			if (item.description != null) {
				obj.set("description", item.description);
			}
			obj.set("quantity", item.quantity);
			obj.set("unit_amount", unitAmount);
			out.push(obj);
		}
		return out;
	}

	static function appendCommonListFilters(
		queryParams:Array<QueryParam>,
		limit:Null<Int>,
		cursor:Null<String>,
		statuses:Null<Array<String>>
	):Void {
		if (limit != null) {
			if (limit < 1 || limit > 100) {
				throw new PaymosValidationError("limit must be between 1 and 100.", "limit");
			}
			queryParams.push({key: "limit", value: Std.string(limit)});
		}
		if (cursor != null) {
			if (StringTools.trim(cursor).length == 0) {
				throw new PaymosValidationError("cursor cannot be empty.", "cursor");
			}
			queryParams.push({key: "cursor", value: cursor});
		}
		if (statuses != null) {
			if (statuses.length == 0) {
				throw new PaymosValidationError("status filter cannot be empty.", "status");
			}
			var seen = new Map<String, Bool>();
			for (st in statuses) {
				var clean = requireNonBlank(st, "status");
				if (seen.exists(clean)) {
					throw new PaymosValidationError('Duplicate status filter value: "${clean}".', "status");
				}
				seen.set(clean, true);
				queryParams.push({key: "status", value: clean});
			}
		}
	}

	static function appendUnixPeriod(queryParams:Array<QueryParam>, from:Null<Float>, to:Null<Float>):Void {
		if (from != null) {
			if (from < 0.0 || Math.ffloor(from) != from) {
				throw new PaymosValidationError("created_from must be non-negative Unix seconds.", "created_from");
			}
			queryParams.push({key: "created_from", value: from == 0.0 ? "0" : Signer.formatTimestamp(from)});
		}
		if (to != null) {
			if (to < 0.0 || Math.ffloor(to) != to) {
				throw new PaymosValidationError("created_to must be non-negative Unix seconds.", "created_to");
			}
			queryParams.push({key: "created_to", value: to == 0.0 ? "0" : Signer.formatTimestamp(to)});
		}
		if (from != null && to != null && from >= to) {
			throw new PaymosValidationError("created_to must be later than created_from.", "created_to");
		}
	}

	static function paginateAll<T>(
		initialCursor:Null<String>,
		maxPages:Int,
		fetch:(Null<String>) -> Page<T>
	):Array<T> {
		if (maxPages < 1) {
			throw new PaymosValidationError("maxPages must be >= 1.", "maxPages");
		}
		var results:Array<T> = [];
		var used = new Map<String, Bool>();
		var cursor = initialCursor;
		if (cursor != null && cursor.length > 0) {
			used.set(cursor, true);
		}
		for (_ in 0...maxPages) {
			var page = fetch(cursor);
			for (item in page.items) {
				results.push(item);
			}
			if (page.nextCursor == null || page.nextCursor.length == 0) {
				break;
			}
			if (used.exists(page.nextCursor)) {
				throw new PaymosError("Paymos API returned a repeated pagination cursor.");
			}
			used.set(page.nextCursor, true);
			cursor = page.nextCursor;
		}
		return results;
	}
}
