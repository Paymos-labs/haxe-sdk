package paymos;

import haxe.DynamicAccess;
import paymos.Errors.PaymosError;

/** Canonical Paymos invoice statuses. **/
class InvoiceStatus {
	public static inline var AWAITING_CLIENT:String = "awaiting_client";
	public static inline var AWAITING_PAYMENT:String = "awaiting_payment";
	public static inline var CONFIRMING:String = "confirming";
	public static inline var UNDERPAID_WAITING:String = "underpaid_waiting";
	public static inline var PAID:String = "paid";
	public static inline var PAID_OVER:String = "paid_over";
	public static inline var UNDERPAID:String = "underpaid";
	public static inline var EXPIRED:String = "expired";
	public static inline var CANCELLED:String = "cancelled";
}

/** Canonical Paymos withdrawal statuses. **/
class WithdrawalStatus {
	public static inline var CREATED:String = "created";
	public static inline var PENDING_REVIEW:String = "pending_review";
	public static inline var SIGNED:String = "signed";
	public static inline var CANCELLING:String = "cancelling";
	public static inline var COMPLETED:String = "completed";
	public static inline var FAILED:String = "failed";
	public static inline var CANCELLED:String = "cancelled";
}

/** Canonical Paymos refund modes. **/
class RefundMode {
	public static inline var FULL:String = "full";
	public static inline var OVERPAYMENT:String = "overpayment";
}

/** Display-only line item attached to an invoice (`products[]`). **/
typedef InvoiceProduct = {
	var title:String;
	var ?description:String;
	var quantity:Int;
	var unitAmount:String;
}

/** Request parameters for `POST /v1/invoices`. **/
typedef CreateInvoiceParams = {
	var projectId:String;
	var amount:String;
	var currency:String;
	var externalOrderId:String;
	var ?network:String;
	var ?customerFeePercent:Int;
	var ?clientId:String;
	var ?products:Array<InvoiceProduct>;
}

/** Query filters for `GET /v1/invoices`. **/
typedef ListInvoicesParams = {
	var ?limit:Int;
	var ?cursor:String;
	var ?status:Array<String>;
	var ?externalOrderId:String;
	var ?projectId:String;
	var ?createdFrom:Float;
	var ?createdTo:Float;
}

/** Order snapshot inside a Paymos `Invoice`. **/
typedef InvoiceOrder = {
	var externalId:String;
	var ?clientId:String;
	var amount:String;
	var currency:String;
	var ?network:String;
	var ?products:Array<InvoiceProduct>;
}

/** On-chain transfer observed for an invoice payment. **/
typedef InvoiceTransfer = {
	var txHash:String;
	var amount:String;
	var status:String;
	var createdAt:Float;
	var ?confirmedAt:Float;
	var ?requiredConfirmations:Int;
	var ?estimatedConfirmationAt:Float;
	var ?explorerUrl:String;
}

/** Locked payment details on a Paymos `Invoice`. **/
typedef InvoicePayment = {
	var currency:String;
	var network:String;
	var chainId:Float;
	var ?contractAddress:String;
	var expected:String;
	var ?address:String;
	var ?exchangeRate:String;
	var ?paid:String;
	var ?remaining:String;
	var ?fee:String;
	var ?net:String;
	var ?transfers:Array<InvoiceTransfer>;
}

/** Full Paymos invoice resource (`POST /v1/invoices`, `GET /v1/invoices/{id}`). **/
typedef Invoice = {
	var invoiceId:String;
	var projectId:String;
	var status:String;
	var isFinal:Bool;
	var isTest:Bool;
	var paymentUrl:String;
	var order:InvoiceOrder;
	var ?payment:InvoicePayment;
	var createdAt:Float;
	var updatedAt:Float;
	var ?expiresAt:Float;
	var ?completedAt:Float;
	var ?paidLateAt:Float;
	var raw:Dynamic;
}

/** Compact invoice item returned by `GET /v1/invoices`. **/
typedef InvoiceListItem = {
	var invoiceId:String;
	var projectId:String;
	var externalOrderId:String;
	var ?clientId:String;
	var status:String;
	var isFinal:Bool;
	var isTest:Bool;
	var amount:String;
	var currency:String;
	var ?network:String;
	var createdAt:Float;
	var ?expiresAt:Float;
	var ?completedAt:Float;
	var ?paidLateAt:Float;
	var raw:Dynamic;
}

/** Accepted token quote on a Payment Channel rail. **/
typedef PaymentChannelToken = {
	var symbol:String;
	var ?minimumDeposit:String;
}

/** Single network rail on a Payment Channel. **/
typedef PaymentChannelNetwork = {
	var network:String;
	var status:String;
	var ?address:String;
	var tokens:Array<PaymentChannelToken>;
}

/** Permanent per-customer Payment Channel resource. **/
typedef PaymentChannel = {
	var id:String;
	var projectId:String;
	var externalId:String;
	var status:String;
	var isAcceptingPayments:Bool;
	var isFullyProvisioned:Bool;
	var isTest:Bool;
	var appliedFeePercent:Float;
	var customerFeePercent:Int;
	var networks:Array<PaymentChannelNetwork>;
	var createdAt:Float;
	var updatedAt:Float;
	var raw:Dynamic;
}

/** Query filters for `GET /v1/payment-channels`. **/
typedef ListPaymentChannelsParams = {
	var ?limit:Int;
	var ?cursor:String;
	var ?status:Array<String>;
	var ?externalId:String;
	var ?projectId:String;
}

/** Request parameters for `POST /v1/sandbox/payment-channels/{id}/simulate-deposit`. **/
typedef SimulatePaymentChannelDepositParams = {
	var amount:String;
	var currency:String;
	var network:String;
	var ?stage:String;
}

/** Payment Channel deposit record (`GET /v1/payment-channel-deposits/{id}` and webhook `data`). **/
typedef PaymentChannelDeposit = {
	var id:String;
	var paymentChannelId:String;
	var projectId:String;
	var paymentChannelExternalId:String;
	var status:String;
	var isFinal:Bool;
	var isTest:Bool;
	var currency:String;
	var network:String;
	var chainId:Float;
	var ?contractAddress:String;
	var gross:String;
	var fee:String;
	var net:String;
	var appliedFeePercent:Float;
	var customerFeePercent:Int;
	var txHash:String;
	var transferId:String;
	var ?sourceAddress:String;
	var destinationAddress:String;
	var blockHeight:Float;
	var ?firstIncludedBlockTimestamp:Float;
	var ?explorerUrl:String;
	var createdAt:Float;
	var updatedAt:Float;
	var ?confirmedAt:Float;
	var raw:Dynamic;
}

/** Feed blockage marker on `PaymentChannelDepositFeedPage`. **/
typedef PaymentChannelDepositFeedBlockage = {
	var depositId:String;
	var reason:String;
}

/** One page of the confirmed Payment Channel deposit feed (`GET /v1/payment-channel-deposits`). **/
typedef PaymentChannelDepositFeedPage = {
	var items:Array<PaymentChannelDeposit>;
	var nextCursor:String;
	var ?blocked:PaymentChannelDepositFeedBlockage;
}

/** Query filters for `GET /v1/payment-channel-deposits`. **/
typedef ReadPaymentChannelDepositsParams = {
	var ?limit:Int;
	var ?cursor:String;
	var ?projectId:String;
	var ?paymentChannelId:String;
	var ?confirmedFrom:Float;
}

/** Query filters for `GET /v1/refunds`. **/
typedef ListRefundsParams = {
	var ?limit:Int;
	var ?cursor:String;
	var ?invoiceId:String;
	var ?status:Array<String>;
	var ?createdFrom:String;
	var ?createdTo:String;
}

/** Server-calculated invoice refund resource (`POST /v1/refunds`, `GET /v1/refunds/{id}`). **/
typedef Refund = {
	var ?type:String;
	var ?projectId:String;
	var withdrawalId:String;
	var invoiceId:String;
	var mode:String;
	var externalOrderId:String;
	var status:String;
	var isFinal:Bool;
	var isTest:Bool;
	var amount:String;
	var ?fee:String;
	var currency:String;
	var network:String;
	var destinationAddress:String;
	var firstSender:String;
	var ?txHash:String;
	var ?explorerUrl:String;
	var createdAt:Float;
	var ?completedAt:Float;
	var ?failedAt:Float;
	var ?cancelledAt:Float;
	var raw:Dynamic;
}

/** Request parameters for `POST /v1/withdrawals`. **/
typedef CreateWithdrawalParams = {
	var destinationAddress:String;
	var network:String;
	var currency:String;
	var amount:String;
	var externalOrderId:String;
}

/** Query filters for `GET /v1/withdrawals`. **/
typedef ListWithdrawalsParams = {
	var ?limit:Int;
	var ?cursor:String;
	var ?status:Array<String>;
	var ?externalOrderId:String;
	var ?createdFrom:Float;
	var ?createdTo:Float;
}

/** Single-recipient withdrawal resource (`POST /v1/withdrawals`, `GET /v1/withdrawals/{id}`). **/
typedef Withdrawal = {
	var withdrawalId:String;
	var externalOrderId:String;
	var status:String;
	var isFinal:Bool;
	var isTest:Bool;
	var amount:String;
	var ?fee:String;
	var currency:String;
	var network:String;
	var destinationAddress:String;
	var ?txHash:String;
	var ?explorerUrl:String;
	var createdAt:Float;
	var ?completedAt:Float;
	var ?failedAt:Float;
	var ?cancelledAt:Float;
	var raw:Dynamic;
}

/** Unified per-asset available merchant balance (`GET /v1/balances`). **/
typedef Balance = {
	var currency:String;
	var available:String;
}

/** Server Unix timestamp response (`GET /v1/time`). **/
typedef ServerTime = {
	var serverTime:Float;
}

/** Cursor-paginated API response page. **/
typedef Page<T> = {
	var items:Array<T>;
	var ?nextCursor:String;
}

/** Verified Paymos webhook event envelope. **/
typedef WebhookEvent = {
	var eventId:String;
	var eventType:String;
	var version:Int;
	var occurredAt:Float;
	var data:Dynamic;
	var isKnownEventType:Bool;
}

/**
	Strict JSON-to-model deserializers for Paymos Merchant API v1 responses.
**/
class ModelParser {
	static function requireObject(raw:Dynamic, context:String):DynamicAccess<Dynamic> {
		if (!PaymosError.isJsonObject(raw)) {
			throw new PaymosError('Paymos API ${context} must be a JSON object.');
		}
		return cast raw;
	}

	static function reqString(obj:DynamicAccess<Dynamic>, key:String, context:String):String {
		var v = obj.get(key);
		if (!Std.isOfType(v, String)) {
			throw new PaymosError('Paymos API ${context} is missing string field "${key}".');
		}
		return cast v;
	}

	static function optString(obj:DynamicAccess<Dynamic>, key:String):Null<String> {
		var v = obj.get(key);
		return Std.isOfType(v, String) ? (cast v : String) : null;
	}

	static function reqBool(obj:DynamicAccess<Dynamic>, key:String, context:String):Bool {
		var v = obj.get(key);
		if (!Std.isOfType(v, Bool)) {
			throw new PaymosError('Paymos API ${context} is missing boolean field "${key}".');
		}
		return cast v;
	}

	static function reqInt(obj:DynamicAccess<Dynamic>, key:String, context:String):Int {
		var v = obj.get(key);
		if (!Std.isOfType(v, Int)) {
			throw new PaymosError('Paymos API ${context} is missing integer field "${key}".');
		}
		return cast v;
	}

	static function optInt(obj:DynamicAccess<Dynamic>, key:String):Null<Int> {
		var v = obj.get(key);
		return Std.isOfType(v, Int) ? (cast v : Int) : null;
	}

	static function reqNum(obj:DynamicAccess<Dynamic>, key:String, context:String):Float {
		var v = obj.get(key);
		if (!Std.isOfType(v, Float) && !Std.isOfType(v, Int)) {
			throw new PaymosError('Paymos API ${context} is missing numeric field "${key}".');
		}
		return (v : Float);
	}

	static function optNum(obj:DynamicAccess<Dynamic>, key:String):Null<Float> {
		var v = obj.get(key);
		if (Std.isOfType(v, Float) || Std.isOfType(v, Int)) {
			return (v : Float);
		}
		return null;
	}

	static function reqArray(obj:DynamicAccess<Dynamic>, key:String, context:String):Array<Dynamic> {
		var v = obj.get(key);
		if (v == null || !Std.isOfType(v, Array)) {
			throw new PaymosError('Paymos API ${context} is missing array field "${key}".');
		}
		return cast v;
	}

	public static function parseServerTime(raw:Dynamic):ServerTime {
		var obj = requireObject(raw, "server time");
		return {
			serverTime: reqNum(obj, "server_time", "server time")
		};
	}

	public static function parseBalances(raw:Dynamic):Array<Balance> {
		if (raw == null || !Std.isOfType(raw, Array)) {
			throw new PaymosError("Paymos API balances response must be a JSON array.");
		}
		var arr:Array<Dynamic> = cast raw;
		var out:Array<Balance> = [];
		for (item in arr) {
			var obj = requireObject(item, "balance");
			out.push({
				currency: reqString(obj, "currency", "balance"),
				available: reqString(obj, "available", "balance")
			});
		}
		return out;
	}

	public static function parseInvoiceProduct(raw:Dynamic):InvoiceProduct {
		var obj = requireObject(raw, "invoice product");
		var prod:InvoiceProduct = {
			title: reqString(obj, "title", "invoice product"),
			quantity: reqInt(obj, "quantity", "invoice product"),
			unitAmount: reqString(obj, "unit_amount", "invoice product")
		};
		var desc = optString(obj, "description");
		if (desc != null) {
			prod.description = desc;
		}
		return prod;
	}

	public static function parseInvoiceOrder(raw:Dynamic):InvoiceOrder {
		var obj = requireObject(raw, "invoice order");
		var order:InvoiceOrder = {
			externalId: reqString(obj, "external_id", "invoice order"),
			amount: reqString(obj, "amount", "invoice order"),
			currency: reqString(obj, "currency", "invoice order")
		};
		var clientId = optString(obj, "client_id");
		if (clientId != null) {
			order.clientId = clientId;
		}
		var network = optString(obj, "network");
		if (network != null) {
			order.network = network;
		}
		var prodsRaw = obj.get("products");
		if (prodsRaw != null) {
			if (!Std.isOfType(prodsRaw, Array)) {
				throw new PaymosError("Paymos API invoice order products must be an array.");
			}
			var prodsArr:Array<Dynamic> = cast prodsRaw;
			order.products = [for (p in prodsArr) parseInvoiceProduct(p)];
		}
		return order;
	}

	public static function parseInvoiceTransfer(raw:Dynamic):InvoiceTransfer {
		var obj = requireObject(raw, "invoice transfer");
		var t:InvoiceTransfer = {
			txHash: reqString(obj, "tx_hash", "invoice transfer"),
			amount: reqString(obj, "amount", "invoice transfer"),
			status: reqString(obj, "status", "invoice transfer"),
			createdAt: reqNum(obj, "created_at", "invoice transfer")
		};
		var confirmedAt = optNum(obj, "confirmed_at");
		if (confirmedAt != null) t.confirmedAt = confirmedAt;
		var reqConf = optInt(obj, "required_confirmations");
		if (reqConf != null) t.requiredConfirmations = reqConf;
		var est = optNum(obj, "estimated_confirmation_at");
		if (est != null) t.estimatedConfirmationAt = est;
		var url = optString(obj, "explorer_url");
		if (url != null) t.explorerUrl = url;
		return t;
	}

	public static function parseInvoicePayment(raw:Dynamic):InvoicePayment {
		var obj = requireObject(raw, "invoice payment");
		var p:InvoicePayment = {
			currency: reqString(obj, "currency", "invoice payment"),
			network: reqString(obj, "network", "invoice payment"),
			chainId: reqNum(obj, "chain_id", "invoice payment"),
			expected: reqString(obj, "expected", "invoice payment")
		};
		var contractAddr = optString(obj, "contract_address");
		if (contractAddr != null) p.contractAddress = contractAddr;
		var addr = optString(obj, "address");
		if (addr != null) p.address = addr;
		var rate = optString(obj, "exchange_rate");
		if (rate != null) p.exchangeRate = rate;
		var paid = optString(obj, "paid");
		if (paid != null) p.paid = paid;
		var rem = optString(obj, "remaining");
		if (rem != null) p.remaining = rem;
		var fee = optString(obj, "fee");
		if (fee != null) p.fee = fee;
		var net = optString(obj, "net");
		if (net != null) p.net = net;
		var txRaw = obj.get("transfers");
		if (txRaw != null && Std.isOfType(txRaw, Array)) {
			var txArr:Array<Dynamic> = cast txRaw;
			p.transfers = [for (tx in txArr) parseInvoiceTransfer(tx)];
		}
		return p;
	}

	public static function parseInvoice(raw:Dynamic):Invoice {
		var obj = requireObject(raw, "invoice");
		var inv:Invoice = {
			invoiceId: reqString(obj, "invoice_id", "invoice"),
			projectId: reqString(obj, "project_id", "invoice"),
			status: reqString(obj, "status", "invoice"),
			isFinal: reqBool(obj, "is_final", "invoice"),
			isTest: reqBool(obj, "is_test", "invoice"),
			paymentUrl: reqString(obj, "payment_url", "invoice"),
			order: parseInvoiceOrder(obj.get("order")),
			createdAt: reqNum(obj, "created_at", "invoice"),
			updatedAt: reqNum(obj, "updated_at", "invoice"),
			raw: raw
		};
		var paymentRaw = obj.get("payment");
		if (paymentRaw != null) {
			inv.payment = parseInvoicePayment(paymentRaw);
		}
		var expiresAt = optNum(obj, "expires_at");
		if (expiresAt != null) inv.expiresAt = expiresAt;
		var completedAt = optNum(obj, "completed_at");
		if (completedAt != null) inv.completedAt = completedAt;
		var paidLateAt = optNum(obj, "paid_late_at");
		if (paidLateAt != null) inv.paidLateAt = paidLateAt;
		return inv;
	}

	public static function parseInvoiceListItem(raw:Dynamic):InvoiceListItem {
		var obj = requireObject(raw, "invoice list item");
		var item:InvoiceListItem = {
			invoiceId: reqString(obj, "invoice_id", "invoice list item"),
			projectId: reqString(obj, "project_id", "invoice list item"),
			externalOrderId: reqString(obj, "external_order_id", "invoice list item"),
			status: reqString(obj, "status", "invoice list item"),
			isFinal: reqBool(obj, "is_final", "invoice list item"),
			isTest: reqBool(obj, "is_test", "invoice list item"),
			amount: reqString(obj, "amount", "invoice list item"),
			currency: reqString(obj, "currency", "invoice list item"),
			createdAt: reqNum(obj, "created_at", "invoice list item"),
			raw: raw
		};
		var clientId = optString(obj, "client_id");
		if (clientId != null) item.clientId = clientId;
		var network = optString(obj, "network");
		if (network != null) item.network = network;
		var expiresAt = optNum(obj, "expires_at");
		if (expiresAt != null) item.expiresAt = expiresAt;
		var completedAt = optNum(obj, "completed_at");
		if (completedAt != null) item.completedAt = completedAt;
		var paidLateAt = optNum(obj, "paid_late_at");
		if (paidLateAt != null) item.paidLateAt = paidLateAt;
		return item;
	}

	public static function parsePaymentChannel(raw:Dynamic):PaymentChannel {
		var obj = requireObject(raw, "payment channel");
		var netsRaw = reqArray(obj, "networks", "payment channel");
		var nets:Array<PaymentChannelNetwork> = [];
		for (nRaw in netsRaw) {
			var nObj = requireObject(nRaw, "payment channel network");
			var toksRaw = reqArray(nObj, "tokens", "payment channel network");
			var toks:Array<PaymentChannelToken> = [];
			for (tRaw in toksRaw) {
				var tObj = requireObject(tRaw, "payment channel token");
				var tok:PaymentChannelToken = {
					symbol: reqString(tObj, "symbol", "payment channel token")
				};
				var minDep = optString(tObj, "minimum_deposit");
				if (minDep != null) tok.minimumDeposit = minDep;
				toks.push(tok);
			}
			var netEntry:PaymentChannelNetwork = {
				network: reqString(nObj, "network", "payment channel network"),
				status: reqString(nObj, "status", "payment channel network"),
				tokens: toks
			};
			var addr = optString(nObj, "address");
			if (addr != null) netEntry.address = addr;
			nets.push(netEntry);
		}
		return {
			id: reqString(obj, "id", "payment channel"),
			projectId: reqString(obj, "project_id", "payment channel"),
			externalId: reqString(obj, "external_id", "payment channel"),
			status: reqString(obj, "status", "payment channel"),
			isAcceptingPayments: reqBool(obj, "is_accepting_payments", "payment channel"),
			isFullyProvisioned: reqBool(obj, "is_fully_provisioned", "payment channel"),
			isTest: reqBool(obj, "is_test", "payment channel"),
			appliedFeePercent: reqNum(obj, "applied_fee_percent", "payment channel"),
			customerFeePercent: reqInt(obj, "customer_fee_percent", "payment channel"),
			networks: nets,
			createdAt: reqNum(obj, "created_at", "payment channel"),
			updatedAt: reqNum(obj, "updated_at", "payment channel"),
			raw: raw
		};
	}

	public static function parsePaymentChannelDeposit(raw:Dynamic):PaymentChannelDeposit {
		var obj = requireObject(raw, "payment channel deposit");
		var dep:PaymentChannelDeposit = {
			id: reqString(obj, "id", "payment channel deposit"),
			paymentChannelId: reqString(obj, "payment_channel_id", "payment channel deposit"),
			projectId: reqString(obj, "project_id", "payment channel deposit"),
			paymentChannelExternalId: reqString(obj, "payment_channel_external_id", "payment channel deposit"),
			status: reqString(obj, "status", "payment channel deposit"),
			isFinal: reqBool(obj, "is_final", "payment channel deposit"),
			isTest: reqBool(obj, "is_test", "payment channel deposit"),
			currency: reqString(obj, "currency", "payment channel deposit"),
			network: reqString(obj, "network", "payment channel deposit"),
			chainId: reqNum(obj, "chain_id", "payment channel deposit"),
			gross: reqString(obj, "gross", "payment channel deposit"),
			fee: reqString(obj, "fee", "payment channel deposit"),
			net: reqString(obj, "net", "payment channel deposit"),
			appliedFeePercent: reqNum(obj, "applied_fee_percent", "payment channel deposit"),
			customerFeePercent: reqInt(obj, "customer_fee_percent", "payment channel deposit"),
			txHash: reqString(obj, "tx_hash", "payment channel deposit"),
			transferId: reqString(obj, "transfer_id", "payment channel deposit"),
			destinationAddress: reqString(obj, "destination_address", "payment channel deposit"),
			blockHeight: reqNum(obj, "block_height", "payment channel deposit"),
			createdAt: reqNum(obj, "created_at", "payment channel deposit"),
			updatedAt: reqNum(obj, "updated_at", "payment channel deposit"),
			raw: raw
		};
		var contractAddr = optString(obj, "contract_address");
		if (contractAddr != null) dep.contractAddress = contractAddr;
		var srcAddr = optString(obj, "source_address");
		if (srcAddr != null) dep.sourceAddress = srcAddr;
		var firstBlockTs = optNum(obj, "first_included_block_timestamp");
		if (firstBlockTs != null) dep.firstIncludedBlockTimestamp = firstBlockTs;
		var explorerUrl = optString(obj, "explorer_url");
		if (explorerUrl != null) dep.explorerUrl = explorerUrl;
		var confirmedAt = optNum(obj, "confirmed_at");
		if (confirmedAt != null) dep.confirmedAt = confirmedAt;
		return dep;
	}

	public static function parsePaymentChannelDepositFeedPage(raw:Dynamic):PaymentChannelDepositFeedPage {
		var obj = requireObject(raw, "payment channel deposit feed page");
		var itemsRaw = reqArray(obj, "items", "payment channel deposit feed page");
		var nextCursor = reqString(obj, "next_cursor", "payment channel deposit feed page");
		if (nextCursor.length == 0) {
			throw new PaymosError("Paymos deposit feed page is missing a non-empty next_cursor.");
		}
		var page:PaymentChannelDepositFeedPage = {
			items: [for (it in itemsRaw) parsePaymentChannelDeposit(it)],
			nextCursor: nextCursor
		};
		var blockedRaw = obj.get("blocked");
		if (blockedRaw != null) {
			var bObj = requireObject(blockedRaw, "payment channel deposit feed blockage");
			page.blocked = {
				depositId: reqString(bObj, "deposit_id", "payment channel deposit feed blockage"),
				reason: reqString(bObj, "reason", "payment channel deposit feed blockage")
			};
		}
		return page;
	}

	public static function parseRefund(raw:Dynamic):Refund {
		var obj = requireObject(raw, "refund");
		var r:Refund = {
			withdrawalId: reqString(obj, "withdrawal_id", "refund"),
			invoiceId: reqString(obj, "invoice_id", "refund"),
			mode: reqString(obj, "mode", "refund"),
			externalOrderId: reqString(obj, "external_order_id", "refund"),
			status: reqString(obj, "status", "refund"),
			isFinal: reqBool(obj, "is_final", "refund"),
			isTest: reqBool(obj, "is_test", "refund"),
			amount: reqString(obj, "amount", "refund"),
			currency: reqString(obj, "currency", "refund"),
			network: reqString(obj, "network", "refund"),
			destinationAddress: reqString(obj, "destination_address", "refund"),
			firstSender: reqString(obj, "first_sender", "refund"),
			createdAt: reqNum(obj, "created_at", "refund"),
			raw: raw
		};
		var typeVal = optString(obj, "type");
		if (typeVal != null) r.type = typeVal;
		var projectId = optString(obj, "project_id");
		if (projectId != null) r.projectId = projectId;
		var fee = optString(obj, "fee");
		if (fee != null) r.fee = fee;
		var txHash = optString(obj, "tx_hash");
		if (txHash != null) r.txHash = txHash;
		var explorerUrl = optString(obj, "explorer_url");
		if (explorerUrl != null) r.explorerUrl = explorerUrl;
		var completedAt = optNum(obj, "completed_at");
		if (completedAt != null) r.completedAt = completedAt;
		var failedAt = optNum(obj, "failed_at");
		if (failedAt != null) r.failedAt = failedAt;
		var cancelledAt = optNum(obj, "cancelled_at");
		if (cancelledAt != null) r.cancelledAt = cancelledAt;
		return r;
	}

	public static function parseWithdrawal(raw:Dynamic):Withdrawal {
		var obj = requireObject(raw, "withdrawal");
		var w:Withdrawal = {
			withdrawalId: reqString(obj, "withdrawal_id", "withdrawal"),
			externalOrderId: reqString(obj, "external_order_id", "withdrawal"),
			status: reqString(obj, "status", "withdrawal"),
			isFinal: reqBool(obj, "is_final", "withdrawal"),
			isTest: reqBool(obj, "is_test", "withdrawal"),
			amount: reqString(obj, "amount", "withdrawal"),
			currency: reqString(obj, "currency", "withdrawal"),
			network: reqString(obj, "network", "withdrawal"),
			destinationAddress: reqString(obj, "destination_address", "withdrawal"),
			createdAt: reqNum(obj, "created_at", "withdrawal"),
			raw: raw
		};
		var fee = optString(obj, "fee");
		if (fee != null) w.fee = fee;
		var txHash = optString(obj, "tx_hash");
		if (txHash != null) w.txHash = txHash;
		var explorerUrl = optString(obj, "explorer_url");
		if (explorerUrl != null) w.explorerUrl = explorerUrl;
		var completedAt = optNum(obj, "completed_at");
		if (completedAt != null) w.completedAt = completedAt;
		var failedAt = optNum(obj, "failed_at");
		if (failedAt != null) w.failedAt = failedAt;
		var cancelledAt = optNum(obj, "cancelled_at");
		if (cancelledAt != null) w.cancelledAt = cancelledAt;
		return w;
	}

	public static function parsePage<T>(raw:Dynamic, itemParser:(Dynamic) -> T):Page<T> {
		var obj = requireObject(raw, "page");
		var itemsRaw = reqArray(obj, "items", "page");
		var page:Page<T> = {
			items: [for (it in itemsRaw) itemParser(it)]
		};
		var nextCursor = optString(obj, "next_cursor");
		if (nextCursor != null && nextCursor.length > 0) {
			page.nextCursor = nextCursor;
		}
		return page;
	}
}
