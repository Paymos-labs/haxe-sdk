# paymos (Haxe SDK)

Official Haxe 4.3+ SDK for the [Paymos](https://paymos.io) Merchant API v1 and fail-closed HMAC-SHA256 webhook verifier.

Paymos is a custodial cryptocurrency payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet networks** for deposits (**11 networks for withdrawals** — `NEAR` and `SUI` are deposit-only), settling into a unified double-entry merchant balance per asset with no forced conversion and no rolling reserves. Standard incoming processing fee is **1.0%** per settled transfer (Enterprise **0.3%** on request), with **0% Paymos withdrawal commission** and subsidised payout network fees.

- Website: [paymos.io](https://paymos.io)
- Server SDKs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhook Verification Guide: [paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify)
- API Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Supported Currencies & Networks: [paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- Source Repository: [github.com/Paymos-labs/haxe-sdk](https://github.com/Paymos-labs/haxe-sdk)

## Highlights

- **Zero External Dependencies (`dependencies: {}`)**: Pure Haxe 4.3+ standard library (`haxe.crypto.Sha256`, `haxe.crypto.Hmac`, `haxe.crypto.Base64`, `haxe.io.Bytes`, `haxe.Http`, `haxe.Json`) — cross-target compatible across Eval, JS/Node.js, HashLink, C++, JVM, Python, PHP, and Neko.
- **Canonical HMAC-SHA256 Signing (`paymos.Signer`)**: Passes all **20/20** Paymos SDK conformance vectors (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`), empty body hash `""` for bodyless requests, RFC 3986 sorted query encoding, and constant-time byte comparison.
- **Fail-Closed Webhook Verification (`paymos.WebhookVerifier`)**: Verifies `X-Webhook-Signature` (`t={unix},v1={hex}`) over exact raw UTF-8 payload bytes before JSON decoding, supports dual-`v1=` secret rotation and multi-secret receiver lists, enforces replay/future-skew tolerance (default `300s`), and covers all **18** official Paymos webhook event types.
- **Complete Currency & Network Catalog (`paymos.Currencies`)**: All **45 ISO 4217 fiat invoicing currencies** with exact minor-unit precision (`0`: `JPY`, `KRW`, `VND`, `CLP`; `3`: `BHD`, `KWD`; `2`: all other 39), **5 crypto assets** (`USDT`, `USDC`, `USD1`, `DAI` at 2 invoice decimals; gold-backed `XAUT` at 6), **13 deposit networks**, **11 withdrawal networks**, and token-network matrix validation.
- **Hardened Configuration & RFC 9457 Errors (`paymos.PaymosConfig`, `paymos.Errors`)**: Enforces strict public `https://` origins (rejecting `http://`, userinfo, queries, fragments, non-root paths, control characters, loopback/private IPs, and internal hostnames), parses RFC 9457 `ProblemDetails` into typed error subclasses (`PaymosPermissionError` extends `PaymosAuthenticationError`), honors `Retry-After` without ever retrying mutating `POST` requests on 5xx/transport failures, and strictly redacts secrets from `toString()` and exceptions.

## Installation

Install from Haxelib:

```bash
haxelib install paymos
```

Add `-lib paymos` to your `build.hxml`:

```hxml
-lib paymos
-main Main
```

Requires **Haxe 4.3.0+**.

## Quick Start

Both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`) credentials share the single canonical API origin `https://api.paymos.io`.

### Create Invoices, Payment Channels, Refunds & Withdrawals

```haxe
import paymos.Models.RefundMode;
import paymos.Paymos;

class Main {
	static function main() {
		// Payment key (pk_test_* for Sandbox, pk_live_* for Production)
		var payments = Paymos.createClient(
			Sys.getEnv("PAYMOS_PAYMENT_KEY"),
			Sys.getEnv("PAYMOS_PAYMENT_SECRET")
		);

		// Create a fiat-priced invoice (omit network so the payer chooses at checkout)
		var invoice = payments.createInvoice({
			projectId: "prj_example123",
			amount: "49.50",
			currency: "USD",
			externalOrderId: "order-2026-0001",
			products: [
				{
					title: "Studio Pro",
					description: "One-month access",
					quantity: 1,
					unitAmount: "49.50"
				}
			]
		});
		Sys.println('Checkout URL: ${invoice.paymentUrl}');

		// Host-to-Host checkout: lock token & network directly
		var locked = payments.confirmPayment(invoice.invoiceId, "USDT", "TRC20");
		Sys.println('Deposit address: ${locked.payment.address}');

		// Create or fetch a permanent Payment Channel for a customer
		var channel = payments.createPaymentChannel("prj_example123", "customer-42");
		Sys.println('Channel ID: ${channel.id}');

		// Issue a server-calculated refund ("full" or "overpayment")
		var refund = payments.createRefund(invoice.invoiceId, RefundMode.FULL, "refund-2026-0001");
		Sys.println('Refund withdrawal ID: ${refund.withdrawalId}');

		// Payout key (rk_test_* for Sandbox, rk_live_* for Production)
		var payouts = Paymos.createClient(
			Sys.getEnv("PAYMOS_PAYOUT_KEY"),
			Sys.getEnv("PAYMOS_PAYOUT_SECRET")
		);

		var balances = payouts.getBalances();
		for (b in balances) {
			Sys.println('${b.currency}: ${b.available}');
		}

		var withdrawal = payouts.createWithdrawal({
			destinationAddress: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
			network: "TRC20",
			currency: "USDT",
			amount: "25.00",
			externalOrderId: "payout-2026-0001"
		});
		Sys.println('Withdrawal ID: ${withdrawal.withdrawalId}');
	}
}
```

### Verify Webhooks (`X-Webhook-Signature`)

Always verify the **exact raw UTF-8 request body** before decoding JSON, and deduplicate deliveries using `event.eventId` from the verified payload (use `X-Webhook-Id` only for logging).

```haxe
import paymos.Errors.PaymosWebhookError;
import paymos.WebhookVerifier;

function handleWebhook(signatureHeader:String, rawBody:String, secret:String):Void {
	var verifier = new WebhookVerifier(secret, 300);
	try {
		var event = verifier.constructEvent(signatureHeader, rawBody);
		switch (event.eventType) {
			case WebhookEventTypes.INVOICE_PAID, WebhookEventTypes.INVOICE_PAID_OVER:
				var invoiceId = Reflect.field(event.data, "invoice_id");
				Sys.println('Paid invoice ${invoiceId} (event ${event.eventId})');
			case WebhookEventTypes.PAYMENT_CHANNEL_DEPOSIT_CONFIRMED:
				Sys.println('Confirmed channel deposit (event ${event.eventId})');
			case WebhookEventTypes.WITHDRAWAL_COMPLETED:
				Sys.println('Withdrawal or refund completed (event ${event.eventId})');
			default:
				Sys.println('Received ${event.eventType} (${event.eventId})');
		}
	} catch (e:PaymosWebhookError) {
		// Return HTTP 400 / 401
		Sys.println('Webhook rejected: ${e.message}');
	}
}
```

### Custom `Transport` (`sys` Built-in vs JS / Node.js)

- **Haxe `sys` targets** (Eval, HashLink, C++, JVM, Python, PHP, Neko): `PaymosClient` uses the built-in synchronous `paymos.HttpTransport` (`sys.Http`) by default with strict HTTPS enforcement, bounded response reads (10 MiB), and zero automatic redirects.
- **JavaScript / Node.js targets**: Inject a custom `paymos.Transport` implementation into `PaymosClient` (all signing, webhook verification, currency validation, and models work natively across JS and `-D nodejs`). **Never embed Paymos API secrets (`sk_*`) or webhook secrets (`whsec_*`) in browser JavaScript** — Merchant API credentials are strictly server-side.

```haxe
import paymos.PaymosClient;
import paymos.PaymosConfig;
import paymos.Transport;

class CustomTransport implements Transport {
	public function new() {}
	public function request(req:HttpRequest):HttpResponse {
		// Forward req.method, req.url, req.headers, req.body using your HTTP stack
		return {status: 200, body: '{"server_time":1700000000}', headers: new Map<String, String>()};
	}
}

var client = new PaymosClient(new PaymosConfig("pk_test_...", "sk_test_..."), new CustomTransport());
```

## Supported Assets & Networks

| Network | Code | USDT | USDC | USD1 | DAI | XAUT | Withdrawals |
|---|---|---:|---:|---:|---:|---:|---|
| Tron | `TRC20` | Yes | — | — | — | — | Yes |
| Ethereum | `ERC20` | Yes | Yes | Yes | Yes | Yes | Yes |
| BNB Smart Chain | `BEP20` | Yes | Yes | — | — | — | Yes |
| Polygon PoS | `POLYGON` | Yes | Yes | — | — | — | Yes |
| Arbitrum One | `ARBITRUM` | Yes | Yes | — | — | — | Yes |
| Optimism | `OPTIMISM` | Yes | Yes | — | — | — | Yes |
| Base | `BASE` | — | Yes | — | — | — | Yes |
| TON | `TON` | Yes | — | — | — | — | Yes |
| Avalanche | `AVAX` | Yes | Yes | — | — | — | Yes |
| Solana | `SOL` | Yes | Yes | Yes | — | — | Yes |
| NEAR | `NEAR` | Yes | Yes | — | — | — | Deposit-only |
| Plasma | `PLASMA` | Yes | — | — | — | — | Yes |
| Sui | `SUI` | — | Yes | — | — | — | Deposit-only |

## Running Tests & Packaging

```bash
# Eval target (--interp)
haxe -cp src -cp tests -main TestMain --interp

# JavaScript target (Node.js — standard & -D nodejs)
haxe -cp src -cp tests -main TestMain -js dist/test.js
node dist/test.js
haxe -cp src -cp tests -main TestMain -D nodejs -js dist/test-node.js
node dist/test-node.js

# Build deterministic Haxelib release archive (dist/paymos-1.0.0.zip)
python3 scripts/pack_haxelib.py
```

## Support & License

- Support: `support@paymos.io`
- Maintainer: Alex Volkov (`alex@paymos.io`) — Paymos Labs
- License: [MIT](LICENSE) — Copyright (c) 2026 Paymos Labs
