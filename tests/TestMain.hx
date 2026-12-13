import haxe.Json;
import haxe.io.Bytes;
import haxe.io.Encoding;
import paymos.Currencies;
import paymos.Errors;
import paymos.HttpTransport;
import paymos.Models;
import paymos.Paymos;
import paymos.PaymosClient;
import paymos.PaymosConfig;
import paymos.Signer;
import paymos.Transport;
import paymos.WebhookVerifier;

private typedef MockHandler = (HttpRequest) -> HttpResponse;

private class MockTransport implements Transport {
	public final requests:Array<HttpRequest> = [];
	final handlers:Array<MockHandler>;
	var idx:Int = 0;

	public function new(handlers:Array<MockHandler>) {
		this.handlers = handlers;
	}

	public function request(req:HttpRequest):HttpResponse {
		requests.push(req);
		if (idx >= handlers.length) {
			throw new PaymosTransportError("MockTransport exhausted.");
		}
		var h = handlers[idx];
		idx++;
		return h(req);
	}
}

private typedef TonVectorExpect = {
	var path:Array<String>;
	var value:Dynamic;
}

private typedef TonVector = {
	var name:String;
	var eventId:String;
	var eventType:String;
	var version:Int;
	var header:String;
	var rawBody:String;
	var expect:Array<TonVectorExpect>;
}

class TestMain {
	static var passed:Int = 0;
	static var failed:Int = 0;
	static var assertions:Int = 0;

	static function test(name:String, fn:() -> Void):Void {
		try {
			fn();
			passed++;
		} catch (e:Dynamic) {
			failed++;
			var line = '[FAIL] ${name}: ${Std.string(e)}';
			#if sys
			Sys.println(line);
			#else
			trace(line);
			#end
		}
	}

	static function assertTrue(cond:Bool, msg:String):Void {
		assertions++;
		if (!cond) {
			throw 'Assertion failed: ${msg}';
		}
	}

	static function assertFalse(cond:Bool, msg:String):Void {
		assertTrue(!cond, msg);
	}

	static function assertEquals<T>(expected:T, actual:T, msg:String):Void {
		assertions++;
		if (expected != actual) {
			throw 'Assertion failed (${msg}): expected=${Std.string(expected)} actual=${Std.string(actual)}';
		}
	}

	static function assertThrows<T>(cls:Class<T>, fn:() -> Void, msg:String):T {
		assertions++;
		try {
			fn();
		} catch (e:Dynamic) {
			if (Std.isOfType(e, cls)) {
				return cast e;
			}
			throw 'Assertion failed (${msg}): threw unexpected type ${Type.getClassName(Type.getClass(e))}: ${Std.string(e)}';
		}
		throw 'Assertion failed (${msg}): expected exception ${Type.getClassName(cls)} but none was thrown';
	}

	static function getNestedField(root:Dynamic, path:Array<String>):Dynamic {
		var cur:Dynamic = root;
		for (seg in path) {
			if (cur == null) {
				return null;
			}
			cur = Reflect.field(cur, seg);
		}
		return cur;
	}

	static function okJson(body:Dynamic, status:Int = 200, ?headers:Map<String, String>):HttpResponse {
		return {
			status: status,
			body: Json.stringify(body),
			headers: headers != null ? headers : new Map<String, String>()
		};
	}

	public static function main():Void {
		runConformance20Vectors();
		runWebhookEdgeCases();
		runCurrencyAndNetworkTests();
		runConfigAndSecurityTests();
		runClientEndpointAndContractTests();

		var target = #if eval "eval" #elseif js "js" #elseif hl "hl" #elseif cpp "cpp" #elseif jvm "jvm" #elseif python "python" #elseif php "php" #else "other" #end;
		var summary = 'Paymos Haxe SDK [${target}]: ${passed} tests passed, ${failed} failed (${assertions} assertions).';
		#if sys
		Sys.println(summary);
		if (failed > 0) {
			Sys.exit(1);
		}
		#else
		trace(summary);
		if (failed > 0) {
			throw summary;
		}
		#end
	}

	// =========================================================================
	// 1. All 20/20 Canonical Conformance Vectors (plugins/sdk-conformance/contract.json)
	// =========================================================================
	static function runConformance20Vectors():Void {
		// Vector 1/20: post_signing
		test("conformance 01/20: post_signing", () -> {
			var body = '{"amount":"10.00"}';
			assertEquals(
				"e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
				Signer.sha256Hex(body),
				"post_signing body_sha256"
			);
			assertEquals(
				"AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
				Signer.signRequest("sk_test_secret", "1700000000", "POST", "/v1/invoices", "", body),
				"post_signing signature"
			);
			assertEquals(
				"HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
				Signer.authorizationHeader("pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices", "", body),
				"post_signing authorization"
			);
		});

		// Vector 2/20: post_empty_body_signing
		test("conformance 02/20: post_empty_body_signing", () -> {
			var canonical = Signer.buildStringToSign("1700000000", "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "");
			assertEquals("1700000000\nPOST\n/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel\n\n", canonical, "empty body trailing newline");
			assertEquals(
				"3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
				Signer.signRequest("sk_test_secret", "1700000000", "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", ""),
				"post_empty_body_signing signature"
			);
			assertEquals(
				"HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
				Signer.authorizationHeader("pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", ""),
				"post_empty_body_signing authorization"
			);
		});

		// Vector 3/20: get_query_signing
		test("conformance 03/20: get_query_signing", () -> {
			var q = Signer.buildQuery([
				{key: "status", value: "paid_over"},
				{key: "project_id", value: "prj/a"},
				{key: "limit", value: "50"},
				{key: "status", value: "paid"}
			]);
			assertEquals("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", q, "canonical RFC 3986 sorted query");
			assertEquals(
				"O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
				Signer.signRequest("sk_test_secret", "1700000000", "GET", "/v1/invoices", q, ""),
				"get_query_signing signature"
			);
			assertEquals(
				"HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
				Signer.authorizationHeader("pk_test_key", "sk_test_secret", "1700000000", "GET", "/v1/invoices", q, ""),
				"get_query_signing authorization"
			);
		});

		// Vector 4/20: dual-v1 webhook rotation vector
		test("conformance 04/20: webhook dual-v1 rotation", () -> {
			var secret = "whsec_test_secret";
			var rawBody = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
			var expectedSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
			var header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=" + expectedSig;

			assertEquals(expectedSig, WebhookVerifier.computeSignature(secret, 1700000000.0, rawBody), "webhook hmac hex");
			var verifier = new WebhookVerifier(secret, 300, () -> 1700000000.0, true);
			assertTrue(verifier.verify(header, rawBody, 1700000000.0), "dual-v1 verify passes");
			var event = verifier.constructEvent(header, rawBody, 1700000000.0);
			assertEquals("evt_123", event.eventId, "event_id");
			assertEquals("invoice.paid", event.eventType, "event_type");
			assertEquals(1, event.version, "version");
			assertEquals(1700000000.0, event.occurredAt, "occurred_at");
			assertTrue(event.isKnownEventType, "isKnownEventType");
			assertEquals("inv_123", Reflect.field(event.data, "invoice_id"), "data.invoice_id");
		});

		// Vectors 5..20/20: all 16 TON webhook vectors from contract.json
		var tonVectors:Array<TonVector> = [
			{
				name: "invoice_raw",
				eventId: "evt_invoice_raw",
				eventType: "invoice.paid",
				version: 1,
				header: "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
				rawBody: '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
				expect: [
					{path: ["payment", "address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["payment", "contract_address"], value: "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"},
					{path: ["payment", "expected"], value: "10.50"},
					{path: ["payment", "network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "withdrawal_raw",
				eventId: "evt_withdrawal_raw",
				eventType: "withdrawal.completed",
				version: 1,
				header: "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
				rawBody: '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
				expect: [
					{path: ["destination_address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["amount"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "refund_raw",
				eventId: "evt_refund_raw",
				eventType: "withdrawal.completed",
				version: 1,
				header: "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
				rawBody: '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
				expect: [
					{path: ["destination_address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["first_sender"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["amount"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false},
					{path: ["invoice_id"], value: "inv_1"},
					{path: ["mode"], value: "overpayment"},
					{path: ["external_order_id"], value: "refund-order-1"},
					{path: ["is_final"], value: true},
					{path: ["created_at"], value: 1700000000},
					{path: ["completed_at"], value: 1700000000}
				]
			},
			{
				name: "channel_deposit_raw",
				eventId: "evt_channel_deposit_raw",
				eventType: "payment_channel.deposit.confirmed",
				version: 1,
				header: "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
				rawBody: '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
				expect: [
					{path: ["contract_address"], value: "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"},
					{path: ["source_address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["destination_address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["gross"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "invoice_friendly",
				eventId: "evt_invoice_friendly",
				eventType: "invoice.paid",
				version: 1,
				header: "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
				rawBody: '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
				expect: [
					{path: ["payment", "address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["payment", "contract_address"], value: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"},
					{path: ["payment", "expected"], value: "10.50"},
					{path: ["payment", "network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "withdrawal_friendly",
				eventId: "evt_withdrawal_friendly",
				eventType: "withdrawal.completed",
				version: 1,
				header: "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
				rawBody: '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
				expect: [
					{path: ["destination_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["amount"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "refund_friendly",
				eventId: "evt_refund_friendly",
				eventType: "withdrawal.completed",
				version: 1,
				header: "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
				rawBody: '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
				expect: [
					{path: ["destination_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["first_sender"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["amount"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false},
					{path: ["invoice_id"], value: "inv_1"},
					{path: ["mode"], value: "overpayment"},
					{path: ["external_order_id"], value: "refund-order-1"},
					{path: ["is_final"], value: true},
					{path: ["created_at"], value: 1700000000},
					{path: ["completed_at"], value: 1700000000},
					{path: ["type"], value: "refund"},
					{path: ["project_id"], value: "prj_1"}
				]
			},
			{
				name: "channel_deposit_friendly",
				eventId: "evt_channel_deposit_friendly",
				eventType: "payment_channel.deposit.confirmed",
				version: 1,
				header: "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
				rawBody: '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
				expect: [
					{path: ["contract_address"], value: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"},
					{path: ["source_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["destination_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["gross"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "invoice_v1",
				eventId: "evt_invoice_v1",
				eventType: "invoice.paid",
				version: 1,
				header: "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
				rawBody: '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
				expect: [
					{path: ["payment", "address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["payment", "contract_address"], value: "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"},
					{path: ["payment", "expected"], value: "10.50"},
					{path: ["payment", "network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "withdrawal_v1",
				eventId: "evt_withdrawal_v1",
				eventType: "withdrawal.completed",
				version: 1,
				header: "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
				rawBody: '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
				expect: [
					{path: ["destination_address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["amount"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "refund_v1",
				eventId: "evt_refund_v1",
				eventType: "withdrawal.completed",
				version: 1,
				header: "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
				rawBody: '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
				expect: [
					{path: ["destination_address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["first_sender"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["amount"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false},
					{path: ["type"], value: "refund"},
					{path: ["invoice_id"], value: "inv_1"}
				]
			},
			{
				name: "channel_deposit_v1",
				eventId: "evt_channel_deposit_v1",
				eventType: "payment_channel.deposit.confirmed",
				version: 1,
				header: "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
				rawBody: '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
				expect: [
					{path: ["contract_address"], value: "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"},
					{path: ["source_address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["destination_address"], value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"},
					{path: ["gross"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "invoice_v2",
				eventId: "evt_invoice_v2",
				eventType: "invoice.paid",
				version: 2,
				header: "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
				rawBody: '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
				expect: [
					{path: ["payment", "address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["payment", "contract_address"], value: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"},
					{path: ["payment", "expected"], value: "10.50"},
					{path: ["payment", "network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "withdrawal_v2",
				eventId: "evt_withdrawal_v2",
				eventType: "withdrawal.completed",
				version: 2,
				header: "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
				rawBody: '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
				expect: [
					{path: ["destination_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["amount"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			},
			{
				name: "refund_v2",
				eventId: "evt_refund_v2",
				eventType: "withdrawal.completed",
				version: 2,
				header: "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
				rawBody: '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
				expect: [
					{path: ["destination_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["first_sender"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["amount"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false},
					{path: ["type"], value: "refund"},
					{path: ["invoice_id"], value: "inv_1"}
				]
			},
			{
				name: "channel_deposit_v2",
				eventId: "evt_channel_deposit_v2",
				eventType: "payment_channel.deposit.confirmed",
				version: 2,
				header: "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
				rawBody: '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
				expect: [
					{path: ["contract_address"], value: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"},
					{path: ["source_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["destination_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"},
					{path: ["gross"], value: "10.50"},
					{path: ["network"], value: "TON"},
					{path: ["is_test"], value: false}
				]
			}
		];

		var tonVerifier = new WebhookVerifier("whsec_sdk_fixture", 300, () -> 1700000000.0, true);
		for (i in 0...tonVectors.length) {
			var v = tonVectors[i];
			var num = i + 5;
			var padded = num < 10 ? '0${num}' : '${num}';
			test('conformance ${padded}/20: ton_webhooks.${v.name}', () -> {
				var evt = tonVerifier.constructEvent(v.header, v.rawBody, 1700000000.0);
				assertEquals(v.eventId, evt.eventId, '${v.name} event_id');
				assertEquals(v.eventType, evt.eventType, '${v.name} event_type');
				assertEquals(v.version, evt.version, '${v.name} version');
				assertEquals(1700000000.0, evt.occurredAt, '${v.name} occurred_at');
				assertTrue(evt.isKnownEventType, '${v.name} isKnownEventType');
				for (exp in v.expect) {
					var actual = getNestedField(evt.data, exp.path);
					assertEquals(exp.value, actual, '${v.name} data.${exp.path.join(".")}');
				}
			});
		}
	}

	// =========================================================================
	// 2. Webhook Edge Cases, Replay/Skew, Unicode UTF-8, All 18 Event Types
	// =========================================================================
	static function runWebhookEdgeCases():Void {
		test("webhook: replay window, future skew, boundary tolerance, and multi-secret rotation", () -> {
			var oldSecret = "whsec_old_rotation_secret";
			var newSecret = "whsec_new_rotation_secret";
			var body = '{"event_id":"evt_rot","event_type":"invoice.paid_over","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot"}}';
			var sigNew = WebhookVerifier.computeSignature(newSecret, 1700000000.0, body);
			var sigOld = WebhookVerifier.computeSignature(oldSecret, 1700000000.0, body);
			var dualHeader = 't=1700000000,v1=${sigNew},v1=${sigOld}';

			var verifierOld = new WebhookVerifier(oldSecret, 300);
			assertTrue(verifierOld.verify(dualHeader, body, 1700000000.0), "old secret matches second v1");
			assertTrue(verifierOld.verify(dualHeader, body, 1700000300.0), "exact +300s boundary allowed");
			assertTrue(verifierOld.verify(dualHeader, body, 1699999700.0), "exact -300s boundary allowed");
			assertFalse(verifierOld.verify(dualHeader, body, 1700000301.0), "+301s replay rejected");
			assertFalse(verifierOld.verify(dualHeader, body, 1699999699.0), "-301s future skew rejected");

			assertThrows(PaymosTimestampSkewError, () -> verifierOld.assertValid(dualHeader, body, 1700000301.0), "replay throws TimestampSkewError");
			assertThrows(PaymosTimestampSkewError, () -> verifierOld.assertValid(dualHeader, body, 1699999699.0), "future skew throws TimestampSkewError");
			assertThrows(PaymosTimestampSkewError, () -> verifierOld.assertValid(dualHeader, body, Math.NaN), "NaN clock throws TimestampSkewError");
			assertThrows(PaymosTimestampSkewError, () -> verifierOld.assertValid(dualHeader, body, -5.0), "negative clock throws TimestampSkewError");

			// Multi-secret verifier accepts single-v1 signed by either secret
			var multi = WebhookVerifier.withSecrets([oldSecret, newSecret], 300);
			assertTrue(multi.verify('t=1700000000,v1=${sigOld}', body, 1700000000.0), "multi accepts old secret");
			assertTrue(multi.verify('t=1700000000,v1=${sigNew}', body, 1700000000.0), "multi accepts new secret");

			// Zero tolerance allows exact timestamp match only
			var zeroTol = new WebhookVerifier(newSecret, 0);
			assertTrue(zeroTol.verify('t=1700000000,v1=${sigNew}', body, 1700000000.0), "zero tolerance exact match");
			assertFalse(zeroTol.verify('t=1700000000,v1=${sigNew}', body, 1700000001.0), "zero tolerance rejects +1s");
		});

		test("webhook: rejects malformed headers, tampered body, and never leaks secret", () -> {
			var secret = "whsec_ultra_sensitive_999";
			var body = '{"event_id":"evt_m","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_m"}}';
			var sig = WebhookVerifier.computeSignature(secret, 1700000000.0, body);
			var verifier = new WebhookVerifier(secret, 300);

			assertTrue(verifier.toString().indexOf(secret) < 0, "verifier.toString redacts secret");
			assertTrue(verifier.toString().indexOf("REDACTED") >= 0, "verifier.toString shows REDACTED");

			var badHeaders = [
				"",
				"   ",
				'v1=${sig}',
				"t=1700000000",
				't=1700000000,t=1700000000,v1=${sig}',
				't=-1700000000,v1=${sig}',
				't=+1700000000,v1=${sig}',
				't=1_700_000_000,v1=${sig}',
				't=0x6553f100,v1=${sig}',
				't=01700000000,v1=${sig}',
				't=9999999999999,v1=${sig}',
				't=0,v1=${sig}',
				't=abc,v1=${sig}',
				't=1700000000,v1=deadbeef',
				't=1700000000,v1=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz',
				't=1700000000,v1=${sig}\r\nX-Injected: 1',
				"malformed_segment_without_equals"
			];
			for (h in badHeaders) {
				var err = assertThrows(PaymosSignatureMismatchError, () -> verifier.assertValid(h, body, 1700000000.0), 'reject malformed header: ${h}');
				assertTrue(err.message.indexOf(secret) < 0, "error message never leaks secret");
			}

			// Tampered body rejected before JSON parse
			var errTampered = assertThrows(
				PaymosSignatureMismatchError,
				() -> verifier.constructEvent('t=1700000000,v1=${sig}', body + " ", 1700000000.0),
				"tampered trailing space rejected"
			);
			assertTrue(errTampered.message.indexOf(secret) < 0, "tampered error never leaks secret");

			// Negative tolerance and whitespace-padded secret rejected
			assertThrows(PaymosConfigurationError, () -> new WebhookVerifier(secret, -1), "negative tolerance rejected");
			assertThrows(PaymosConfigurationError, () -> new WebhookVerifier("   ", 300), "blank secret rejected");
			assertThrows(PaymosConfigurationError, () -> new WebhookVerifier(" whsec_padded", 300), "leading space in secret rejected");
			assertThrows(PaymosConfigurationError, () -> new WebhookVerifier("whsec_padded ", 300), "trailing space in secret rejected");
		});

		test("webhook: raw Bytes verification and JSON non-object string rejection", () -> {
			var secret = "whsec_raw_bytes_key";
			var rawStr = '{"event_id":"evt_bytes","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"Кириллица €10"}}';
			var rawBytes = Bytes.ofString(rawStr, Encoding.UTF8);
			var sig = WebhookVerifier.computeSignatureBytes(secret, 1700000000.0, rawBytes);
			var header = 't=1700000000,v1=${sig}';
			var verifier = new WebhookVerifier(secret, 300, () -> 1700000000.0, true);

			assertTrue(verifier.verifyBytes(header, rawBytes, 1700000000.0), "verifyBytes succeeds");
			var evt = verifier.constructEventBytes(header, rawBytes, 1700000000.0);
			assertEquals("evt_bytes", evt.eventId, "constructEventBytes event_id");
			assertEquals("Кириллица €10", Reflect.field(evt.data, "note"), "constructEventBytes UTF-8 payload");

			// Mutated byte fails before JSON parse
			var mutated = Bytes.ofString(rawStr + " ", Encoding.UTF8);
			assertFalse(verifier.verifyBytes(header, mutated, 1700000000.0), "mutated raw bytes rejected");

			// HIGH-1 regression: JSON string root ("hello") and JSON string data ("not-an-object")
			var strRoot = '"hello"';
			var strRootSig = WebhookVerifier.computeSignature(secret, 1700000000.0, strRoot);
			assertThrows(
				PaymosWebhookError,
				() -> verifier.constructEvent('t=1700000000,v1=${strRootSig}', strRoot, 1700000000.0),
				"JSON string root rejected by constructEvent"
			);

			var badDataBody = '{"event_id":"evt_bd","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":"not-an-object"}';
			var badDataSig = WebhookVerifier.computeSignature(secret, 1700000000.0, badDataBody);
			assertThrows(
				PaymosWebhookError,
				() -> verifier.constructEvent('t=1700000000,v1=${badDataSig}', badDataBody, 1700000000.0),
				"JSON string data rejected by constructEvent"
			);

			assertFalse(PaymosError.isJsonObject("hello"), "isJsonObject(String) must be false");
			assertFalse(PaymosError.isJsonObject([1, 2]), "isJsonObject(Array) must be false");
			assertFalse(PaymosError.isJsonObject(null), "isJsonObject(null) must be false");
			assertTrue(PaymosError.isJsonObject({ok: true}), "isJsonObject(object) must be true");
			assertThrows(PaymosError, () -> ModelParser.parseInvoice("not-an-object"), "ModelParser rejects JSON string");
		});

		test("webhook: Unicode UTF-8 payloads and constant-time comparison", () -> {
			var secret = "whsec_utf8_тест_🔑";
			var body = '{"event_id":"evt_utf8","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"Оплата €50 — 支付成功 🔒"}}';
			var sig = WebhookVerifier.computeSignature(secret, 1700000000.0, body);
			assertEquals(64, sig.length, "hex digest length 64");

			var verifier = new WebhookVerifier(secret, 300);
			var evt = verifier.constructEvent('t=1700000000,v1=${sig.toUpperCase()}', body, 1700000000.0);
			assertEquals("Оплата €50 — 支付成功 🔒", Reflect.field(evt.data, "note"), "UTF-8 payload preserved");

			assertTrue(Signer.constantTimeEquals("abc123", "abc123"), "ct equal ASCII");
			assertFalse(Signer.constantTimeEquals("abc123", "abc124"), "ct different last char");
			assertFalse(Signer.constantTimeEquals("abc123", "abc12"), "ct different length");
			assertFalse(Signer.constantTimeEquals("abc", ""), "ct non-empty vs empty");
			assertTrue(Signer.constantTimeEquals("привет🔒", "привет🔒"), "ct equal UTF-8");
			assertFalse(Signer.constantTimeEquals("привет🔒", "привет🔓"), "ct different UTF-8");
			assertFalse(Signer.constantTimeEquals(null, "a"), "ct null rejected");

			// Request signing with multi-byte UTF-8 body
			var utf8Body = '{"title":"Подписка — 支付 €10"}';
			var expectedHash = Signer.sha256HexBytes(Bytes.ofString(utf8Body, Encoding.UTF8));
			assertEquals(expectedHash, Signer.sha256Hex(utf8Body), "UTF-8 body sha256 matches raw UTF-8 bytes");
		});

		test("webhook: all 18 official Paymos event types and strictEventTypes enforcement", () -> {
			assertEquals(18, WebhookEventTypes.ALL.length, "exact 18 official event types");
			var secret = "whsec_events_18";
			var strictVerifier = new WebhookVerifier(secret, 300, () -> 1700000000.0, true);
			var relaxedVerifier = new WebhookVerifier(secret, 300, () -> 1700000000.0, false);

			for (eventType in WebhookEventTypes.ALL) {
				assertTrue(WebhookEventTypes.isKnown(eventType), 'known event type: ${eventType}');
				var raw = Json.stringify({
					event_id: "evt_" + StringTools.replace(eventType, ".", "_"),
					event_type: eventType,
					version: 1,
					occurred_at: 1700000000,
					data: {ok: true}
				});
				var sig = WebhookVerifier.computeSignature(secret, 1700000000.0, raw);
				var evt = strictVerifier.constructEvent('t=1700000000,v1=${sig}', raw, 1700000000.0);
				assertEquals(eventType, evt.eventType, 'parsed event type ${eventType}');
				assertTrue(evt.isKnownEventType, 'isKnownEventType true for ${eventType}');
			}

			// Unknown future event type
			var unknownRaw = '{"event_id":"evt_future","event_type":"future.event","version":1,"occurred_at":1700000000,"data":{}}';
			var unknownSig = WebhookVerifier.computeSignature(secret, 1700000000.0, unknownRaw);
			assertFalse(WebhookEventTypes.isKnown("future.event"), "future.event is unknown");
			assertThrows(
				PaymosWebhookError,
				() -> strictVerifier.constructEvent('t=1700000000,v1=${unknownSig}', unknownRaw, 1700000000.0),
				"strict mode rejects unknown event type"
			);
			var relaxedEvt = relaxedVerifier.constructEvent('t=1700000000,v1=${unknownSig}', unknownRaw, 1700000000.0);
			assertEquals("future.event", relaxedEvt.eventType, "relaxed mode allows forward-compatible event type");
			assertFalse(relaxedEvt.isKnownEventType, "isKnownEventType false for unknown event type");
		});
	}

	// =========================================================================
	// 3. Currencies (45 Fiat), Crypto Assets (4 Stablecoins + 1 Gold XAUT), 13 Networks
	// =========================================================================
	static function runCurrencyAndNetworkTests():Void {
		test("currencies: exact 45 ISO 4217 fiat currencies & minor units", () -> {
			var allFiat = Currencies.getAllFiatCurrencies();
			assertEquals(45, allFiat.length, "exact 45 fiat currencies");

			var zeroDec = ["JPY", "KRW", "VND", "CLP"];
			var threeDec = ["BHD", "KWD"];
			var count0 = 0;
			var count2 = 0;
			var count3 = 0;

			for (code in allFiat) {
				assertTrue(Currencies.isFiat(code), '${code} isFiat');
				assertTrue(Currencies.isSupportedCurrency(code), '${code} isSupportedCurrency');
				assertFalse(Currencies.isCryptoAsset(code), '${code} is not crypto');
				var dec = Currencies.getMinorUnits(code);
				if (zeroDec.indexOf(code) >= 0) {
					assertEquals(0, dec, '${code} has 0 minor units');
					count0++;
					assertEquals("1000", Currencies.validateAmount("1000", code), '${code} accepts integer');
					assertThrows(PaymosValidationError, () -> Currencies.validateAmount("1000.5", code), '${code} rejects decimals');
				} else if (threeDec.indexOf(code) >= 0) {
					assertEquals(3, dec, '${code} has 3 minor units');
					count3++;
					assertEquals("1.234", Currencies.validateAmount("1.234", code), '${code} accepts 3 decimals');
					assertThrows(PaymosValidationError, () -> Currencies.validateAmount("1.2345", code), '${code} rejects 4 decimals');
				} else {
					assertEquals(2, dec, '${code} has 2 minor units');
					count2++;
					assertEquals("49.95", Currencies.validateAmount("49.95", code), '${code} accepts 2 decimals');
					assertThrows(PaymosValidationError, () -> Currencies.validateAmount("49.951", code), '${code} rejects 3 decimals');
				}
			}
			assertEquals(4, count0, "4 zero-decimal fiat currencies");
			assertEquals(2, count3, "2 three-decimal fiat currencies");
			assertEquals(39, count2, "39 two-decimal fiat currencies");
		});

		test("currencies: 4 stablecoins + 1 gold-backed XAUT, 13 deposit / 11 withdrawal networks", () -> {
			assertEquals(4, Currencies.SUPPORTED_STABLECOINS.length, "4 stablecoins");
			assertEquals(1, Currencies.SUPPORTED_GOLD_ASSETS.length, "1 gold-backed asset");
			assertEquals(5, Currencies.SUPPORTED_CRYPTO_ASSETS.length, "5 crypto assets");
			assertEquals(13, Currencies.SUPPORTED_DEPOSIT_NETWORKS.length, "13 deposit networks");
			assertEquals(11, Currencies.SUPPORTED_WITHDRAWAL_NETWORKS.length, "11 withdrawal networks");

			for (sc in ["USDT", "USDC", "USD1", "DAI"]) {
				assertTrue(Currencies.isCryptoAsset(sc), '${sc} isCryptoAsset');
				assertTrue(Currencies.isStablecoin(sc), '${sc} isStablecoin');
				assertFalse(Currencies.isGoldBackedAsset(sc), '${sc} not gold');
				assertEquals(2, Currencies.getMinorUnits(sc), '${sc} 2 invoice decimals');
				assertEquals("10.25", Currencies.validateAmount("10.25", sc), '${sc} valid amount');
				assertThrows(PaymosValidationError, () -> Currencies.validateAmount("10.255", sc), '${sc} rejects 3 decimals');
			}

			assertTrue(Currencies.isCryptoAsset("XAUT"), "XAUT isCryptoAsset");
			assertFalse(Currencies.isStablecoin("XAUT"), "XAUT is NOT a stablecoin");
			assertTrue(Currencies.isGoldBackedAsset("XAUT"), "XAUT isGoldBackedAsset");
			assertEquals(6, Currencies.getMinorUnits("XAUT"), "XAUT has 6 invoice decimals");
			assertEquals("0.015625", Currencies.validateAmount("0.015625", "XAUT"), "XAUT accepts 6 decimals");
			assertThrows(PaymosValidationError, () -> Currencies.validateAmount("0.0156251", "XAUT"), "XAUT rejects 7 decimals");

			// Native gas assets must NOT be supported
			for (nativeCoin in ["BTC", "ETH", "BNB", "TRX", "SOL", "GRAM", "AVAX", "SUI", "NEAR"]) {
				assertFalse(Currencies.isSupportedCurrency(nativeCoin), '${nativeCoin} not supported');
			}

			// Deposit vs withdrawal networks
			assertTrue(Currencies.isDepositNetwork("NEAR"), "NEAR deposit supported");
			assertTrue(Currencies.isDepositNetwork("SUI"), "SUI deposit supported");
			assertFalse(Currencies.isWithdrawalNetwork("NEAR"), "NEAR withdrawal NOT supported");
			assertFalse(Currencies.isWithdrawalNetwork("SUI"), "SUI withdrawal NOT supported");
			assertTrue(Currencies.isDepositOnlyNetwork("NEAR"), "NEAR deposit-only");
			assertTrue(Currencies.isDepositOnlyNetwork("SUI"), "SUI deposit-only");
			assertTrue(Currencies.isWithdrawalNetwork("PLASMA"), "PLASMA withdrawal supported");
			assertTrue(Currencies.isWithdrawalNetwork("TON"), "TON withdrawal supported");

			// Token-network deposit matrix
			assertEquals(11, Currencies.getNetworksForAsset("USDT").length, "USDT on 11 networks");
			assertEquals(10, Currencies.getNetworksForAsset("USDC").length, "USDC on 10 networks");
			assertEquals(2, Currencies.getNetworksForAsset("USD1").length, "USD1 on 2 networks");
			assertEquals(1, Currencies.getNetworksForAsset("DAI").length, "DAI on 1 network");
			assertEquals(1, Currencies.getNetworksForAsset("XAUT").length, "XAUT on 1 network");

			assertTrue(Currencies.isAssetSupportedOnNetwork("USDT", "TRC20"), "USDT on TRC20");
			assertTrue(Currencies.isAssetSupportedOnNetwork("USDT", "TON"), "USDT on TON");
			assertTrue(Currencies.isAssetSupportedOnNetwork("USDT", "PLASMA"), "USDT on PLASMA");
			assertFalse(Currencies.isAssetSupportedOnNetwork("USDT", "BASE"), "USDT NOT on BASE");
			assertFalse(Currencies.isAssetSupportedOnNetwork("USDT", "SUI"), "USDT NOT on SUI");
			assertTrue(Currencies.isAssetSupportedOnNetwork("USDC", "BASE"), "USDC on BASE");
			assertTrue(Currencies.isAssetSupportedOnNetwork("USDC", "SUI"), "USDC on SUI");
			assertFalse(Currencies.isAssetSupportedOnNetwork("USDC", "TRC20"), "USDC NOT on TRC20");
			assertTrue(Currencies.isAssetSupportedOnNetwork("USD1", "SOL"), "USD1 on SOL");
			assertFalse(Currencies.isAssetSupportedOnNetwork("USD1", "TRC20"), "USD1 NOT on TRC20");
			assertTrue(Currencies.isAssetSupportedOnNetwork("XAUT", "ERC20"), "XAUT on ERC20");
			assertFalse(Currencies.isAssetSupportedOnNetwork("XAUT", "SOL"), "XAUT NOT on SOL");

			// Invalid amounts
			assertThrows(PaymosValidationError, () -> Currencies.validateAmount("0", "USD"), "zero rejected");
			assertThrows(PaymosValidationError, () -> Currencies.validateAmount("0.00", "USD"), "0.00 rejected");
			assertThrows(PaymosValidationError, () -> Currencies.validateAmount("-10.00", "USD"), "negative rejected");
			assertThrows(PaymosValidationError, () -> Currencies.validateAmount("+10.00", "USD"), "plus sign rejected");
			assertThrows(PaymosValidationError, () -> Currencies.validateAmount(" 10.00", "USD"), "whitespace rejected");
			assertThrows(PaymosValidationError, () -> Currencies.validateAmount("1e2", "USD"), "scientific notation rejected");
		});
	}

	// =========================================================================
	// 4. Strict URL Validation, Path Traversal, Credential Guards & Redaction
	// =========================================================================
	static function runConfigAndSecurityTests():Void {
		test("config: strict HTTPS-only URL validation and anti-SSRF checks", () -> {
			assertEquals("https://api.paymos.io", PaymosConfig.validateBaseUrl("https://api.paymos.io"), "canonical live/sandbox URL");
			assertEquals("https://api.paymos.io", PaymosConfig.validateBaseUrl("https://api.paymos.io/"), "single trailing slash stripped");
			assertEquals("https://api.paymos.io:443", PaymosConfig.validateBaseUrl("HTTPS://API.PAYMOS.IO:443/"), "uppercase scheme and host canonicalized");

			var rejectedUrls = [
				"",
				"   ",
				"http://api.paymos.io",
				"http://localhost:8080",
				"file:///etc/passwd",
				"javascript:alert(1)",
				"https://user:pass@api.paymos.io",
				"https://api.paymos.io?foo=bar",
				"https://api.paymos.io#frag",
				"https://api.paymos.io/v1",
				"https://api.paymos.io//",
				"https://api.paymos.io\\evil",
				"https://api.paymos.io\r\nX-Injected: 1",
				"https://api.paymos.io ",
				"https://api.paymos.io.",
				"https://api.paymos.io...",
				"https://a-.example.com",
				"https://-a.example.com",
				"https://a..b.example.com",
				"https://intranet",
				"https://db",
				"https://localhost",
				"https://sub.localhost",
				"https://host.local",
				"https://host.localdomain",
				"https://host.internal",
				"https://home.arpa",
				"https://router.home.arpa",
				"https://metadata",
				"https://metadata.google.internal",
				"https://127.0.0.1",
				"https://10.0.0.1",
				"https://100.64.0.1",
				"https://169.254.169.254",
				"https://172.16.0.1",
				"https://192.0.0.1",
				"https://192.0.2.1",
				"https://192.88.99.1",
				"https://192.168.1.1",
				"https://198.18.0.1",
				"https://198.51.100.1",
				"https://203.0.113.1",
				"https://224.0.0.1",
				"https://127.1",
				"https://0x7f000001",
				"https://2130706433",
				"https://[::1]",
				"https://[::]",
				"https://[fe80::1]",
				"https://[fc00::1]",
				"https://[2001::1]",
				"https://[2002:c0a8:1::1]",
				"https://[2001:4860:4860::8888]",
				"https://[::ffff:127.0.0.1]",
				"https://[2001:db8::1]",
				"https://api.paymos.io:0",
				"https://api.paymos.io:65536",
				"https://api.paymos.io:abc",
				"https://api.paymos.io:"
			];
			for (u in rejectedUrls) {
				assertThrows(PaymosConfigurationError, () -> PaymosConfig.validateBaseUrl(u), 'reject bad baseUrl: ${u}');
			}

			// Credential validation & redaction
			var secret = "sk_test_super_secret_value_12345";
			var cfg = new PaymosConfig("pk_test_abcdefgh12345678", secret);
			assertTrue(cfg.isSandboxKey(), "isSandboxKey");
			assertTrue(cfg.isPaymentKey(), "isPaymentKey");
			assertFalse(cfg.isPayoutKey(), "not payout key");
			assertTrue(cfg.toString().indexOf(secret) < 0, "PaymosConfig.toString never leaks secret");
			assertTrue(cfg.toString().indexOf("REDACTED") >= 0, "PaymosConfig.toString redacts secret");

			assertThrows(PaymosConfigurationError, () -> new PaymosConfig("", secret), "empty apiKey rejected");
			assertThrows(PaymosConfigurationError, () -> new PaymosConfig("pk_test:bad", secret), "colon in apiKey rejected");
			assertThrows(PaymosConfigurationError, () -> new PaymosConfig("pk_test\r\n", secret), "CRLF in apiKey rejected");
			assertThrows(PaymosConfigurationError, () -> new PaymosConfig("pk_test_1", ""), "empty apiSecret rejected");
			assertThrows(PaymosConfigurationError, () -> new PaymosConfig("pk_test_1", "sk_test bad"), "space in apiSecret rejected");
			assertThrows(PaymosConfigurationError, () -> new PaymosConfig("pk_test_1", secret, null, 0.0), "zero timeout rejected");
			assertThrows(PaymosConfigurationError, () -> new PaymosConfig("pk_test_1", secret, null, 30.0, -1), "negative maxRetries rejected");
		});

		test("security: path segment validation blocks traversal and injection", () -> {
			assertEquals("inv_74BPZFhr9qy9Uz2fbRkdJX", Signer.validatePathSegment("inv_74BPZFhr9qy9Uz2fbRkdJX", "invoice_id"), "valid id");
			var badIds = [
				"",
				"../withdrawals",
				"inv_1/cancel",
				"inv_1?foo=bar",
				"inv_1#frag",
				"inv_1\n",
				"inv_1\r\nX-Evil: 1",
				"inv 1",
				"inv%2F1"
			];
			for (bad in badIds) {
				assertThrows(PaymosValidationError, () -> Signer.validatePathSegment(bad, "invoice_id"), 'reject bad path segment: ${bad}');
			}
			// PCRE2 trailing-\n guard on method and timestamp
			assertThrows(PaymosValidationError, () -> Signer.buildStringToSign("1700000000", "GET\n", "/v1/time", "", ""), "method with trailing newline rejected");
			assertEquals(null, Signer.parseStrictTimestamp("1700000000\n"), "timestamp with trailing newline rejected");
			// 129-char segment rejected
			var tooLong = [for (_ in 0...129) "a"].join("");
			assertThrows(PaymosValidationError, () -> Signer.validatePathSegment(tooLong, "invoice_id"), "129-char segment rejected");
		});

		test("transport: HttpTransport guards, BoundedBytesOutput overflow, and status sentinel classification", () -> {
			var transport = new HttpTransport();
			assertThrows(
				PaymosConfigurationError,
				() -> transport.request({
					method: "GET",
					url: "http://api.paymos.io/v1/time",
					headers: new Map<String, String>(),
					body: null,
					timeoutSeconds: 5.0
				}),
				"HttpTransport blocks http://"
			);
			var badHeaders = new Map<String, String>();
			badHeaders.set("X-Bad", "ok\r\nInjected: 1");
			assertThrows(
				PaymosConfigurationError,
				() -> transport.request({
					method: "GET",
					url: "https://api.paymos.io/v1/time",
					headers: badHeaders,
					body: null,
					timeoutSeconds: 5.0
				}),
				"HttpTransport blocks CRLF in header"
			);
			var invalidNameHeaders = new Map<String, String>();
			invalidNameHeaders.set("Bad Header:Name", "value");
			assertThrows(
				PaymosConfigurationError,
				() -> transport.request({
					method: "GET",
					url: "https://api.paymos.io/v1/time",
					headers: invalidNameHeaders,
					body: null,
					timeoutSeconds: 5.0
				}),
				"HttpTransport blocks invalid RFC 7230 header name"
			);

			// HIGH-1 & MEDIUM-1: trailing-\n headers, uppercase HTTPS canonicalization, URL whitespace/backslash, bad HTTP method
			assertThrows(PaymosConfigurationError, () -> HttpTransport.validateHeader("X-Evil\n", "1"), "HttpTransport blocks trailing newline in header name");
			assertThrows(PaymosConfigurationError, () -> HttpTransport.validateHeader("Authorization\n", "1"), "HttpTransport blocks Authorization\\n");
			assertEquals(
				"https://api.paymos.io/v1/time",
				HttpTransport.canonicalizeHttpsUrl("HTTPS://api.paymos.io/v1/time"),
				"HTTPS:// canonicalized to lowercase https:// to prevent sys.Http port-80 downgrade"
			);
			assertThrows(PaymosConfigurationError, () -> HttpTransport.canonicalizeHttpsUrl("https://api.paymos.io/v1/time?a=1 b"), "URL with space rejected");
			assertThrows(PaymosConfigurationError, () -> HttpTransport.canonicalizeHttpsUrl("https://api.paymos.io\\evil"), "URL with backslash rejected");
			assertThrows(PaymosConfigurationError, () -> HttpTransport.canonicalizeHttpsUrl("https://api.paymos.io/v1/time\n"), "URL with trailing newline rejected");
			for (badMethod in ["GET\n", "GET /evil HTTP/1.1", "", "G3T"]) {
				assertThrows(
					PaymosConfigurationError,
					() -> transport.request({
						method: badMethod,
						url: "https://api.paymos.io/v1/time",
						headers: new Map<String, String>(),
						body: null,
						timeoutSeconds: 5.0
					}),
					'HttpTransport blocks invalid HTTP method: ${badMethod}'
				);
			}

			// CRITICAL-1: BoundedBytesOutput prepare() fail-fast and writeBytes/writeByte overflow
			var outPrepare = new BoundedBytesOutput(16);
			assertThrows(PaymosTransportError, () -> outPrepare.prepare(17), "prepare(>maxBytes) throws PaymosTransportError");
			assertTrue(outPrepare.overflowError != null, "overflowError recorded on prepare overflow");

			var outWrite = new BoundedBytesOutput(5);
			outWrite.prepare(5);
			outWrite.writeBytes(Bytes.ofString("abc", Encoding.UTF8), 0, 3);
			assertTrue(outWrite.overflowError == null, "within limit has no overflowError");
			assertThrows(
				PaymosTransportError,
				() -> outWrite.writeBytes(Bytes.ofString("def", Encoding.UTF8), 0, 3),
				"writeBytes exceeding maxBytes throws PaymosTransportError"
			);
			assertTrue(outWrite.overflowError != null, "overflowError recorded on writeBytes overflow");

			var outByte = new BoundedBytesOutput(1);
			outByte.writeByte(65);
			assertThrows(PaymosTransportError, () -> outByte.writeByte(66), "writeByte exceeding maxBytes throws");
			assertTrue(outByte.overflowError != null, "overflowError recorded on writeByte overflow");

			// CRITICAL-1 & LOW-3: sys.Http status sentinel classification (1xx & 4xx-5xx only)
			assertTrue(HttpTransport.isHttpStatusSentinel(100, "Http Error #100"), "100 sentinel recognized");
			assertTrue(HttpTransport.isHttpStatusSentinel(409, "Http Error #409"), "409 sentinel recognized");
			assertTrue(HttpTransport.isHttpStatusSentinel(503, "Http Error #503"), "503 sentinel recognized");
			assertFalse(HttpTransport.isHttpStatusSentinel(200, "Http Error #200"), "200 NOT an error sentinel");
			assertFalse(HttpTransport.isHttpStatusSentinel(302, "Http Error #302"), "302 NOT an error sentinel");
			assertFalse(HttpTransport.isHttpStatusSentinel(200, "Transfer aborted"), "mid-body truncation NOT a status sentinel");
			assertFalse(HttpTransport.isHttpStatusSentinel(200, "Invalid chunk"), "invalid chunk NOT a status sentinel");
			assertFalse(HttpTransport.isHttpStatusSentinel(409, "Http Error #500"), "mismatched status NOT a sentinel");
			assertFalse(HttpTransport.isHttpStatusSentinel(0, "Http Error #0"), "status 0 NOT a sentinel");
			assertFalse(HttpTransport.isHttpStatusSentinel(200, null), "null errorMsg NOT a sentinel");

			#if !sys
			// CRITICAL-2: non-sys targets (JS / -D nodejs) cleanly report custom Transport requirement
			assertThrows(
				PaymosTransportError,
				() -> transport.request({
					method: "GET",
					url: "https://api.paymos.io/v1/time",
					headers: new Map<String, String>(),
					body: null,
					timeoutSeconds: 5.0
				}),
				"non-sys HttpTransport instructs caller to inject custom Transport"
			);
			#end
		});
	}

	// =========================================================================
	// 5. Mock Transport Tests for ALL Merchant API v1 Endpoints, RFC 9457 & Retries
	// =========================================================================
	static function runClientEndpointAndContractTests():Void {
		test("client: getServerTime and getBalances with exact HMAC headers", () -> {
			var mock = new MockTransport([
				(req) -> okJson({server_time: 1700000000}),
				(req) -> okJson([
					{currency: "USDT", available: "125.50"},
					{currency: "XAUT", available: "0.050000"}
				])
			]);
			var cfg = new PaymosConfig("rk_test_key", "sk_test_secret");
			var client = new PaymosClient(cfg, mock, () -> 1700000000.0, (_) -> {}, () -> 0.0);

			assertTrue(client.toString().indexOf("sk_test_secret") < 0, "client.toString redacts secret");

			var st = client.getServerTime();
			assertEquals(1700000000.0, st.serverTime, "server_time");
			assertEquals("GET", mock.requests[0].method, "GET /v1/time");
			assertEquals("https://api.paymos.io/v1/time", mock.requests[0].url, "time url");
			assertEquals("paymos-haxe/1.0.0", mock.requests[0].headers.get("User-Agent"), "User-Agent header");
			assertEquals("application/json", mock.requests[0].headers.get("Accept"), "Accept header");
			assertEquals("1700000000", mock.requests[0].headers.get("X-Request-Timestamp"), "X-Request-Timestamp header");
			assertEquals(
				Signer.authorizationHeader("rk_test_key", "sk_test_secret", "1700000000", "GET", "/v1/time", "", ""),
				mock.requests[0].headers.get("Authorization"),
				"Authorization header matches canonical signer"
			);

			var balances = client.getBalances();
			assertEquals(2, balances.length, "2 balances");
			assertEquals("USDT", balances[0].currency, "USDT balance currency");
			assertEquals("125.50", balances[0].available, "USDT balance available");
			assertEquals("XAUT", balances[1].currency, "XAUT balance currency");
			assertEquals("0.050000", balances[1].available, "XAUT balance available");
		});

		test("client: invoices CRUD, products serialization, confirmPayment, simulatePayment & pagination", () -> {
			var sampleInvoice = {
				invoice_id: "inv_prod_1",
				project_id: "prj_1",
				status: "awaiting_client",
				is_final: false,
				is_test: true,
				payment_url: "https://pay.paymos.io/i/inv_prod_1",
				order: {
					external_id: "order-product-multi",
					amount: "59.00",
					currency: "USD",
					products: [
						{title: "Studio Pro", description: "One-month access", quantity: 2, unit_amount: "24.50"},
						{title: "Priority Support", quantity: 1, unit_amount: "12.00"}
					]
				},
				created_at: 1700000000,
				updated_at: 1700000000
			};
			var cancelledInvoice = {
				invoice_id: "inv_prod_1",
				project_id: "prj_1",
				status: "cancelled",
				is_final: true,
				is_test: true,
				payment_url: "https://pay.paymos.io/i/inv_prod_1",
				order: {external_id: "order-product-multi", amount: "59.00", currency: "USD"},
				created_at: 1700000000,
				updated_at: 1700000010
			};
			var confirmedInvoice = {
				invoice_id: "inv_prod_1",
				project_id: "prj_1",
				status: "awaiting_payment",
				is_final: false,
				is_test: true,
				payment_url: "https://pay.paymos.io/i/inv_prod_1",
				order: {external_id: "order-product-multi", amount: "59.00", currency: "USD"},
				payment: {
					currency: "USDT",
					network: "TRC20",
					chain_id: 728126428,
					expected: "59.00",
					address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
				},
				created_at: 1700000000,
				updated_at: 1700000020
			};
			var paidInvoice = {
				invoice_id: "inv_prod_1",
				project_id: "prj_1",
				status: "paid",
				is_final: true,
				is_test: true,
				payment_url: "https://pay.paymos.io/i/inv_prod_1",
				order: {external_id: "order-product-multi", amount: "59.00", currency: "USD"},
				created_at: 1700000000,
				updated_at: 1700000030,
				completed_at: 1700000030
			};
			var page1 = {
				items: [
					{
						invoice_id: "inv_1",
						project_id: "prj_1",
						external_order_id: "ord_1",
						status: "paid",
						is_final: true,
						is_test: true,
						amount: "10.00",
						currency: "USD",
						created_at: 1700000000
					}
				],
				next_cursor: "cur_2"
			};
			var page2 = {
				items: [
					{
						invoice_id: "inv_2",
						project_id: "prj_1",
						external_order_id: "ord_2",
						status: "paid_over",
						is_final: true,
						is_test: true,
						amount: "20.00",
						currency: "USD",
						created_at: 1700000001
					}
				]
			};

			var mock = new MockTransport([
				(req) -> okJson(sampleInvoice, 201),
				(req) -> okJson(sampleInvoice),
				(req) -> okJson(page1),
				(req) -> okJson(page2),
				(req) -> okJson(confirmedInvoice),
				(req) -> okJson(paidInvoice),
				(req) -> okJson(cancelledInvoice)
			]);
			var client = new PaymosClient(new PaymosConfig("pk_test_key", "sk_test_secret"), mock, () -> 1700000000.0, (_) -> {}, () -> 0.0);

			var inv = client.createInvoice({
				projectId: "prj_1",
				amount: "59.00",
				currency: "USD",
				externalOrderId: "order-product-multi",
				products: [
					{title: "Studio Pro", description: "One-month access", quantity: 2, unitAmount: "24.50"},
					{title: "Priority Support", quantity: 1, unitAmount: "12.00"}
				]
			});
			assertEquals("inv_prod_1", inv.invoiceId, "created invoice_id");
			assertEquals(2, inv.order.products.length, "2 products parsed");
			// Verify null optional description omitted in serialized request body
			var sentPayload:Dynamic = Json.parse(mock.requests[0].body);
			var sentProds:Array<Dynamic> = cast Reflect.field(sentPayload, "products");
			assertFalse(Reflect.hasField(sentProds[1], "description"), "null description omitted from products[]");
			assertEquals("application/json", mock.requests[0].headers.get("Content-Type"), "POST Content-Type");

			var fetched = client.getInvoice("inv_prod_1");
			assertEquals("inv_prod_1", fetched.invoiceId, "getInvoice");

			var allItems = client.iterateInvoices({limit: 50, projectId: "prj/a", status: ["paid_over", "paid"]});
			assertEquals(2, allItems.length, "iterateInvoices traversed 2 pages");
			assertEquals(
				"https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
				mock.requests[2].url,
				"first page RFC 3986 sorted query URL"
			);

			var confirmed = client.confirmPayment("inv_prod_1", "USDT", "TRC20");
			assertEquals("TRC20", confirmed.payment.network, "confirmPayment network");
			assertEquals(728126428.0, confirmed.payment.chainId, "confirmPayment numeric chainId");

			var sim = client.simulatePayment("inv_prod_1", "paid");
			assertEquals("paid", sim.status, "simulatePayment paid");

			var cancelled = client.cancelInvoice("inv_prod_1", "Customer changed mind");
			assertEquals("cancelled", cancelled.status, "cancelInvoice status");

			// Cycle detection in iterateInvoices (A -> B -> A)
			var cycleMock = new MockTransport([
				(_) -> okJson({items: [], next_cursor: "cur_A"}),
				(_) -> okJson({items: [], next_cursor: "cur_B"}),
				(_) -> okJson({items: [], next_cursor: "cur_A"})
			]);
			var cycleClient = new PaymosClient(new PaymosConfig("pk_test_key", "sk_test_secret"), cycleMock, () -> 1700000000.0);
			assertThrows(PaymosError, () -> cycleClient.iterateInvoices(), "repeated cursor cycle throws PaymosError");
		});

		test("client: payment channels, deposits, refunds, and withdrawals", () -> {
			var chJson = {
				id: "pch_1",
				project_id: "prj_1",
				external_id: "cust_42",
				status: "active",
				is_accepting_payments: true,
				is_fully_provisioned: true,
				is_test: true,
				applied_fee_percent: 1.0,
				customer_fee_percent: 0,
				networks: [
					{
						network: "TRC20",
						status: "active",
						address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
						tokens: [{symbol: "USDT", minimum_deposit: "1.00"}]
					}
				],
				created_at: 1700000000,
				updated_at: 1700000000
			};
			var depJson = {
				id: "pcd_1",
				payment_channel_id: "pch_1",
				project_id: "prj_1",
				payment_channel_external_id: "cust_42",
				status: "confirmed",
				is_final: true,
				is_test: true,
				currency: "USDT",
				network: "TRC20",
				chain_id: 728126428,
				gross: "25.00",
				fee: "0.25",
				net: "24.75",
				applied_fee_percent: 1.0,
				customer_fee_percent: 0,
				tx_hash: "0xabc",
				transfer_id: "trf_1",
				destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
				block_height: 12345,
				created_at: 1700000000,
				updated_at: 1700000000,
				confirmed_at: 1700000010
			};
			var refundJson = {
				type: "refund",
				project_id: "prj_1",
				withdrawal_id: "wdr_ref_1",
				invoice_id: "inv_1",
				mode: "full",
				external_order_id: "ref-ord-1",
				status: "completed",
				is_final: true,
				is_test: true,
				amount: "10.00",
				currency: "USDT",
				network: "TRC20",
				destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
				first_sender: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
				created_at: 1700000000
			};
			var wdrJson = {
				withdrawal_id: "wdr_1",
				external_order_id: "payout-1",
				status: "completed",
				is_final: true,
				is_test: true,
				amount: "50.00",
				fee: "0.50",
				currency: "USDT",
				network: "TRC20",
				destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
				created_at: 1700000000
			};

			var mock = new MockTransport([
				(_) -> okJson(chJson, 201),
				(_) -> okJson(chJson),
				(_) -> okJson({items: [chJson]}),
				(_) -> okJson(chJson),
				(_) -> okJson(chJson),
				(_) -> okJson(depJson),
				(_) -> okJson(depJson),
				(_) -> okJson({items: [depJson], next_cursor: "feed_cur_1"}),
				(_) -> okJson(refundJson, 201),
				(_) -> okJson(refundJson),
				(_) -> okJson({items: [refundJson]}),
				(_) -> okJson(refundJson),
				(_) -> okJson(wdrJson, 201),
				(_) -> okJson(wdrJson),
				(_) -> okJson({items: [wdrJson]}),
				(_) -> okJson(wdrJson),
				(_) -> okJson(wdrJson)
			]);
			var client = new PaymosClient(new PaymosConfig("pk_test_key", "sk_test_secret"), mock, () -> 1700000000.0);

			var createdCh = client.createPaymentChannel("prj_1", "cust_42");
			assertEquals("pch_1", createdCh.id, "createPaymentChannel");
			assertEquals(1.0, createdCh.appliedFeePercent, "channel numeric appliedFeePercent");
			assertEquals(0, createdCh.customerFeePercent, "channel numeric customerFeePercent");
			assertEquals("pch_1", client.getPaymentChannel("pch_1").id, "getPaymentChannel");
			assertEquals(1, client.listPaymentChannels({projectId: "prj_1"}).items.length, "listPaymentChannels");
			assertEquals("pch_1", client.blockPaymentChannel("pch_1").id, "blockPaymentChannel");
			// Verify empty-body POST signing on /block (body == null -> empty bodyHash)
			assertEquals(null, mock.requests[3].body, "blockPaymentChannel sends empty body");
			assertEquals(
				Signer.authorizationHeader("pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/payment-channels/pch_1/block", "", ""),
				mock.requests[3].headers.get("Authorization"),
				"blockPaymentChannel empty-body HMAC matches canonical contract"
			);

			assertEquals("pch_1", client.unblockPaymentChannel("pch_1").id, "unblockPaymentChannel");
			var simDep = client.simulatePaymentChannelDeposit("pch_1", {amount: "25.00", currency: "USDT", network: "TRC20", stage: "confirmed"});
			assertEquals("pcd_1", simDep.id, "simulatePaymentChannelDeposit");
			assertEquals(728126428.0, simDep.chainId, "deposit numeric chainId");
			assertEquals(1.0, simDep.appliedFeePercent, "deposit numeric appliedFeePercent");
			assertEquals(0, simDep.customerFeePercent, "deposit numeric customerFeePercent");
			assertEquals("pcd_1", client.getPaymentChannelDeposit("pcd_1").id, "getPaymentChannelDeposit");
			var feed = client.readPaymentChannelDeposits({projectId: "prj_1", confirmedFrom: 1700000000.0});
			assertEquals("feed_cur_1", feed.nextCursor, "deposit feed next_cursor");

			assertEquals("wdr_ref_1", client.createRefund("inv_1", RefundMode.FULL, "ref-ord-1").withdrawalId, "createRefund");
			assertEquals("wdr_ref_1", client.getRefund("wdr_ref_1").withdrawalId, "getRefund");
			assertEquals(1, client.listRefunds({invoiceId: "inv_1", createdFrom: "2026-01-01t00:00:00z", createdTo: "2026-02-01T00:00:00Z"}).items.length, "listRefunds accepts [Tt] and [Zz]");
			assertEquals("wdr_ref_1", client.simulateRefund("wdr_ref_1", "completed").withdrawalId, "simulateRefund");

			assertEquals("wdr_1", client.createWithdrawal({
				destinationAddress: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
				network: "TRC20",
				currency: "USDT",
				amount: "50.00",
				externalOrderId: "payout-1"
			}).withdrawalId, "createWithdrawal");
			assertEquals("wdr_1", client.getWithdrawal("wdr_1").withdrawalId, "getWithdrawal");
			assertEquals(1, client.listWithdrawals({limit: 10}).items.length, "listWithdrawals");
			assertEquals("wdr_1", client.cancelWithdrawal("wdr_1", "Duplicate payout").withdrawalId, "cancelWithdrawal");
			assertEquals("wdr_1", client.simulateWithdrawalCompletion("wdr_1").withdrawalId, "simulateWithdrawalCompletion");

			// Validation rejections (including strict numeric wire type checks and trailing-\n RFC 3339 guard)
			assertThrows(PaymosValidationError, () -> client.createRefund("inv_1", "partial", "ref-bad"), "invalid refund mode rejected");
			assertThrows(PaymosValidationError, () -> client.listRefunds({createdFrom: "1700000000"}), "non-RFC3339 refund filter rejected");
			var badRfc = assertThrows(PaymosValidationError, () -> client.listRefunds({createdFrom: "2026-01-01T00:00:00Z\n"}), "RFC 3339 with trailing newline rejected");
			assertEquals("created_from", badRfc.field, "trailing newline fails directly as created_from validation error");
			assertThrows(PaymosValidationError, () -> client.simulateRefund("wdr_1", "pending"), "invalid refund sim status rejected");
			assertThrows(
				PaymosError,
				() -> ModelParser.parseInvoicePayment({currency: "USDT", network: "TRC20", chain_id: "tron", expected: "10.00"}),
				"non-numeric chain_id rejected"
			);
		});

		test("client: RFC 9457 ProblemDetails mapping, 403 subtype, Retry-After & secret redaction", () -> {
			var secret = "sk_test_do_not_leak_xyz";
			var flatConflict = '{"type":"about:blank","title":"Conflict","status":409,"detail":"Conflict.","code":"conflict","field":"client_request_id"}';
			var multiValidation = '{"type":"about:blank","title":"Bad Request","status":400,"detail":"Validation failed.","code":"validation_failed","errors":[{"code":"field_required","field":"address","message":"Required."}]}';
			var permBody = '{"type":"about:blank","title":"Forbidden","status":403,"detail":"Payout key required.","code":"payout_key_required"}';
			var leakBody = '{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Echoed ' + secret + '","code":"internal_error"}';
			var rateHeaders = new Map<String, String>();
			rateHeaders.set("Retry-After", "7");

			var mock = new MockTransport([
				(_) -> {status: 409, body: flatConflict, headers: new Map<String, String>()},
				(_) -> {status: 400, body: multiValidation, headers: new Map<String, String>()},
				(_) -> {status: 403, body: permBody, headers: new Map<String, String>()},
				(_) -> {status: 429, body: '{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Slow down.","code":"rate_limited"}', headers: rateHeaders},
				(_) -> {status: 500, body: leakBody, headers: new Map<String, String>()},
				(_) -> {
					throw new PaymosTransportError('socket failed with ${secret}');
				}
			]);
			var client = new PaymosClient(new PaymosConfig("pk_test_key", secret, null, 30.0, 0), mock, () -> 1700000000.0);

			var e409 = assertThrows(PaymosConflictError, () -> client.getInvoice("inv_1"), "409 -> PaymosConflictError");
			assertEquals("conflict", e409.code, "409 code");
			assertEquals("client_request_id", e409.field, "409 field");
			assertEquals("Conflict.", e409.detail, "409 detail");

			var e400 = assertThrows(PaymosApiValidationError, () -> client.getInvoice("inv_1"), "400 -> PaymosApiValidationError");
			assertEquals("validation_failed", e400.code, "400 code");
			assertEquals(1, e400.errors.length, "400 errors length");
			assertEquals("address", e400.errors[0].field, "400 errors[0].field");
			assertEquals("field_required", e400.errors[0].code, "400 errors[0].code");

			var e403 = assertThrows(PaymosPermissionError, () -> client.getBalances(), "403 -> PaymosPermissionError");
			assertTrue(Std.isOfType(e403, PaymosAuthenticationError), "PaymosPermissionError is subtype of PaymosAuthenticationError");
			assertEquals("payout_key_required", e403.code, "403 code");

			var e429 = assertThrows(PaymosRateLimitError, () -> client.getInvoice("inv_1"), "429 -> PaymosRateLimitError");
			assertEquals(7, e429.retryAfterSeconds, "429 Retry-After integer seconds");
			assertEquals(
				120,
				PaymosApiError.parseRetryAfter("Tue, 14 Nov 2023 22:15:20 GMT", 1700000000.0),
				"Retry-After IMF-fixdate parsed accurately"
			);

			var e500 = assertThrows(PaymosServerError, () -> client.getInvoice("inv_1"), "500 -> PaymosServerError");
			assertTrue(e500.message.indexOf(secret) < 0, "500 message redacts secret");
			assertTrue(e500.rawBody.indexOf(secret) < 0, "500 rawBody redacts secret");
			assertTrue(e500.detail.indexOf("[REDACTED]") >= 0, "500 detail contains [REDACTED]");

			var eNet = assertThrows(PaymosTransportError, () -> client.getInvoice("inv_1"), "transport error caught");
			assertTrue(eNet.message.indexOf(secret) < 0, "transport error redacts secret");

			// MEDIUM-4: RFC 9457 ProblemDetails > 4096 bytes parsed BEFORE truncating rawBody
			var longPad = [for (_ in 0...4500) "x"].join("");
			var oversizedProblem = '{"type":"https://paymos.io/docs/errors/codes#validation_failed","title":"Bad Request","status":400,"detail":"' + longPad + ' ' + secret + '","code":"validation_failed","field":"address","errors":[{"code":"field_required","field":"address","message":"Required."}]}';
			var eBig = PaymosApiError.fromResponse(400, oversizedProblem, null, [secret], 1700000000.0);
			assertTrue(eBig.problem != null, "oversized RFC 9457 ProblemDetails still parsed");
			assertEquals("validation_failed", eBig.code, "oversized RFC 9457 code preserved");
			assertEquals("address", eBig.field, "oversized RFC 9457 field preserved");
			assertEquals(1, eBig.errors.length, "oversized RFC 9457 errors[] preserved");
			assertTrue(Bytes.ofString(eBig.rawBody, Encoding.UTF8).length <= PaymosApiError.MAX_RAW_BODY_BYTES, "rawBody truncated to <= 4096 bytes");
			assertTrue(eBig.detail.indexOf(secret) < 0 && eBig.rawBody.indexOf(secret) < 0, "oversized error redacts secret");

			// HIGH-1: Errors.parseProblem ignores JSON string body and non-object errors[] entries
			var eStr = PaymosApiError.fromResponse(400, '"hello"');
			assertTrue(eStr.problem == null, "JSON string body yields problem == null");
			var eMixedArr = PaymosApiError.fromResponse(
				400,
				'{"type":"about:blank","title":"Bad Request","status":400,"detail":"Bad","code":"validation_failed","errors":["oops",{"code":"c1","field":"f1","message":"m1"}]}'
			);
			assertEquals(1, eMixedArr.errors.length, "non-object string in errors[] skipped");
			assertEquals("c1", eMixedArr.errors[0].code, "valid object in errors[] preserved");

			// LOW-2: PaymosConfigurationError subtype preserved when secret is redacted
			var cfgErrMock = new MockTransport([
				(_) -> throw new PaymosConfigurationError('bad cfg with ${secret}')
			]);
			var cfgErrClient = new PaymosClient(new PaymosConfig("pk_test_key", secret, null, 30.0, 0), cfgErrMock, () -> 1700000000.0);
			var eCfg = assertThrows(PaymosConfigurationError, () -> cfgErrClient.getInvoice("inv_1"), "PaymosConfigurationError subtype preserved on redaction");
			assertTrue(eCfg.message.indexOf(secret) < 0, "redacted PaymosConfigurationError never leaks secret");
			assertTrue(eCfg.message.indexOf("[REDACTED]") >= 0, "redacted PaymosConfigurationError contains [REDACTED]");
		});

		test("client: contract retry rules (GET retries 5xx/transport; POST retries ONLY 429)", () -> {
			var sleeps:Array<Float> = [];
			var tick = 1700000000.0;
			var getMock = new MockTransport([
				(_) -> throw new PaymosTransportError("temporary reset"),
				(_) -> {status: 503, body: "", headers: new Map<String, String>()},
				(_) -> okJson({server_time: 1700000002})
			]);
			var getClient = new PaymosClient(
				new PaymosConfig("pk_test_key", "sk_test_secret", null, 30.0, 2, 150),
				getMock,
				() -> {
					var v = tick;
					tick += 1.0;
					return v;
				},
				(s) -> sleeps.push(s),
				() -> 0.0
			);
			var st = getClient.getServerTime();
			assertEquals(1700000002.0, st.serverTime, "GET succeeded on 3rd attempt");
			assertEquals(3, getMock.requests.length, "GET attempted 3 times");
			assertEquals(2, sleeps.length, "2 backoff sleeps");
			assertEquals("1700000000", getMock.requests[0].headers.get("X-Request-Timestamp"), "attempt 1 fresh ts");
			assertEquals("1700000002", getMock.requests[2].headers.get("X-Request-Timestamp"), "attempt 3 fresh ts");

			// POST must NOT retry on 500 or transport error
			var post500Mock = new MockTransport([
				(_) -> {status: 500, body: "", headers: new Map<String, String>()}
			]);
			var post500Client = new PaymosClient(new PaymosConfig("pk_test_key", "sk_test_secret", null, 30.0, 2, 10), post500Mock, () -> 1700000000.0, (_) -> {}, () -> 0.0);
			assertThrows(PaymosServerError, () -> post500Client.blockPaymentChannel("pch_1"), "POST 500 fails immediately");
			assertEquals(1, post500Mock.requests.length, "POST 500 never retried");

			var postNetMock = new MockTransport([
				(_) -> throw new PaymosTransportError("ambiguous timeout")
			]);
			var postNetClient = new PaymosClient(new PaymosConfig("pk_test_key", "sk_test_secret", null, 30.0, 2, 10), postNetMock, () -> 1700000000.0, (_) -> {}, () -> 0.0);
			assertThrows(PaymosTransportError, () -> postNetClient.blockPaymentChannel("pch_1"), "POST transport error fails immediately");
			assertEquals(1, postNetMock.requests.length, "POST transport error never retried");

			// POST DOES retry on 429 honoring Retry-After
			var h429 = new Map<String, String>();
			h429.set("Retry-After", "2");
			var post429Sleeps:Array<Float> = [];
			var post429Mock = new MockTransport([
				(_) -> {status: 429, body: "", headers: h429},
				(_) -> okJson({
					id: "pch_1",
					project_id: "prj_1",
					external_id: "cust_1",
					status: "blocked",
					is_accepting_payments: false,
					is_fully_provisioned: true,
					is_test: true,
					applied_fee_percent: 1.0,
					customer_fee_percent: 0,
					networks: [],
					created_at: 1700000000,
					updated_at: 1700000002
				})
			]);
			var post429Client = new PaymosClient(
				new PaymosConfig("pk_test_key", "sk_test_secret", null, 30.0, 2, 150),
				post429Mock,
				() -> 1700000000.0,
				(s) -> post429Sleeps.push(s),
				() -> 0.0
			);
			var ch = post429Client.blockPaymentChannel("pch_1");
			assertEquals("blocked", ch.status, "POST retried after 429");
			assertEquals(2, post429Mock.requests.length, "POST 429 made 2 calls");
			assertEquals(2.0, post429Sleeps[0], "POST 429 honored Retry-After=2");

			// Custom extraHeaders allowed & case-insensitively deduplicated; reserved/invalid headers blocked
			var extraMock = new MockTransport([
				(_) -> okJson({server_time: 1700000000}),
				(_) -> okJson({server_time: 1700000000})
			]);
			var extraClient = new PaymosClient(new PaymosConfig("pk_test_key", "sk_test_secret"), extraMock, () -> 1700000000.0);
			var custom = new Map<String, String>();
			custom.set("X-Correlation-Id", "req-trace-42");
			extraClient.requestJson("GET", "/v1/time", "", null, custom);
			assertEquals("req-trace-42", extraMock.requests[0].headers.get("X-Correlation-Id"), "custom header forwarded");

			// Case-insensitive deduplication against default User-Agent header
			var dedup = new Map<String, String>();
			dedup.set("user-agent", "custom-ua/2.0");
			extraClient.requestJson("GET", "/v1/time", "", null, dedup);
			assertEquals("custom-ua/2.0", extraMock.requests[1].headers.get("user-agent"), "lowercase user-agent stored");
			assertEquals(null, extraMock.requests[1].headers.get("User-Agent"), "original User-Agent deduplicated");

			// Reserved auth & framing headers rejected
			for (reserved in ["Authorization", "authorization", "X-Request-Timestamp", "Host", "Content-Length", "Transfer-Encoding", "Connection"]) {
				var m = new Map<String, String>();
				m.set(reserved, "evil");
				assertThrows(PaymosValidationError, () -> extraClient.requestJson("GET", "/v1/time", "", null, m), 'cannot override reserved header ${reserved}');
			}
			// Invalid RFC 7230 header names & PCRE2 trailing-\n bypass attempts rejected
			for (badName in ["", "Bad Name", "X:Inject", "X\r\nY", "X-Evil\n", "Authorization\n"]) {
				var m = new Map<String, String>();
				m.set(badName, "val");
				assertThrows(PaymosValidationError, () -> extraClient.requestJson("GET", "/v1/time", "", null, m), 'reject invalid header name ${badName}');
			}

			// Post-response clock used for Retry-After IMF-fixdate (slow response advances clock +10s)
			var slowTick = 1700000000.0;
			var slowHeaders = new Map<String, String>();
			slowHeaders.set("Retry-After", "Tue, 14 Nov 2023 22:15:20 GMT"); // 1700000120
			var slowMock = new MockTransport([
				(_) -> {
					slowTick = 1700000010.0; // simulate 10s slow response
					return {status: 429, body: "", headers: slowHeaders};
				}
			]);
			var slowClient = new PaymosClient(new PaymosConfig("pk_test_key", "sk_test_secret", null, 30.0, 0), slowMock, () -> slowTick);
			var slowErr = assertThrows(PaymosRateLimitError, () -> slowClient.getServerTime(), "slow 429 throws RateLimitError");
			assertEquals(110, slowErr.retryAfterSeconds, "Retry-After computed against post-response clock (120 - 10 = 110)");
		});

		test("client: complete HTTP status error mapping (401/404/410/503), Y2038+ timestamps & Paymos facade", () -> {
			assertEquals("253402300799", Signer.formatTimestamp(253402300799.0), "Y9999 timestamp formatted without scientific notation");
			assertEquals("4102444800", Signer.formatTimestamp(4102444800.0), "Y2100 timestamp formatted cleanly");
			assertThrows(PaymosValidationError, () -> Signer.formatTimestamp(Math.NaN), "NaN timestamp rejected");
			assertThrows(PaymosValidationError, () -> Signer.formatTimestamp(0.0), "zero timestamp rejected");
			assertThrows(PaymosValidationError, () -> Signer.formatTimestamp(1700000000.5), "fractional timestamp rejected");
			assertThrows(PaymosValidationError, () -> Signer.formatTimestamp(253402300800.0), "above max timestamp rejected");

			var mock = new MockTransport([
				(_) -> {status: 401, body: '{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Bad signature.","code":"invalid_signature"}', headers: new Map<String, String>()},
				(_) -> {status: 404, body: '{"type":"about:blank","title":"Not Found","status":404,"detail":"Invoice not found.","code":"not_found"}', headers: new Map<String, String>()},
				(_) -> {status: 410, body: '{"type":"about:blank","title":"Gone","status":410,"detail":"Resource expired.","code":"gone"}', headers: new Map<String, String>()},
				(_) -> {status: 503, body: '{"type":"about:blank","title":"Service Unavailable","status":503,"detail":"Maintenance.","code":"unavailable"}', headers: new Map<String, String>()}
			]);
			var facadeClient = Paymos.createClient("pk_test_facade", "sk_test_facade", null, mock);
			// Disable retries for single-shot status mapping check via config
			var singleClient = new PaymosClient(new PaymosConfig("pk_test_facade", "sk_test_facade", null, 30.0, 0), mock, () -> 1700000000.0);

			assertTrue(facadeClient.config.baseUrl == Paymos.DEFAULT_BASE_URL, "Paymos.createClient uses DEFAULT_BASE_URL");
			var verifier = Paymos.createWebhookVerifier("whsec_facade_1");
			assertEquals(300, verifier.toleranceSeconds, "Paymos.createWebhookVerifier default tolerance");

			var e401 = assertThrows(PaymosAuthenticationError, () -> singleClient.getInvoice("inv_1"), "401 -> PaymosAuthenticationError");
			assertFalse(Std.isOfType(e401, PaymosPermissionError), "401 is not PaymosPermissionError");
			assertEquals("invalid_signature", e401.code, "401 code");

			var e404 = assertThrows(PaymosNotFoundError, () -> singleClient.getInvoice("inv_1"), "404 -> PaymosNotFoundError");
			assertEquals("not_found", e404.code, "404 code");

			var e410 = assertThrows(PaymosGoneError, () -> singleClient.getInvoice("inv_1"), "410 -> PaymosGoneError");
			assertEquals("gone", e410.code, "410 code");

			var e503 = assertThrows(PaymosUnavailableError, () -> singleClient.getInvoice("inv_1"), "503 -> PaymosUnavailableError");
			assertTrue(Std.isOfType(e503, PaymosServerError), "PaymosUnavailableError is subtype of PaymosServerError");
			assertEquals("unavailable", e503.code, "503 code");
		});
	}
}
