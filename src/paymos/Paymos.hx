package paymos;

/**
	Convenience entry point for the official Paymos Merchant API v1 Haxe SDK.

	Example:
	```haxe
	var client = Paymos.createClient("pk_test_...", "sk_test_...");
	var invoice = client.createInvoice({
		projectId: "prj_1",
		amount: "49.50",
		currency: "USD",
		externalOrderId: "order-1001"
	});
	```
**/
class Paymos {
	public static inline var VERSION:String = PaymosConfig.SDK_VERSION;
	public static inline var DEFAULT_BASE_URL:String = PaymosConfig.DEFAULT_BASE_URL;

	/** Create a hardened `PaymosClient` targeting `https://api.paymos.io` (or custom HTTPS origin). **/
	public static function createClient(
		apiKey:String,
		apiSecret:String,
		?baseUrl:String,
		?transport:Transport
	):PaymosClient {
		return PaymosClient.create(apiKey, apiSecret, baseUrl, transport);
	}

	/** Create a fail-closed `WebhookVerifier` with default 300-second replay protection. **/
	public static function createWebhookVerifier(
		secret:String,
		toleranceSeconds:Int = WebhookVerifier.DEFAULT_TOLERANCE_SECONDS,
		strictEventTypes:Bool = false
	):WebhookVerifier {
		return new WebhookVerifier(secret, toleranceSeconds, null, strictEventTypes);
	}
}
