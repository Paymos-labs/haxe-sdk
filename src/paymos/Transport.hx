package paymos;

/**
	Outgoing HTTP request passed to a `Transport` implementation.
**/
typedef HttpRequest = {
	var method:String;
	var url:String;
	var headers:Map<String, String>;
	var body:Null<String>;
	var timeoutSeconds:Float;
}

/**
	Incoming HTTP response returned by a `Transport` implementation.
**/
typedef HttpResponse = {
	var status:Int;
	var body:String;
	var headers:Map<String, String>;
}

/**
	Pluggable synchronous HTTP transport interface for `PaymosClient`.

	Use `HttpTransport` for default cross-target HTTPS execution, or inject a custom
	implementation for unit testing, custom HTTP stacks, or async JS/Node runtimes.
**/
interface Transport {
	public function request(req:HttpRequest):HttpResponse;
}
