package paymos;

import haxe.ds.ReadOnlyArray;
import paymos.Errors.PaymosValidationError;

/**
	Canonical Paymos catalog of supported fiat currencies, crypto settlement assets,
	deposit/withdrawal networks, token-network pairs, and decimal amount validation.

	- **45 ISO 4217 fiat currencies** (`0` decimals: `JPY`, `KRW`, `VND`, `CLP`;
	  `3` decimals: `BHD`, `KWD`; `2` decimals: all other 39 fiat currencies).
	- **5 crypto settlement assets**: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals)
	  and 1 gold-backed real-world asset (`XAUT`, 6 invoice decimals — never a stablecoin).
	- **13 mainnet deposit networks** and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only).
**/
class Currencies {
	/** The 4 stablecoins accepted by Paymos. **/
	public static final SUPPORTED_STABLECOINS:ReadOnlyArray<String> = ["USDT", "USDC", "USD1", "DAI"];

	/** The 1 gold-backed real-world asset accepted by Paymos (not a stablecoin). **/
	public static final SUPPORTED_GOLD_ASSETS:ReadOnlyArray<String> = ["XAUT"];

	/** All 5 settlement crypto assets accepted by Paymos. **/
	public static final SUPPORTED_CRYPTO_ASSETS:ReadOnlyArray<String> = ["USDT", "USDC", "USD1", "DAI", "XAUT"];

	/** All 13 mainnet networks supported for incoming deposits. **/
	public static final SUPPORTED_DEPOSIT_NETWORKS:ReadOnlyArray<String> = [
		"TRC20",
		"ERC20",
		"BEP20",
		"POLYGON",
		"ARBITRUM",
		"OPTIMISM",
		"BASE",
		"TON",
		"AVAX",
		"SOL",
		"NEAR",
		"SUI",
		"PLASMA"
	];

	/** All 11 mainnet networks supported for outgoing withdrawals (`NEAR` and `SUI` are deposit-only). **/
	public static final SUPPORTED_WITHDRAWAL_NETWORKS:ReadOnlyArray<String> = [
		"TRC20",
		"ERC20",
		"BEP20",
		"POLYGON",
		"ARBITRUM",
		"OPTIMISM",
		"BASE",
		"TON",
		"AVAX",
		"SOL",
		"PLASMA"
	];

	/** Deposit-only networks that cannot be withdrawn to. **/
	public static final DEPOSIT_ONLY_NETWORKS:ReadOnlyArray<String> = ["NEAR", "SUI"];

	static final FIAT_MINOR_UNITS:Map<String, Int> = [
		// 0-decimal ISO 4217 fiat currencies (4)
		"JPY" => 0,
		"KRW" => 0,
		"VND" => 0,
		"CLP" => 0,
		// 3-decimal ISO 4217 fiat currencies (2)
		"BHD" => 3,
		"KWD" => 3,
		// 2-decimal ISO 4217 fiat currencies (39)
		"USD" => 2,
		"EUR" => 2,
		"GBP" => 2,
		"CHF" => 2,
		"CAD" => 2,
		"AUD" => 2,
		"NZD" => 2,
		"PLN" => 2,
		"CZK" => 2,
		"DKK" => 2,
		"SEK" => 2,
		"NOK" => 2,
		"HUF" => 2,
		"RUB" => 2,
		"UAH" => 2,
		"GEL" => 2,
		"CNY" => 2,
		"HKD" => 2,
		"INR" => 2,
		"IDR" => 2,
		"MYR" => 2,
		"PHP" => 2,
		"THB" => 2,
		"PKR" => 2,
		"SGD" => 2,
		"BDT" => 2,
		"LKR" => 2,
		"MMK" => 2,
		"TWD" => 2,
		"BRL" => 2,
		"MXN" => 2,
		"ARS" => 2,
		"BMD" => 2,
		"TRY" => 2,
		"AED" => 2,
		"ILS" => 2,
		"NGN" => 2,
		"ZAR" => 2,
		"SAR" => 2
	];

	static final CRYPTO_INVOICE_DECIMALS:Map<String, Int> = [
		"USDT" => 2,
		"USDC" => 2,
		"USD1" => 2,
		"DAI" => 2,
		"XAUT" => 6
	];

	static final TOKEN_DEPOSIT_NETWORKS:Map<String, Array<String>> = [
		"USDT" => [
			"TRC20",
			"ERC20",
			"BEP20",
			"POLYGON",
			"ARBITRUM",
			"OPTIMISM",
			"TON",
			"AVAX",
			"SOL",
			"NEAR",
			"PLASMA"
		],
		"USDC" => [
			"ERC20",
			"BEP20",
			"POLYGON",
			"ARBITRUM",
			"OPTIMISM",
			"BASE",
			"AVAX",
			"SOL",
			"NEAR",
			"SUI"
		],
		"USD1" => ["ERC20", "SOL"],
		"DAI" => ["ERC20"],
		"XAUT" => ["ERC20"]
	];

	static final DECIMAL_RE = ~/^[0-9]+(?:\.[0-9]+)?$/;

	static function normalize(code:Null<String>):String {
		if (code == null) {
			return "";
		}
		return StringTools.trim(code).toUpperCase();
	}

	/** Return `true` if `code` is one of the 45 supported ISO 4217 fiat invoicing currencies. **/
	public static function isFiat(code:Null<String>):Bool {
		return FIAT_MINOR_UNITS.exists(normalize(code));
	}

	/** Return `true` if `symbol` is one of the 5 supported crypto settlement assets. **/
	public static function isCryptoAsset(symbol:Null<String>):Bool {
		return CRYPTO_INVOICE_DECIMALS.exists(normalize(symbol));
	}

	/** Return `true` if `symbol` is one of the 4 supported stablecoins (`USDT`, `USDC`, `USD1`, `DAI`). **/
	public static function isStablecoin(symbol:Null<String>):Bool {
		var norm = normalize(symbol);
		return SUPPORTED_STABLECOINS.indexOf(norm) >= 0;
	}

	/** Return `true` if `symbol` is gold-backed `XAUT`. **/
	public static function isGoldBackedAsset(symbol:Null<String>):Bool {
		return normalize(symbol) == "XAUT";
	}

	/** Return `true` if `code` is either a supported fiat currency or a supported crypto asset. **/
	public static function isSupportedCurrency(code:Null<String>):Bool {
		var norm = normalize(code);
		return FIAT_MINOR_UNITS.exists(norm) || CRYPTO_INVOICE_DECIMALS.exists(norm);
	}

	/**
		Return the allowed decimal precision (minor units) for invoicing in `code`:
		- `0` for `JPY`, `KRW`, `VND`, `CLP`
		- `3` for `BHD`, `KWD`
		- `2` for the other 39 fiat currencies and stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
		- `6` for gold-backed `XAUT`
		- `null` if unsupported.
	**/
	public static function getMinorUnits(code:Null<String>):Null<Int> {
		var norm = normalize(code);
		if (FIAT_MINOR_UNITS.exists(norm)) {
			return FIAT_MINOR_UNITS.get(norm);
		}
		if (CRYPTO_INVOICE_DECIMALS.exists(norm)) {
			return CRYPTO_INVOICE_DECIMALS.get(norm);
		}
		return null;
	}

	/** Return a sorted list of all 45 supported ISO 4217 fiat currency codes. **/
	public static function getAllFiatCurrencies():Array<String> {
		var out:Array<String> = [];
		for (k in FIAT_MINOR_UNITS.keys()) {
			out.push(k);
		}
		out.sort((a, b) -> a < b ? -1 : (a > b ? 1 : 0));
		return out;
	}

	/** Return `true` if `network` is one of the 13 supported mainnet deposit networks. **/
	public static function isDepositNetwork(network:Null<String>):Bool {
		return SUPPORTED_DEPOSIT_NETWORKS.indexOf(normalize(network)) >= 0;
	}

	/** Return `true` if `network` is one of the 11 supported mainnet withdrawal networks. **/
	public static function isWithdrawalNetwork(network:Null<String>):Bool {
		return SUPPORTED_WITHDRAWAL_NETWORKS.indexOf(normalize(network)) >= 0;
	}

	/** Return `true` if `network` is deposit-only (`NEAR` or `SUI`). **/
	public static function isDepositOnlyNetwork(network:Null<String>):Bool {
		return DEPOSIT_ONLY_NETWORKS.indexOf(normalize(network)) >= 0;
	}

	/** Return a copy of supported deposit networks for a crypto asset (empty if unsupported). **/
	public static function getNetworksForAsset(asset:Null<String>):Array<String> {
		var list = TOKEN_DEPOSIT_NETWORKS.get(normalize(asset));
		return list != null ? list.copy() : [];
	}

	/** Return `true` if `asset` can be accepted on `network`. **/
	public static function isAssetSupportedOnNetwork(asset:Null<String>, network:Null<String>):Bool {
		var list = TOKEN_DEPOSIT_NETWORKS.get(normalize(asset));
		if (list == null) {
			return false;
		}
		return list.indexOf(normalize(network)) >= 0;
	}

	/**
		Validate a canonical positive decimal amount string against the currency's minor-unit precision.

		Rejects whitespace, signs (`+`/`-`), scientific notation, zero amounts, unsupported currencies,
		more than 20 integer digits, or fractional precision exceeding `getMinorUnits(currency)`.
	**/
	public static function validateAmount(amount:Null<String>, currency:Null<String>):String {
		var normCurrency = normalize(currency);
		var maxDecimals = getMinorUnits(normCurrency);
		if (maxDecimals == null) {
			throw new PaymosValidationError('Unsupported Paymos currency: ${currency}', "currency");
		}
		if (amount == null || amount.length == 0) {
			throw new PaymosValidationError("Amount is required.", "amount");
		}
		if (amount != StringTools.trim(amount)) {
			throw new PaymosValidationError("Amount must not contain leading or trailing whitespace.", "amount");
		}
		if (!DECIMAL_RE.match(amount)) {
			throw new PaymosValidationError('Amount "${amount}" must be an unsigned decimal string.', "amount");
		}
		var dotIdx = amount.indexOf(".");
		var intPart = dotIdx >= 0 ? amount.substr(0, dotIdx) : amount;
		var fracPart = dotIdx >= 0 ? amount.substr(dotIdx + 1) : "";
		if (intPart.length > 20) {
			throw new PaymosValidationError("Amount integer part exceeds 20 digits.", "amount");
		}
		if (fracPart.length > maxDecimals) {
			throw new PaymosValidationError(
				'Amount "${amount}" exceeds maximum ${maxDecimals} decimal places for ${normCurrency}.',
				"amount"
			);
		}
		var hasNonZero = false;
		for (i in 0...amount.length) {
			var ch = amount.charCodeAt(i);
			if (ch != null && ch >= "1".code && ch <= "9".code) {
				hasNonZero = true;
				break;
			}
		}
		if (!hasNonZero) {
			throw new PaymosValidationError("Amount must be strictly greater than zero.", "amount");
		}
		return amount;
	}
}
