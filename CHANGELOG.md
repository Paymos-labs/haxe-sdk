# Changelog

All notable changes to the official Paymos Haxe SDK (`paymos`) are documented in this file.

## 1.0.0

- Initial release targeting Haxe 4.3+ with zero external dependencies (pure Haxe stdlib).
- Canonical Merchant API v1 HMAC-SHA256 request signing (`paymos.Signer`) matching all 20/20 Paymos SDK conformance vectors, RFC 3986 query canonicalization, and constant-time digest comparison.
- Fail-closed webhook verifier (`paymos.WebhookVerifier`) supporting `X-Webhook-Signature` (`t=...,v1=...`), dual-`v1=` secret rotation, replay and future-skew protection, and all 18 official Paymos webhook event types.
- Currency, asset, and network catalog (`paymos.Currencies`) covering all 45 ISO 4217 fiat currencies and minor units, 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), 1 gold-backed asset (`XAUT`), 13 deposit networks, 11 withdrawal networks, token-network deposit matrix, and decimal amount validation.
- Hardened `paymos.PaymosConfig` enforcing strict HTTPS-only public origins (rejecting `http://`, userinfo, queries, fragments, non-root paths, control characters, loopback/private IPs, and internal hostnames) and credential redaction.
- Pluggable `paymos.Transport` interface with cross-target `paymos.HttpTransport` implementation and full `paymos.PaymosClient` covering invoices, payment channels, payment channel deposits, refunds, withdrawals, balances, server time, sandbox simulators, RFC 9457 Problem Details error mapping, contract-compliant retries, and bounded cursor pagination with cycle detection.
