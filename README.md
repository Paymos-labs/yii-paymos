# Paymos Crypto Payments for Yii Framework

Official [Paymos](https://paymos.io) crypto payment gateway extension for **Yii 2 / Yii 3**.

Accept 4 stablecoins (**USDT, USDC, USD1, DAI**) and **gold-backed XAUT** across **13 mainnet networks** for deposits (11 networks for withdrawals; NEAR and Sui are deposit-only) into a unified merchant balance per asset, with no forced conversion, no rolling reserves, and HMAC-SHA256 signed requests and webhooks.

- Website: [paymos.io](https://paymos.io)
- Documentation: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDK Docs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)

## Installation

```bash
composer require paymos/yii-paymos
```

## Usage

```php
use Paymos\Yii\PaymosComponent;

$paymos = new PaymosComponent([
    'apiKey' => getenv('PAYMOS_API_KEY'),       // pk_test_... or pk_live_...
    'apiSecret' => getenv('PAYMOS_API_SECRET'),
    'projectId' => getenv('PAYMOS_PROJECT_ID'), // prj_...
    'webhookSecret' => getenv('PAYMOS_WEBHOOK_SECRET'), // whsec_...
]);

$invoice = $paymos->createInvoice([
    'amount' => '49.50',
    'currency' => 'USDT',
    'external_order_id' => 'order-1001',
    'network' => 'TRC20',
]);
```

## License

MIT — © 2026 Paymos Labs
