# Paymos Stablecoin Payments for Yii Framework

Official [Paymos](https://paymos.io) non-custodial stablecoin payment extension for **Yii 2 / Yii 3**.

Accept **USDT, USDC, USD1, DAI, and gold-backed XAUT** across **13 blockchain networks** (TRON, Ethereum, Polygon, Arbitrum, Optimism, Base, BNB Smart Chain, Avalanche, Solana, TON, NEAR, Sui, Plasma) with 0% chargeback risk and HMAC-SHA256 verified webhooks.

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
    'apiKey' => getenv('PAYMOS_API_KEY'),
    'apiSecret' => getenv('PAYMOS_API_SECRET'),
    'projectId' => getenv('PAYMOS_PROJECT_ID'),
    'webhookSecret' => getenv('PAYMOS_WEBHOOK_SECRET'),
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
