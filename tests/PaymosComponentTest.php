<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/PaymosComponent.php';

use Paymos\Yii\PaymosComponent;

$passed = 0;
$failed = 0;

function assertTrue(bool $cond, string $name): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "  PASS: {$name}\n";
    } else {
        $failed++;
        echo "  FAIL: {$name}\n";
    }
}

assertTrue(PaymosComponent::formatAmount('99.90') === '99.9', 'formats decimal amount');
assertTrue(PaymosComponent::formatAmount('0025.00') === '25', 'strips leading/trailing zeros');

$captured = [];
$comp = new PaymosComponent(
    [
        'apiKey' => 'pm_test_yii',
        'apiSecret' => 'pm_secret_yii',
        'projectId' => 'proj_yii_1',
        'webhookSecret' => 'whsec_yii_test',
    ],
    function (string $method, string $url, array $headers, string $body) use (&$captured): array {
        $captured = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => json_decode($body, true)];
        return [
            'invoice_id' => 'inv_yii_001',
            'payment_url' => 'https://checkout.paymos.io/inv_yii_001',
            'status' => 'awaiting_client',
        ];
    }
);

$inv = $comp->createInvoice([
    'amount' => '99.90',
    'currency' => 'usdt',
    'external_order_id' => 'yii-order-1',
    'network' => 'polygon',
]);
assertTrue($inv['invoice_id'] === 'inv_yii_001', 'returns canonical invoice_id');
assertTrue($inv['payment_url'] === 'https://checkout.paymos.io/inv_yii_001', 'returns canonical payment_url');
assertTrue(($captured['body']['network'] ?? '') === 'POLYGON', 'normalizes network to POLYGON');

$ts = time();
$raw = json_encode(['event_id' => 'evt_yii_1', 'event_type' => 'invoice.paid']);
$sig = hash_hmac('sha256', "{$ts}.{$raw}", 'whsec_yii_test');
$hdr = "t={$ts},v1={$sig}";
assertTrue($comp->verifyWebhookSignature($raw, $hdr, 300, $ts), 'verifies valid X-Webhook-Signature');
assertTrue(!$comp->verifyWebhookSignature($raw . '!', $hdr, 300, $ts), 'rejects tampered body');
assertTrue(!$comp->verifyWebhookSignature($raw, $hdr, 300, $ts + 600), 'rejects expired timestamp');

echo "\nResults: {$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
