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

// Canonical Paymos SDK conformance vectors (plugins/sdk-conformance/contract.json)
assertTrue(
    PaymosComponent::authorizationHeader(
        'pk_test_key',
        'sk_test_secret',
        '1700000000',
        'POST',
        '/v1/invoices',
        '',
        '{"amount":"10.00"}'
    ) === 'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
    'matches canonical post_signing vector'
);
assertTrue(
    PaymosComponent::authorizationHeader(
        'pk_test_key',
        'sk_test_secret',
        '1700000000',
        'POST',
        '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
        '',
        ''
    ) === 'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=',
    'matches canonical post_empty_body_signing vector'
);
assertTrue(
    PaymosComponent::authorizationHeader(
        'pk_test_key',
        'sk_test_secret',
        '1700000000',
        'GET',
        '/v1/invoices',
        '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
        ''
    ) === 'HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=',
    'matches canonical get_query_signing vector'
);

$captured = [];
$comp = new PaymosComponent(
    [
        'apiKey' => 'pk_test_yii',
        'apiSecret' => 'sk_test_yii',
        'projectId' => 'prj_yii_1',
        'webhookSecret' => 'whsec_test_secret',
    ],
    function (string $method, string $url, array $headers, string $body) use (&$captured): array {
        $captured = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => json_decode($body, true)];
        return [
            'invoice_id' => 'inv_yii_001',
            'payment_url' => 'https://pay.paymos.io/i/inv_yii_001',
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
assertTrue($inv['payment_url'] === 'https://pay.paymos.io/i/inv_yii_001', 'returns canonical payment_url');
assertTrue(($captured['body']['network'] ?? '') === 'POLYGON', 'normalizes network to POLYGON');
assertTrue(str_starts_with($captured['headers']['Authorization'] ?? '', 'HMAC-SHA256 pk_test_yii:'), 'sends HMAC-SHA256 Authorization header');
assertTrue(ctype_digit((string) ($captured['headers']['X-Request-Timestamp'] ?? '')), 'sends X-Request-Timestamp header');

// Canonical dual-v1 webhook vector
$vecBody = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
$vecHdr = 't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
assertTrue($comp->verifyWebhookSignature($vecBody, $vecHdr, 300, 1700000000), 'matches canonical dual-v1 webhook vector');
assertTrue(!$comp->verifyWebhookSignature($vecBody . '!', $vecHdr, 300, 1700000000), 'rejects tampered body');
assertTrue(!$comp->verifyWebhookSignature($vecBody, $vecHdr, 300, 1700000600), 'rejects expired timestamp');

// Duplicate and malformed webhook timestamp regressions (R10-A5-05)
$validSig = '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
assertTrue(
    !$comp->verifyWebhookSignature($vecBody, "t=1700000000,t=1700000000,v1={$validSig}", 300, 1700000000),
    'rejects duplicate identical t= timestamp'
);
assertTrue(
    !$comp->verifyWebhookSignature($vecBody, "t=1600000000,t=1700000000,v1={$validSig}", 300, 1700000000),
    'rejects stale then fresh duplicate t= timestamp'
);
assertTrue(
    !$comp->verifyWebhookSignature($vecBody, "t=1700000000,v1={$validSig},t=1700000001", 300, 1700000000),
    'rejects trailing duplicate t= timestamp'
);
assertTrue(
    !$comp->verifyWebhookSignature($vecBody, "t=notanumber,t=1700000000,v1={$validSig}", 300, 1700000000),
    'rejects malformed t= followed by valid t='
);
assertTrue(
    !$comp->verifyWebhookSignature($vecBody, "t=1700000000,v1={$validSig},t=notanumber", 300, 1700000000),
    'rejects valid t= followed by malformed t='
);
assertTrue(
    !$comp->verifyWebhookSignature($vecBody, "t=01700000000,v1={$validSig}", 300, 1700000000),
    'rejects leading-zero t= timestamp'
);

// baseUrl percent-encoding & non-root path hardening (R10-A5-05)
assertTrue(
    (new PaymosComponent(['baseUrl' => 'https://api.paymos.io']))->baseUrl === 'https://api.paymos.io',
    'baseUrl accepts bare root'
);
assertTrue(
    (new PaymosComponent(['baseUrl' => 'https://api.paymos.io/']))->baseUrl === 'https://api.paymos.io',
    'baseUrl accepts single trailing slash'
);
assertTrue(
    (new PaymosComponent(['baseUrl' => 'https://api.paymos.io:8443/']))->baseUrl === 'https://api.paymos.io:8443',
    'baseUrl accepts port with single trailing slash'
);
assertTrue(
    (new PaymosComponent(['baseUrl' => 'https://[2606:4700:4700::1111]/']))->baseUrl === 'https://[2606:4700:4700::1111]',
    'baseUrl accepts public IPv6 with single trailing slash'
);

$badBaseUrls = [
    'https://%6c%6f%63%61%6c%68%6f%73%74',
    'https://%31%32%37.0.0.1',
    'https://api.paymos.io%2Fevil.example',
    'https://api.paymos.io/%2e%2e',
    'https://api.paymos.io/prefix',
    'https://api.paymos.io/v1',
    'https://api.paymos.io/v1/',
    'https://api.paymos.io//',
    'https://api.paymos.io///',
    'https:///',
    'https://[2606:4700:4700::1111]//',
    'https://[2606:4700:4700::1111]/v1',
];
foreach ($badBaseUrls as $badUrl) {
    $threw = false;
    try {
        new PaymosComponent(['baseUrl' => $badUrl]);
    } catch (InvalidArgumentException) {
        $threw = true;
    }
    assertTrue($threw, "baseUrl rejects {$badUrl}");
}

echo "\nResults: {$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
