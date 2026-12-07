<?php

declare(strict_types=1);

namespace Paymos\Yii;

use InvalidArgumentException;
use RuntimeException;

/**
 * Official Paymos Merchant API component for Yii 2 / Yii 3 applications.
 *
 * Uses canonical Paymos v1 wire fields (`invoice_id`, `payment_url`) and verifies
 * HMAC-SHA256 `X-Webhook-Signature` headers (`t=<unix>,v1=<hex>`).
 */
final class PaymosComponent
{
    public const DEFAULT_BASE_URL = 'https://api.paymos.io';

    public const SUPPORTED_NETWORKS = [
        'TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM',
        'OPTIMISM', 'BASE', 'TON', 'AVAX', 'SOL', 'NEAR', 'SUI', 'PLASMA',
    ];

    public string $apiKey = '';
    public string $apiSecret = '';
    public string $projectId = '';
    public string $webhookSecret = '';
    public string $baseUrl = self::DEFAULT_BASE_URL;

    /** @var callable|null */
    private $transport = null;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(array $config = [], ?callable $transport = null)
    {
        foreach (['apiKey', 'apiSecret', 'projectId', 'webhookSecret', 'baseUrl'] as $prop) {
            if (isset($config[$prop]) && is_string($config[$prop])) {
                $this->{$prop} = trim($config[$prop]);
            }
        }
        $this->baseUrl = rtrim($this->baseUrl ?: self::DEFAULT_BASE_URL, '/');
        $this->transport = $transport;
    }

    public static function formatAmount(string|int|float $amount): string
    {
        $raw = trim((string) $amount);
        if (!preg_match('/^\d+(\.\d+)?$/', $raw)) {
            throw new InvalidArgumentException("Invalid Paymos decimal amount: {$raw}");
        }
        $normalized = ltrim($raw, '0');
        if ($normalized === '' || str_starts_with($normalized, '.')) {
            $normalized = '0' . $normalized;
        }
        if (str_contains($normalized, '.')) {
            $normalized = rtrim(rtrim($normalized, '0'), '.');
        }
        if ((float) $normalized <= 0.0) {
            throw new InvalidArgumentException('Paymos amount must be strictly positive.');
        }
        return $normalized;
    }

    /**
     * @param array{amount:string|int|float,currency?:string,external_order_id:string,network?:string|null,client_id?:string|null} $params
     * @return array{invoice_id:string,payment_url:string,status:string,amount:string,currency:string}
     */
    public function createInvoice(array $params): array
    {
        if ($this->apiKey === '' || $this->apiSecret === '' || $this->projectId === '') {
            throw new InvalidArgumentException('PaymosComponent requires non-empty apiKey, apiSecret, and projectId.');
        }

        $amount = self::formatAmount($params['amount'] ?? '');
        $currency = strtoupper(trim((string) ($params['currency'] ?? 'USD')));
        $externalOrderId = trim((string) ($params['external_order_id'] ?? ''));
        if ($externalOrderId === '') {
            throw new InvalidArgumentException('external_order_id is required.');
        }

        $payload = [
            'project_id' => $this->projectId,
            'amount' => $amount,
            'currency' => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (!empty($params['network'])) {
            $net = strtoupper(trim((string) $params['network']));
            if (!in_array($net, self::SUPPORTED_NETWORKS, true)) {
                throw new InvalidArgumentException("Unsupported Paymos network: {$net}");
            }
            $payload['network'] = $net;
        }
        if (!empty($params['client_id'])) {
            $payload['client_id'] = trim((string) $params['client_id']);
        }

        $res = $this->request('POST', '/v1/invoices', $payload);
        $invoiceId = (string) ($res['invoice_id'] ?? $res['invoiceId'] ?? '');
        $paymentUrl = (string) ($res['payment_url'] ?? $res['paymentUrl'] ?? '');
        if ($invoiceId === '' || $paymentUrl === '') {
            throw new RuntimeException('Paymos createInvoice returned incomplete response (missing invoice_id or payment_url).');
        }

        return [
            'invoice_id' => $invoiceId,
            'payment_url' => $paymentUrl,
            'status' => (string) ($res['status'] ?? 'awaiting_client'),
            'amount' => $amount,
            'currency' => $currency,
        ];
    }

    public function verifyWebhookSignature(
        string $rawBody,
        string $signatureHeader,
        int $toleranceSeconds = 300,
        ?int $now = null
    ): bool {
        if ($this->webhookSecret === '' || trim($signatureHeader) === '') {
            return false;
        }
        $timestamp = null;
        $signatures = [];
        foreach (explode(',', $signatureHeader) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) !== 2) {
                continue;
            }
            if ($kv[0] === 't' && ctype_digit($kv[1])) {
                $timestamp = (int) $kv[1];
            } elseif ($kv[0] === 'v1' && $kv[1] !== '') {
                $signatures[] = strtolower($kv[1]);
            }
        }
        if ($timestamp === null || $signatures === []) {
            return false;
        }
        $current = $now ?? time();
        if (abs($current - $timestamp) > $toleranceSeconds) {
            return false;
        }
        $expected = hash_hmac('sha256', "{$timestamp}.{$rawBody}", $this->webhookSecret);
        foreach ($signatures as $candidate) {
            if (hash_equals($expected, $candidate)) {
                return true;
            }
        }
        return false;
    }

    public static function stringToSign(
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        $bodyHash = $body === '' ? '' : hash('sha256', $body);
        return $timestamp . "\n" . strtoupper($method) . "\n" . $path . "\n" . $query . "\n" . $bodyHash;
    }

    public static function authorizationHeader(
        string $apiKey,
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        $stringToSign = self::stringToSign($timestamp, $method, $path, $query, $body);
        $signature = base64_encode(hash_hmac('sha256', $stringToSign, $apiSecret, true));
        return "HMAC-SHA256 {$apiKey}:{$signature}";
    }

    /**
     * @param array<string, mixed>|null $payload
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $payload = null, string $query = ''): array
    {
        $body = $payload !== null ? json_encode($payload, JSON_THROW_ON_ERROR) : '';
        $timestamp = (string) time();
        $headers = [
            'Accept' => 'application/json',
            'Authorization' => self::authorizationHeader($this->apiKey, $this->apiSecret, $timestamp, $method, $path, $query, $body),
            'X-Request-Timestamp' => $timestamp,
        ];
        if ($body !== '') {
            $headers['Content-Type'] = 'application/json';
        }

        $url = $this->baseUrl . $path . $query;
        if ($this->transport !== null) {
            /** @var array<string, mixed> $result */
            $result = ($this->transport)($method, $url, $headers, $body);
            return $result;
        }

        $headerLines = [];
        foreach ($headers as $k => $v) {
            $headerLines[] = "{$k}: {$v}";
        }
        $ctx = stream_context_create([
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headerLines),
                'content' => $body,
                'ignore_errors' => true,
                'timeout' => 15,
            ],
        ]);
        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false) {
            throw new RuntimeException("Paymos HTTP request failed for {$method} {$path}");
        }
        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new RuntimeException('Unexpected non-object JSON from Paymos API.');
        }
        return $decoded;
    }
}
