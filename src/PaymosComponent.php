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
        foreach (['apiKey', 'apiSecret', 'projectId', 'webhookSecret'] as $prop) {
            if (isset($config[$prop]) && is_string($config[$prop])) {
                if ($prop === 'apiKey' || $prop === 'apiSecret') {
                    self::assertNoHeaderInjection($config[$prop], $prop);
                }
                $this->{$prop} = trim($config[$prop]);
            }
        }
        $rawBaseUrl = isset($config['baseUrl']) && is_string($config['baseUrl'])
            ? $config['baseUrl']
            : self::DEFAULT_BASE_URL;
        $this->baseUrl = self::validateBaseUrl($rawBaseUrl);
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
        if ($toleranceSeconds < 0 || $this->webhookSecret === '' || trim($signatureHeader) === '') {
            return false;
        }
        $timestamp = null;
        $signatures = [];
        foreach (explode(',', $signatureHeader) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) !== 2) {
                continue;
            }
            $k = trim($kv[0]);
            $v = trim($kv[1]);
            if ($k === 't') {
                if ($timestamp !== null || preg_match('/\A(?:0|[1-9][0-9]{0,11})\z/', $v) !== 1) {
                    return false;
                }
                $timestamp = (int) $v;
            } elseif ($k === 'v1' && preg_match('/\A[0-9a-fA-F]{64}\z/', $v) === 1) {
                if (count($signatures) >= 16) {
                    return false;
                }
                $signatures[] = strtolower($v);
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
        self::assertNoHeaderInjection($this->apiKey, 'apiKey');
        self::assertNoHeaderInjection($this->apiSecret, 'apiSecret');
        $baseUrl = self::validateBaseUrl($this->baseUrl);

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

        $url = $baseUrl . $path . $query;
        if ($this->transport !== null) {
            /** @var array<string, mixed> $result */
            $result = ($this->transport)($method, $url, $headers, $body);
            return $result;
        }

        $headerLines = [];
        foreach ($headers as $k => $v) {
            self::assertNoHeaderInjection($k, 'header name');
            self::assertNoHeaderInjection($v, "header '{$k}'");
            $headerLines[] = "{$k}: {$v}";
        }
        $httpOptions = [
            'method' => $method,
            'header' => implode("\r\n", $headerLines),
            'ignore_errors' => true,
            'follow_location' => 0,
            'max_redirects' => 0,
            'timeout' => 15,
        ];
        if ($body !== '') {
            $httpOptions['content'] = $body;
        }
        $ctx = stream_context_create([
            'http' => $httpOptions,
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);
        $http_response_header = [];
        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false) {
            throw new RuntimeException("Paymos HTTP request failed for {$method} {$path}");
        }
        $status = 0;
        foreach ($http_response_header as $line) {
            if (preg_match('/^HTTP\/\S+\s+(\d{3})\b/', $line, $matches) === 1) {
                $status = (int) $matches[1];
            }
        }
        if ($status < 200 || $status >= 300) {
            throw new RuntimeException("Paymos HTTP request returned status {$status} for {$method} {$path}", $status);
        }
        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new RuntimeException('Unexpected non-object JSON from Paymos API.');
        }
        return $decoded;
    }

    private static function assertNoHeaderInjection(string $value, string $name): void
    {
        if (preg_match('/[\r\n\x00]/', $value) === 1) {
            throw new InvalidArgumentException("Paymos {$name} must not contain CR, LF, or NUL characters.");
        }
    }

    private static function validateBaseUrl(string $baseUrl): string
    {
        self::assertNoHeaderInjection($baseUrl, 'baseUrl');
        if (str_contains($baseUrl, '%')) {
            throw new InvalidArgumentException("Paymos baseUrl must not contain percent-encoding ('%').");
        }
        $trimmed = trim($baseUrl);
        if ($trimmed === '') {
            return self::DEFAULT_BASE_URL;
        }
        if (preg_match('/[\x00-\x20\x7F]/', $trimmed) === 1) {
            throw new InvalidArgumentException('Paymos baseUrl must not contain whitespace or control characters.');
        }
        if (
            str_contains($trimmed, '?')
            || str_contains($trimmed, '#')
            || str_contains($trimmed, '@')
            || str_contains($trimmed, '\\')
        ) {
            throw new InvalidArgumentException('Paymos baseUrl must not contain userinfo, query, fragment, or backslashes.');
        }
        if (!str_starts_with(strtolower($trimmed), 'https://')) {
            throw new InvalidArgumentException('Paymos baseUrl must use the https:// scheme.');
        }

        $rest = substr($trimmed, 8);
        $slashPos = strpos($rest, '/');
        if ($slashPos !== false && substr($rest, $slashPos) !== '/') {
            throw new InvalidArgumentException('Paymos baseUrl must not include a path.');
        }

        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            throw new InvalidArgumentException('Paymos baseUrl is malformed.');
        }
        if (strtolower((string) ($parsed['scheme'] ?? '')) !== 'https') {
            throw new InvalidArgumentException('Paymos baseUrl must use the https:// scheme.');
        }
        if (
            isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
        ) {
            throw new InvalidArgumentException('Paymos baseUrl must not contain userinfo, query, or fragment.');
        }
        $rawPath = (string) ($parsed['path'] ?? '');
        if ($rawPath !== '' && $rawPath !== '/') {
            throw new InvalidArgumentException('Paymos baseUrl must not include a path.');
        }
        if (isset($parsed['port']) && ($parsed['port'] < 1 || $parsed['port'] > 65535)) {
            throw new InvalidArgumentException('Paymos baseUrl port must be in range 1..65535.');
        }
        $host = (string) ($parsed['host'] ?? '');
        if ($host === '') {
            throw new InvalidArgumentException('Paymos baseUrl must include a non-empty host.');
        }

        $ipCandidate = $host;
        if (str_starts_with($host, '[') || str_ends_with($host, ']')) {
            if (!str_starts_with($host, '[') || !str_ends_with($host, ']')) {
                throw new InvalidArgumentException('Paymos baseUrl contains an invalid IPv6 host literal.');
            }
            $ipCandidate = substr($host, 1, -1);
            if (filter_var($ipCandidate, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                throw new InvalidArgumentException('Paymos baseUrl contains an invalid IPv6 host literal.');
            }
        }

        $lowerHost = strtolower(rtrim($ipCandidate, '.'));
        if ($lowerHost === '' || $lowerHost === 'localhost' || str_ends_with($lowerHost, '.localhost')) {
            throw new InvalidArgumentException('Paymos baseUrl must not target localhost.');
        }

        if (filter_var($ipCandidate, FILTER_VALIDATE_IP) !== false) {
            if (filter_var($ipCandidate, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                throw new InvalidArgumentException('Paymos baseUrl must not target private, loopback, link-local, or reserved IP addresses.');
            }
            $packed = @inet_pton($ipCandidate);
            $v4MappedPrefix = str_repeat("\x00", 10) . "\xff\xff";
            if ($packed !== false && strlen($packed) === 16 && str_starts_with($packed, $v4MappedPrefix)) {
                $mappedV4 = inet_ntop(substr($packed, 12, 4));
                if ($mappedV4 === false || filter_var($mappedV4, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                    throw new InvalidArgumentException('Paymos baseUrl must not target private, loopback, link-local, or reserved IP addresses.');
                }
            }
        } elseif (preg_match('/^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$/', $lowerHost) === 1) {
            throw new InvalidArgumentException('Paymos baseUrl must not use non-canonical numeric IP literals.');
        }

        return $rawPath === '/' ? substr($trimmed, 0, -1) : $trimmed;
    }
}
