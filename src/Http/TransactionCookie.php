<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Http;

use JsonException;
use Sritterkh\IntegrationKit\Crypto\SecretBox;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Grant\AuthorizationCode\TransactionStore;

/**
 * Keeps pending authorization transactions in an encrypted cookie bound to the browser, for applications without a
 * session before the login. Each transaction carries data of the integration, e.g. where to go afterwards.
 *
 * The cookie is HttpOnly, SameSite=Lax (sent on the top-level redirect back from the provider) and Secure on HTTPS.
 * Transactions are single-use and expire; at most {@see $maxPending} are kept to stay below cookie size limits.
 */
final class TransactionCookie implements TransactionStore
{
    /** @var array<string, array{transaction: array<array-key, mixed>, data: array<string, string|null>}> */
    private array $entries = [];

    private bool $changed = false;

    /** @var array<string, array<string, string|null>> data of the transactions taken during this request */
    private array $taken = [];

    public function __construct(
        public readonly string $name,
        private readonly SecretBox $box,
        private readonly int $maxPending = 3,
        private readonly int $lifetime = 3600,
    ) {}

    /**
     * Reads the cookie value of the request; tampered, outdated or foreign values are ignored.
     */
    public function load(?string $value, int $now): self
    {
        $this->entries = [];
        if ($value === null || $value === '') {
            return $this;
        }
        try {
            $decoded = json_decode($this->box->decrypt($this->box->prefix . $value), true, 16, \JSON_THROW_ON_ERROR);
        } catch (OAuthException|JsonException) {
            return $this;
        }
        foreach (\is_array($decoded) ? $decoded : [] as $state => $entry) {
            if (
                \is_string($state)
                && \is_array($entry)
                && \is_array($entry['transaction'] ?? null)
                && \is_int($entry['transaction']['expires_at'] ?? null)
                && $entry['transaction']['expires_at'] > $now
                && \is_array($entry['data'] ?? null)
            ) {
                $this->entries[$state] = ['transaction' => $entry['transaction'], 'data' => self::strings($entry['data'])];
            }
        }

        return $this;
    }

    public function save(AuthorizationTransaction $transaction): void
    {
        $this->saveWithData($transaction, []);
    }

    /**
     * @param array<string, string|null> $data
     */
    public function saveWithData(AuthorizationTransaction $transaction, array $data): void
    {
        $this->entries[$transaction->state] = ['transaction' => $transaction->toArray(), 'data' => $data];
        $this->entries = \array_slice($this->entries, -$this->maxPending, null, true);
        $this->changed = true;
    }

    public function take(string $state): ?AuthorizationTransaction
    {
        $entry = $this->entries[$state] ?? null;
        if ($entry === null) {
            return null;
        }

        unset($this->entries[$state]);
        $this->changed = true;
        $this->taken[$state] = $entry['data'];

        try {
            return AuthorizationTransaction::fromArray($entry['transaction']);
        } catch (TransactionException) {
            return null;
        }
    }

    /**
     * The data of a transaction taken during this request.
     *
     * @return array<string, string|null>|null
     */
    public function dataOf(string $state): ?array
    {
        return $this->taken[$state] ?? null;
    }

    /**
     * The Set-Cookie header value if transactions were added or taken, otherwise null.
     */
    public function header(bool $secure): ?string
    {
        if (!$this->changed) {
            return null;
        }

        $attributes = '; Path=/; HttpOnly; SameSite=Lax' . ($secure ? '; Secure' : '');
        if ($this->entries === []) {
            return $this->name . '=; Max-Age=0' . $attributes;
        }
        $value = substr($this->box->encrypt(json_encode($this->entries, \JSON_THROW_ON_ERROR)), \strlen($this->box->prefix));

        return $this->name . '=' . $value . '; Max-Age=' . $this->lifetime . $attributes;
    }

    /**
     * @param array<array-key, mixed> $data
     *
     * @return array<string, string|null>
     */
    private static function strings(array $data): array
    {
        $strings = [];
        foreach ($data as $key => $value) {
            if (\is_string($key) && (\is_string($value) || $value === null)) {
                $strings[$key] = $value;
            }
        }

        return $strings;
    }
}
