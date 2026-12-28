<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Http;

use JsonException;
use Sritterkh\IntegrationKit\Crypto\SecretBox;
use Sritterkh\OAuth\Exception\OAuthException;

/**
 * A short-lived encrypted cookie with a few strings, e.g. the state and target of an RP-initiated logout until the user
 * returns from the provider (the application session has ended by then).
 */
final class StateCookie
{
    public function __construct(
        public readonly string $name,
        private readonly SecretBox $box,
        private readonly int $lifetime = 600,
    ) {}

    /**
     * The Set-Cookie header value storing the data.
     *
     * @param array<string, string> $data
     */
    public function header(array $data, int $now, bool $secure): string
    {
        $value = $this->box->encrypt(json_encode(['data' => $data, 'expires' => $now + $this->lifetime], \JSON_THROW_ON_ERROR));

        return $this->name . '=' . substr($value, \strlen($this->box->prefix)) . '; Max-Age=' . $this->lifetime . self::attributes($secure);
    }

    /**
     * The data of a valid, unexpired cookie value.
     *
     * @return array<string, string>|null
     */
    public function read(?string $value, int $now): ?array
    {
        if ($value === null || $value === '') {
            return null;
        }
        try {
            $decoded = json_decode($this->box->decrypt($this->box->prefix . $value), true, 4, \JSON_THROW_ON_ERROR);
        } catch (OAuthException|JsonException) {
            return null;
        }
        if (!\is_array($decoded) || !\is_int($decoded['expires'] ?? null) || $decoded['expires'] <= $now || !\is_array($decoded['data'] ?? null)) {
            return null;
        }

        return array_filter($decoded['data'], static fn(mixed $value, mixed $key): bool => \is_string($key) && \is_string($value), \ARRAY_FILTER_USE_BOTH);
    }

    /**
     * The Set-Cookie header value removing the cookie.
     */
    public function clearHeader(bool $secure): string
    {
        return $this->name . '=; Max-Age=0' . self::attributes($secure);
    }

    private static function attributes(bool $secure): string
    {
        return '; Path=/; HttpOnly; SameSite=Lax' . ($secure ? '; Secure' : '');
    }
}
