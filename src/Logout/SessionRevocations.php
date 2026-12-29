<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Logout;

use Psr\SimpleCache\CacheInterface;
use Psr\SimpleCache\InvalidArgumentException;

/**
 * Provider sessions ended by back- or front-channel logout, for applications whose sessions cannot be looked up by
 * provider session: the application asks {@see isRevoked()} when a session is used and ends it.
 *
 * A logout names a provider session ("sid") or a user ("sub"). A user logout ends the sessions of the user that were
 * created until then; later logins are not affected. Entries are kept for the given retention, which should be at
 * least the longest lifetime of a session of the application. The cache must outlive deployments: a cleared cache
 * forgets the logouts.
 */
final readonly class SessionRevocations
{
    public const DEFAULT_RETENTION = 30 * 86400;

    private const PREFIX = 'oidc_revoked.';

    public function __construct(
        private CacheInterface $cache,
        private int $retention = self::DEFAULT_RETENTION,
    ) {}

    /**
     * @param int $now Unix time of the logout, from the same clock as the login times passed to {@see isRevoked()}
     */
    public function revoke(string $issuer, ?string $subject, ?string $sessionId, int $now): void
    {
        try {
            if ($sessionId !== null) {
                $this->cache->set(self::key('sid', $issuer, $sessionId), $now, $this->retention);
            }
            if ($subject !== null && $sessionId === null) {
                $this->cache->set(self::key('sub', $issuer, $subject), $now, $this->retention);
            }
        } catch (InvalidArgumentException) {
            // the keys are hashes and always valid
        }
    }

    /**
     * Whether a session bound to the provider session has been logged out.
     *
     * @param int $loginTime Unix time of the login that created the session
     */
    public function isRevoked(string $issuer, string $subject, ?string $sessionId, int $loginTime): bool
    {
        try {
            if ($sessionId !== null && $this->cache->has(self::key('sid', $issuer, $sessionId))) {
                return true;
            }
            $revokedAt = $this->cache->get(self::key('sub', $issuer, $subject));
        } catch (InvalidArgumentException) {
            return false;
        }

        return \is_int($revokedAt) && $loginTime <= $revokedAt;
    }

    private static function key(string $type, string $issuer, string $value): string
    {
        return self::PREFIX . $type . '.' . hash('sha256', $issuer . "\n" . $value);
    }
}
