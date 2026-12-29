<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Tests\Logout;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\SimpleCache\CacheInterface;
use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Sritterkh\OAuthTestKit\Cache\ArrayCache;

#[CoversClass(SessionRevocations::class)]
final class SessionRevocationsTest extends TestCase
{
    private const ISSUER = 'https://id.example.com';

    #[Test]
    public function aSessionLogoutEndsOnlyThatSession(): void
    {
        $revocations = new SessionRevocations(new ArrayCache());
        $revocations->revoke(self::ISSUER, 'alice', 'sid-1', 1000);

        self::assertTrue($revocations->isRevoked(self::ISSUER, 'alice', 'sid-1', 900));
        self::assertTrue($revocations->isRevoked(self::ISSUER, 'alice', 'sid-1', 2000));
        self::assertFalse($revocations->isRevoked(self::ISSUER, 'alice', 'sid-2', 900));
        self::assertFalse($revocations->isRevoked(self::ISSUER, 'alice', null, 900));
        self::assertFalse($revocations->isRevoked('https://other.example.com', 'alice', 'sid-1', 900));
    }

    #[Test]
    public function aUserLogoutEndsTheSessionsCreatedUntilThen(): void
    {
        $revocations = new SessionRevocations(new ArrayCache());
        $revocations->revoke(self::ISSUER, 'alice', null, 1000);

        self::assertTrue($revocations->isRevoked(self::ISSUER, 'alice', 'sid-1', 900));
        self::assertTrue($revocations->isRevoked(self::ISSUER, 'alice', null, 1000));
        self::assertFalse($revocations->isRevoked(self::ISSUER, 'alice', null, 1001));
        self::assertFalse($revocations->isRevoked(self::ISSUER, 'bob', null, 900));
    }

    #[Test]
    public function aLogoutWithSessionDoesNotEndOtherSessionsOfTheUser(): void
    {
        $revocations = new SessionRevocations(new ArrayCache());
        $revocations->revoke(self::ISSUER, 'alice', 'sid-1', 1000);

        self::assertFalse($revocations->isRevoked(self::ISSUER, 'alice', 'sid-2', 900));
    }

    #[Test]
    public function entriesAreKeptForTheRetentionUnderHashedKeys(): void
    {
        $cache = $this->createMock(CacheInterface::class);
        $cache->expects(self::once())->method('set')->with(
            self::logicalAnd(self::stringStartsWith('oidc_revoked.sid.'), self::logicalNot(self::stringContains('sid-1'))),
            1000,
            60,
        )->willReturn(true);

        new SessionRevocations($cache, 60)->revoke(self::ISSUER, 'alice', 'sid-1', 1000);
    }
}
