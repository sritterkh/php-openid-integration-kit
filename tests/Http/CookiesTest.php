<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Tests\Http;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\IntegrationKit\Crypto\SecretBox;
use Sritterkh\IntegrationKit\Http\StateCookie;
use Sritterkh\IntegrationKit\Http\TransactionCookie;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;

#[CoversClass(TransactionCookie::class)]
#[CoversClass(StateCookie::class)]
final class CookiesTest extends TestCase
{
    private const NOW = 1_800_000_000;

    #[Test]
    public function transactionsTravelWithTheirDataAndAreSingleUse(): void
    {
        $cookie = new TransactionCookie('tx', self::box());
        self::assertNull($cookie->header(true), 'nothing changed, nothing to send');

        $cookie->saveWithData(self::transaction('s1'), ['return_url' => '/members/', 'purpose' => null]);
        $header = $cookie->header(true);
        self::assertIsString($header);
        self::assertMatchesRegularExpression('/^tx=[A-Za-z0-9_-]+; Max-Age=3600; Path=\/; HttpOnly; SameSite=Lax; Secure$/', $header);

        $next = new TransactionCookie('tx', self::box())->load(self::value($header), self::NOW);
        self::assertSame('s1', $next->take('s1')?->state);
        self::assertSame(['return_url' => '/members/', 'purpose' => null], $next->dataOf('s1'));
        self::assertNull($next->take('s1'), 'single use');
        self::assertSame('tx=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax', $next->header(false));
    }

    #[Test]
    public function onlyTheNewestTransactionsAreKept(): void
    {
        $cookie = new TransactionCookie('tx', self::box(), maxPending: 2);
        foreach (['a', 'b', 'c'] as $state) {
            $cookie->save(self::transaction($state));
        }
        $next = new TransactionCookie('tx', self::box())->load(self::value((string) $cookie->header(false)), self::NOW);

        self::assertNull($next->take('a'));
        self::assertNotNull($next->take('b'));
        self::assertNotNull($next->take('c'));
    }

    #[Test]
    public function expiredTamperedAndForeignValuesAreIgnored(): void
    {
        $cookie = new TransactionCookie('tx', self::box());
        $cookie->save(self::transaction('s1'));
        $value = self::value((string) $cookie->header(false));

        self::assertNull(new TransactionCookie('tx', self::box())->load($value, self::NOW + 3600)->take('s1'), 'expired');
        self::assertNull(new TransactionCookie('tx', self::box())->load($value . 'x', self::NOW)->take('s1'), 'tampered');
        self::assertNull(new TransactionCookie('tx', new SecretBox(str_repeat('o', 40), 'tx', 'k://'))->load($value, self::NOW)->take('s1'), 'other key');
        self::assertNull(new TransactionCookie('tx', self::box())->load(null, self::NOW)->take('s1'));
    }

    #[Test]
    public function stateCookiesExpire(): void
    {
        $cookie = new StateCookie('logout', self::box(), lifetime: 600);
        $header = $cookie->header(['state' => 'abc', 'return_url' => '/'], self::NOW, true);

        self::assertStringEndsWith('; Max-Age=600; Path=/; HttpOnly; SameSite=Lax; Secure', $header);
        self::assertSame(['state' => 'abc', 'return_url' => '/'], $cookie->read(self::value($header), self::NOW + 599));
        self::assertNull($cookie->read(self::value($header), self::NOW + 600));
        self::assertNull($cookie->read('garbage', self::NOW));
        self::assertNull($cookie->read(null, self::NOW));
        self::assertSame('logout=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax', $cookie->clearHeader(false));
    }

    private static function box(): SecretBox
    {
        return new SecretBox(str_repeat('k', 40), 'tx', 'k://');
    }

    private static function transaction(string $state): AuthorizationTransaction
    {
        return AuthorizationTransaction::fromArray([
            'v' => AuthorizationTransaction::VERSION,
            'state' => $state,
            'issuer' => 'https://op.example.com',
            'client' => 'client',
            'redirect_uri' => 'https://www.example.com/callback',
            'scopes' => ['openid'],
            'created_at' => self::NOW,
            'expires_at' => self::NOW + 600,
            'data' => [],
        ]);
    }

    private static function value(string $header): string
    {
        return (string) preg_replace('/^[^=]+=([^;]*);.*$/', '$1', $header);
    }
}
