<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Tests\Crypto;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\IntegrationKit\Crypto\SecretBox;
use Sritterkh\OAuth\Exception\ConfigurationException;

#[CoversClass(SecretBox::class)]
final class SecretBoxTest extends TestCase
{
    private const MATERIAL = 'an-application-secret-with-more-than-32-characters';

    #[Test]
    public function secretsRoundTripAndAreMarked(): void
    {
        $box = new SecretBox(self::MATERIAL, 'stored-secrets', 'app-encrypted://');
        $encrypted = $box->encrypt('client-secret');

        self::assertStringStartsWith('app-encrypted://', $encrypted);
        self::assertTrue($box->isEncrypted($encrypted));
        self::assertFalse($box->isEncrypted('client-secret'));
        self::assertNotSame($encrypted, $box->encrypt('client-secret'), 'a fresh nonce per encryption');
        self::assertSame('client-secret', $box->decrypt($encrypted));
    }

    #[Test]
    public function purposesUseDifferentKeys(): void
    {
        $encrypted = new SecretBox(self::MATERIAL, 'stored-secrets', 'x://')->encrypt('s');

        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('was the application key rotated?');
        new SecretBox(self::MATERIAL, 'cookies', 'x://', keyChanged: 'Undecryptable: was the application key rotated?')->decrypt($encrypted);
    }

    #[Test]
    public function malformedAndForeignValuesAreRejected(): void
    {
        $box = new SecretBox(self::MATERIAL, 'p', 'x://');

        foreach (['plain', 'x://', 'x://' . base64_encode('short'), 'x://!!!'] as $value) {
            try {
                $box->decrypt($value);
                self::fail('accepted ' . $value);
            } catch (ConfigurationException) {
                self::addToAssertionCount(1);
            }
        }
    }

    #[Test]
    public function shortKeyMaterialIsRejected(): void
    {
        $this->expectException(ConfigurationException::class);
        new SecretBox('too-short', 'p', 'x://');
    }
}
