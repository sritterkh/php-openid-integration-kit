<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Tests\Configuration;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\IntegrationKit\Configuration\CredentialReferences;

#[CoversClass(CredentialReferences::class)]
final class CredentialReferencesTest extends TestCase
{
    private const PEM = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI\n-----END PRIVATE KEY-----\n";

    #[Test]
    public function resolvedSecretsAndKeysBecomeReferences(): void
    {
        $normalized = CredentialReferences::normalize([
            'issuer' => 'https://op.test',
            'client' => ['id' => 'app', 'authentication' => ['method' => 'private_key_jwt', 'key' => self::PEM, 'key_passphrase' => 'pass']],
            'extensions' => ['jar' => ['key' => '{"kty":"OKP"}', 'key_passphrase' => 'jar-pass'], 'dpop' => ['key' => self::PEM, 'required' => true]],
            'openid_connect' => ['id_token_decryption' => ['key' => self::PEM, 'key_passphrase' => 'dec-pass', 'algorithms' => ['RSA-OAEP-256']]],
        ]);

        self::assertSame([
            'issuer' => 'https://op.test',
            'client' => ['id' => 'app', 'authentication' => ['method' => 'private_key_jwt', 'key' => 'inline:' . trim(self::PEM), 'key_passphrase' => 'plain:pass']],
            'extensions' => ['jar' => ['key' => 'inline:{"kty":"OKP"}', 'key_passphrase' => 'plain:jar-pass'], 'dpop' => ['key' => 'inline:' . trim(self::PEM), 'required' => true]],
            'openid_connect' => ['id_token_decryption' => ['key' => 'inline:' . trim(self::PEM), 'key_passphrase' => 'plain:dec-pass', 'algorithms' => ['RSA-OAEP-256']]],
        ], $normalized);
    }

    #[Test]
    public function referencesAndUnknownValuesStayAsTheyAre(): void
    {
        $protocol = [
            'client' => ['authentication' => ['method' => 'client_secret_basic', 'secret' => 'env://SECRET', 'key' => 'not a key']],
            'extensions' => ['jar' => [], 'dpop' => true, 'mtls' => ['certificate' => '/c.pem']],
            'openid_connect' => ['id_token_decryption' => ['key' => 'file:///keys/enc.pem', 'key_passphrase' => 'plain:x']],
        ];

        self::assertSame($protocol, CredentialReferences::normalize($protocol));
        self::assertSame(['issuer' => 'https://op.test'], CredentialReferences::normalize(['issuer' => 'https://op.test']));
        self::assertTrue(CredentialReferences::isReference('inline:{}'));
        self::assertFalse(CredentialReferences::isReference('secret'));
    }
}
