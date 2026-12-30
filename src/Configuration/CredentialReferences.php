<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Configuration;

/**
 * Turns secrets and keys that a framework already resolved (environment variables, secret vaults) into the references
 * the libraries expect in the array schema: a plain secret becomes "plain:…", a PEM or JWK becomes "inline:…".
 * Values that are references already ("env://…", "file://…", "plain:…", "inline:…") stay as they are, as do key
 * values that are neither PEM nor JSON (they are left to the library, which reports them).
 *
 * Covered: client authentication (secret, key, key_passphrase), signed request objects (extensions.jar: key,
 * key_passphrase), DPoP (extensions.dpop: key) and the decryption of ID tokens and UserInfo responses
 * (openid_connect.id_token_decryption: key, key_passphrase).
 */
final class CredentialReferences
{
    /** path of the object => field => "secret" or "key" */
    private const FIELDS = [
        'client.authentication' => ['secret' => 'secret', 'key_passphrase' => 'secret', 'key' => 'key'],
        'extensions.jar' => ['key' => 'key', 'key_passphrase' => 'secret'],
        'extensions.dpop' => ['key' => 'key'],
        'openid_connect.id_token_decryption' => ['key' => 'key', 'key_passphrase' => 'secret'],
    ];

    private function __construct() {}

    /**
     * @param array<string, mixed> $protocol a provider configuration in the array schema of sritterkh/openid-connect
     *
     * @return array<string, mixed>
     */
    public static function normalize(array $protocol): array
    {
        foreach (self::FIELDS as $path => $fields) {
            [$outer, $inner] = explode('.', $path, 2);
            $parent = $protocol[$outer] ?? null;
            if (!\is_array($parent) || !\is_array($parent[$inner] ?? null)) {
                continue;
            }
            $object = $parent[$inner];
            foreach ($fields as $field => $kind) {
                $value = $object[$field] ?? null;
                if (\is_string($value) && $value !== '' && !self::isReference($value)) {
                    $object[$field] = match ($kind) {
                        'secret' => 'plain:' . $value,
                        'key' => self::isKeyMaterial($value) ? 'inline:' . trim($value) : $value,
                    };
                }
            }
            $parent[$inner] = $object;
            $protocol[$outer] = $parent;
        }

        return $protocol;
    }

    public static function isReference(string $value): bool
    {
        return preg_match('/^(plain:|inline:|[a-z][a-z0-9+.-]*:\/\/)/i', $value) === 1;
    }

    private static function isKeyMaterial(string $value): bool
    {
        $value = ltrim($value);

        return str_starts_with($value, '-----BEGIN') || str_starts_with($value, '{');
    }
}
