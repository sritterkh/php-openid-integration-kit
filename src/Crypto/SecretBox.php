<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Crypto;

use SensitiveParameter;
use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * Authenticated encryption of secrets (libsodium secretbox) with a key derived from a secret of the application and a
 * purpose, so stored secrets and cookies use different keys.
 *
 * Encrypted values have the form "<prefix><base64url(nonce || ciphertext)>", e.g. "typo3-encrypted://…".
 */
final class SecretBox
{
    private readonly string $key;

    /**
     * @param string $keyMaterial a secret of the application (at least 32 characters), e.g. its encryption key
     * @param string $purpose     separates the keys of different uses
     * @param string $prefix      marks encrypted values
     * @param string $keyChanged  error message for values that cannot be decrypted, naming the key material
     *
     * @throws ConfigurationException if the key material is too short
     */
    public function __construct(
        #[SensitiveParameter]
        string $keyMaterial,
        string $purpose,
        public readonly string $prefix,
        string $namespace = 'oidcauthentication',
        private readonly string $keyChanged = 'The secret cannot be decrypted; was the key changed?',
    ) {
        if (\strlen($keyMaterial) < 32) {
            throw ConfigurationException::invalid('The key material for encrypting secrets must have at least 32 characters.');
        }
        $this->key = hash_hmac('sha256', $namespace . ':' . $purpose . ':v1', $keyMaterial, true);
    }

    public function isEncrypted(string $value): bool
    {
        return str_starts_with($value, $this->prefix);
    }

    public function encrypt(#[SensitiveParameter] string $secret): string
    {
        $nonce = random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return $this->prefix . rtrim(strtr(base64_encode($nonce . sodium_crypto_secretbox($secret, $nonce, $this->key)), '+/', '-_'), '=');
    }

    /**
     * @throws ConfigurationException if the value is not an encrypted secret or was encrypted with another key
     */
    public function decrypt(string $encrypted): string
    {
        if (!$this->isEncrypted($encrypted)) {
            throw ConfigurationException::invalid('The value is not an encrypted secret.');
        }

        $data = base64_decode(strtr(substr($encrypted, \strlen($this->prefix)), '-_', '+/'), true);
        if ($data === false || \strlen($data) <= \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + \SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            throw ConfigurationException::invalid('The encrypted secret is malformed.');
        }

        $secret = sodium_crypto_secretbox_open(
            substr($data, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($data, 0, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            $this->key,
        );
        if ($secret === false) {
            throw ConfigurationException::invalid($this->keyChanged);
        }

        return $secret;
    }
}
