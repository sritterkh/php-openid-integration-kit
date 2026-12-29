<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Claims;

use Sritterkh\OpenIdConnect\AuthenticationResult;
use Sritterkh\OpenIdConnect\Claims\ClaimSource;

/**
 * The claims of a login for mapping rules and access conditions, addressed by references:
 *
 * - "groups": the user claims of ID token and UserInfo response combined (UserInfo takes precedence)
 * - "id_token:groups", "userinfo:groups", "access_token:roles": the claim of one source; access token claims are only
 *   available if the provider issues JWT access tokens and reading them is enabled ("access_token_claims")
 * - "realm_access.roles": a nested claim; a claim with exactly this name (e.g. a URL) takes precedence
 */
final readonly class ClaimSet
{
    /**
     * @param array<string, mixed>                $combined user claims of ID token and UserInfo response
     * @param array<string, array<string, mixed>> $sources  claims by {@see ClaimSource} value
     */
    public function __construct(
        private array $combined,
        private array $sources = [],
    ) {}

    public static function fromResult(AuthenticationResult $result): self
    {
        $sources = [];
        foreach (ClaimSource::cases() as $source) {
            $sources[$source->value] = $result->claimsFrom($source);
        }

        return new self($result->claims()->all(), $sources);
    }

    /**
     * Claims without sources, e.g. claims stored with a session.
     *
     * @param array<string, mixed> $claims
     */
    public static function fromArray(array $claims): self
    {
        return new self($claims);
    }

    /**
     * The value of a claim reference; null if the claim is absent.
     */
    public function get(string $reference): mixed
    {
        [$source, $name] = self::parse($reference);
        $claims = $source === null ? $this->combined : ($this->sources[$source->value] ?? []);
        if (\array_key_exists($name, $claims)) {
            return $claims[$name];
        }

        $value = $claims;
        foreach (explode('.', $name) as $segment) {
            if (!\is_array($value) || !\array_key_exists($segment, $value)) {
                return null;
            }
            $value = $value[$segment];
        }

        return $value;
    }

    /**
     * The combined user claims of ID token and UserInfo response.
     *
     * @return array<string, mixed>
     */
    public function combined(): array
    {
        return $this->combined;
    }

    /**
     * Source and claim name of a reference.
     *
     * @return array{ClaimSource|null, string}
     */
    public static function parse(string $reference): array
    {
        foreach (ClaimSource::cases() as $source) {
            $prefix = $source->value . ':';
            if (str_starts_with($reference, $prefix) && \strlen($reference) > \strlen($prefix)) {
                return [$source, substr($reference, \strlen($prefix))];
            }
        }

        return [null, $reference];
    }

    /**
     * Enables reading the claims of the access token in a protocol configuration (array schema of
     * sritterkh/openid-connect) if a reference needs them and the option is not set explicitly.
     *
     * @param array<string, mixed> $protocol
     * @param iterable<string>     $references
     *
     * @return array<string, mixed>
     */
    public static function enableAccessTokenClaims(array $protocol, iterable $references): array
    {
        $options = \is_array($protocol['openid_connect'] ?? null) ? $protocol['openid_connect'] : [];
        if (!\array_key_exists('access_token_claims', $options) && self::needsAccessToken($references)) {
            $options['access_token_claims'] = true;
            $protocol['openid_connect'] = $options;
        }

        return $protocol;
    }

    /**
     * Whether any of the references needs the claims of the access token, to enable reading them.
     *
     * @param iterable<string> $references
     */
    public static function needsAccessToken(iterable $references): bool
    {
        foreach ($references as $reference) {
            if (self::parse($reference)[0] === ClaimSource::AccessToken) {
                return true;
            }
        }

        return false;
    }
}
