<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Access;

use Sritterkh\IntegrationKit\Claims\ClaimSet;

/**
 * A condition on one claim: it has a value (a string, a number, true/false or a list containing it), or — with the
 * value "*" — it is present and not empty. The claim is a reference of {@see ClaimSet}, e.g. "groups",
 * "access_token:realm_access.roles".
 */
final class AccessCondition
{
    public const ANY_VALUE = '*';

    public function __construct(
        public readonly string $claim,
        public readonly string $value,
    ) {}

    /**
     * @param ClaimSet|array<string, mixed> $claims
     */
    public function matches(ClaimSet|array $claims): bool
    {
        $claim = ($claims instanceof ClaimSet ? $claims : ClaimSet::fromArray($claims))->get($this->claim);
        if ($this->value === self::ANY_VALUE) {
            return $claim !== null && $claim !== '' && $claim !== [] && $claim !== false;
        }
        foreach (\is_array($claim) ? $claim : [$claim] as $value) {
            if (self::normalize($value) === $this->value) {
                return true;
            }
        }

        return false;
    }

    private static function normalize(mixed $value): ?string
    {
        return match (true) {
            \is_string($value) => $value,
            \is_bool($value) => $value ? 'true' : 'false',
            \is_int($value), \is_float($value) => (string) $value,
            default => null,
        };
    }
}
