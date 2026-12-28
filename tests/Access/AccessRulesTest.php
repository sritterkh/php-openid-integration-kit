<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Tests\Access;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\IntegrationKit\Access\AccessCondition;
use Sritterkh\IntegrationKit\Access\AccessRules;
use Sritterkh\OAuth\Exception\ConfigurationException;

#[CoversClass(AccessRules::class)]
#[CoversClass(AccessCondition::class)]
final class AccessRulesTest extends TestCase
{
    #[Test]
    public function withoutConditionsEverybodyMaySignIn(): void
    {
        $rules = AccessRules::fromArray(null, 'access');

        self::assertFalse($rules->isRestricted());
        self::assertTrue($rules->allows([]));
    }

    #[Test]
    public function anyOrAllConditionsMustBeMet(): void
    {
        $any = AccessRules::fromArray([['claim' => 'groups', 'value' => 'editors'], ['claim' => 'roles', 'value' => 'admin']], 'access');
        $all = AccessRules::fromArray(['match' => 'all', 'rules' => [['claim' => 'groups', 'value' => 'editors'], ['claim' => 'email_verified', 'value' => true]]], 'access');

        self::assertTrue($any->allows(['roles' => 'admin']));
        self::assertTrue($any->allows(['groups' => ['x', 'editors']]));
        self::assertFalse($any->allows(['groups' => ['x']]));
        self::assertTrue($all->allows(['groups' => ['editors'], 'email_verified' => true]));
        self::assertFalse($all->allows(['groups' => ['editors'], 'email_verified' => false]));
    }

    /**
     * @param array<string, mixed> $claims
     */
    #[Test]
    #[TestWith(['*', ['acr' => 'phr'], true])]
    #[TestWith(['*', ['acr' => ''], false])]
    #[TestWith(['*', ['acr' => []], false])]
    #[TestWith(['*', [], false])]
    #[TestWith(['3', ['acr' => 3], true])]
    #[TestWith(['false', ['acr' => false], true])]
    #[TestWith(['phr', ['acr' => ['phrh', 'phr']], true])]
    #[TestWith(['phr', ['acr' => ['phrh']], false])]
    public function conditionsCompareValuesAsText(string $value, array $claims, bool $matches): void
    {
        self::assertSame($matches, new AccessCondition('acr', $value)->matches($claims));
    }

    #[Test]
    #[TestWith(['editors'])]
    #[TestWith([[['claim' => 'groups']]])]
    #[TestWith([['match' => 'some', 'rules' => []]])]
    #[TestWith([['match' => 'all', 'rules' => 'x']])]
    public function invalidConfigurationsAreRejected(mixed $config): void
    {
        $this->expectException(ConfigurationException::class);
        AccessRules::fromArray($config, 'access');
    }
}
