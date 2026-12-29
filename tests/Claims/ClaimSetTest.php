<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Tests\Claims;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\IntegrationKit\Access\AccessCondition;
use Sritterkh\IntegrationKit\Access\AccessRules;
use Sritterkh\IntegrationKit\Claims\ClaimSet;
use Sritterkh\OpenIdConnect\Claims\ClaimSource;

#[CoversClass(ClaimSet::class)]
#[CoversClass(AccessRules::class)]
#[CoversClass(AccessCondition::class)]
final class ClaimSetTest extends TestCase
{
    #[Test]
    public function referencesAddressTheCombinedClaimsOrOneSource(): void
    {
        $claims = $this->claims();

        self::assertSame(['staff', 'sales'], $claims->get('groups'));
        self::assertSame(['staff'], $claims->get('id_token:groups'));
        self::assertSame(['staff', 'sales'], $claims->get('userinfo:groups'));
        self::assertSame(['admin'], $claims->get('access_token:roles'));
        self::assertNull($claims->get('roles'), 'access token claims are not combined with user claims');
        self::assertNull($claims->get('id_token:unknown'));
    }

    #[Test]
    public function nestedClaimsAreAddressedWithDots(): void
    {
        $claims = $this->claims();

        self::assertSame(['editor'], $claims->get('access_token:realm_access.roles'));
        self::assertSame(['viewer'], $claims->get('access_token:resource_access.app.roles'));
        self::assertNull($claims->get('access_token:realm_access.unknown'));
        self::assertNull($claims->get('access_token:roles.0.name'), 'lists of strings have no members');
        self::assertSame('Sales', $claims->get('https://example.com/claims.department'), 'a claim with exactly this name takes precedence');
    }

    #[Test]
    public function unknownPrefixesArePartOfTheClaimName(): void
    {
        self::assertSame([null, 'groups'], ClaimSet::parse('groups'));
        self::assertSame([null, 'urn:example:groups'], ClaimSet::parse('urn:example:groups'));
        self::assertSame([ClaimSource::AccessToken, 'scp'], ClaimSet::parse('access_token:scp'));
        self::assertSame([null, 'access_token:'], ClaimSet::parse('access_token:'));
    }

    #[Test]
    public function referencesToTheAccessTokenAreDetected(): void
    {
        self::assertTrue(ClaimSet::needsAccessToken(['groups', 'access_token:roles']));
        self::assertFalse(ClaimSet::needsAccessToken(['groups', 'userinfo:department']));
    }

    #[Test]
    public function accessConditionsUseReferences(): void
    {
        $rules = AccessRules::fromArray(['match' => 'all', 'rules' => [
            ['claim' => 'access_token:realm_access.roles', 'value' => 'editor'],
            ['claim' => 'userinfo:groups', 'value' => 'sales'],
        ]], 'access');

        self::assertTrue($rules->allows($this->claims()));
        self::assertFalse($rules->allows(ClaimSet::fromArray(['groups' => ['sales']])), 'without the access token claims');
        self::assertSame(['access_token:realm_access.roles', 'userinfo:groups'], $rules->references());
        self::assertTrue(AccessRules::fromArray([['claim' => 'groups', 'value' => 'staff']], 'access')->allows(['groups' => ['staff']]), 'plain arrays are the combined claims');
    }

    private function claims(): ClaimSet
    {
        return new ClaimSet(
            ['sub' => 'alice', 'groups' => ['staff', 'sales'], 'https://example.com/claims.department' => 'Sales'],
            [
                'id_token' => ['sub' => 'alice', 'groups' => ['staff']],
                'userinfo' => ['sub' => 'alice', 'groups' => ['staff', 'sales']],
                'access_token' => ['roles' => ['admin'], 'realm_access' => ['roles' => ['editor']], 'resource_access' => ['app' => ['roles' => ['viewer']]]],
            ],
        );
    }
}
