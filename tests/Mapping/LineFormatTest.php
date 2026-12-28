<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Tests\Mapping;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\IntegrationKit\Mapping\LineFormat;

#[CoversClass(LineFormat::class)]
final class LineFormatTest extends TestCase
{
    #[Test]
    public function pairsAndRulesAreParsedLineByLine(): void
    {
        $text = "first_name = given_name\r\n  groups=Content Editors  \ninvalid line\n= no key\nemail_verified = true\nroles = admin => 4";

        self::assertSame([['first_name', 'given_name'], ['groups', 'Content Editors'], ['email_verified', 'true']], LineFormat::pairs($text));
        self::assertSame([['first_name', 'given_name'], ['email_verified', 'true']], LineFormat::pairs($text, '[a-z_]+'));
        self::assertSame([['claim' => 'roles', 'value' => 'admin', 'target' => '4']], LineFormat::rules($text));
        self::assertSame([], LineFormat::pairs(''));
    }

    #[Test]
    public function parsedValuesCanBeWrittenBack(): void
    {
        $pairs = [['email', 'email'], ['groups', 'editors']];
        $rules = [['claim' => 'groups', 'value' => 'editors', 'target' => 'editor']];

        self::assertSame($pairs, LineFormat::pairs(LineFormat::formatPairs($pairs)));
        self::assertSame($rules, LineFormat::rules(LineFormat::formatRules($rules)));
        self::assertSame("email = email\ngroups = editors", LineFormat::formatPairs($pairs));
    }
}
