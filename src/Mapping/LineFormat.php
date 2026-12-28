<?php

declare(strict_types=1);

namespace Sritterkh\IntegrationKit\Mapping;

/**
 * The text format of mapping fields in forms, one rule per line:
 *
 * - pairs: "left = right", e.g. "first_name = given_name" (field mapping) or "groups = editors" (access condition)
 * - rules: "claim = value => target", e.g. "groups = editors => 4" (group or role mapping)
 *
 * Lines that do not match are ignored; empty values are not allowed.
 */
final class LineFormat
{
    private const KEY = '[A-Za-z0-9_.:\/-]+';

    private function __construct() {}

    /**
     * @param string $valuePattern regular expression (without delimiters) the right side must match
     *
     * @return list<array{string, string}>
     */
    public static function pairs(string $text, string $valuePattern = '.+?'): array
    {
        $pairs = [];
        foreach (self::lines($text) as $line) {
            if (preg_match('/^\s*(' . self::KEY . ')\s*=\s*(' . $valuePattern . ')\s*$/', $line, $match) === 1 && isset($match[1], $match[2]) && !str_contains($match[2], '=>')) {
                $pairs[] = [$match[1], $match[2]];
            }
        }

        return $pairs;
    }

    /**
     * @return list<array{claim: string, value: string, target: string}>
     */
    public static function rules(string $text): array
    {
        $rules = [];
        foreach (self::lines($text) as $line) {
            if (preg_match('/^\s*(' . self::KEY . ')\s*=\s*(.+?)\s*=>\s*(.+?)\s*$/', $line, $match) === 1) {
                $rules[] = ['claim' => $match[1], 'value' => $match[2], 'target' => $match[3]];
            }
        }

        return $rules;
    }

    /**
     * Writes pairs back into the text format, e.g. to fill a form field.
     *
     * @param iterable<array{string, string}> $pairs
     */
    public static function formatPairs(iterable $pairs): string
    {
        $lines = [];
        foreach ($pairs as [$left, $right]) {
            $lines[] = $left . ' = ' . $right;
        }

        return implode("\n", $lines);
    }

    /**
     * @param iterable<array{claim: string, value: string, target: string}> $rules
     */
    public static function formatRules(iterable $rules): string
    {
        $lines = [];
        foreach ($rules as $rule) {
            $lines[] = $rule['claim'] . ' = ' . $rule['value'] . ' => ' . $rule['target'];
        }

        return implode("\n", $lines);
    }

    /**
     * @return list<string>
     */
    private static function lines(string $text): array
    {
        $lines = preg_split('/\R/', $text);

        return $lines === false ? [] : $lines;
    }
}
