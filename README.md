# Integration kit

Shared code for the framework and CMS integrations built on the OpenID Connect relying party.

[![CI](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Part of [php-openid](https://github.com/sritterkh/php-openid). The TYPO3 extension, the WordPress plugin, the Symfony
bundle and the Laravel package all use it. It holds the parts that every integration on top of
[`sritterkh/openid-connect`](https://github.com/sritterkh/php-openid-openid-connect) needs apart from the framework glue.

> [!NOTE]
> This is a read-only split of the php-openid monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-openid).

| Class | Purpose |
|---|---|
| `Claims\ClaimSet` | Claims by reference: `groups` (ID token and UserInfo combined), `id_token:…`, `userinfo:…`, `access_token:…`, nested with dots (`access_token:realm_access.roles`) |
| `Access\AccessRules`, `Access\AccessCondition` | Who may sign in: conditions on claims (`groups = editors`, `email_verified = true`, `acr = *`), any or all of them |
| `Mapping\LineFormat` | The text format of mapping fields in forms: `left = right` and `claim = value => target`, one rule per line |
| `Crypto\SecretBox` | Authenticated encryption of stored secrets and cookies with keys derived per purpose |
| `Http\TransactionCookie` | A `TransactionStore` in an encrypted cookie, for applications without a session before the login |
| `Http\StateCookie` | A short-lived encrypted cookie, e.g. for the state of an RP-initiated logout |
| `Http\TargetPath` | Targets after login and logout restricted to paths of the application |

```php
use Sritterkh\IntegrationKit\Access\AccessRules;
use Sritterkh\IntegrationKit\Claims\ClaimSet;

$rules = AccessRules::fromArray(['match' => 'all', 'rules' => [
    ['claim' => 'access_token:realm_access.roles', 'value' => 'editors'],
    ['claim' => 'email_verified', 'value' => true],
]], 'backend.access');

// Reads the claims of JWT access tokens if a rule refers to them.
$protocol = ClaimSet::enableAccessTokenClaims($protocol, $rules->references());

if (!$rules->allows(ClaimSet::fromResult($result))) {
    // refuse the login
}
```

## License

MIT, see [LICENSE](LICENSE).
