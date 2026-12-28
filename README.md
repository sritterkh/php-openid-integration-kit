# Integration kit

**Building blocks for OpenID Connect integrations of frameworks and applications.**

[![CI](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Part of [php-openid](https://github.com/sritterkh/php-openid). Used by the TYPO3 extension and the WordPress plugin;
it contains what every integration on top of [`sritterkh/openid-connect`](https://github.com/sritterkh/php-openid-openid-connect)
needs besides the framework glue.

> [!NOTE]
> This is a read-only split of the php-openid monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-openid).

| Class | Purpose |
|---|---|
| `Access\AccessRules`, `Access\AccessCondition` | Who may sign in: conditions on claims (`groups = editors`, `email_verified = true`, `acr = *`), any or all of them |
| `Mapping\LineFormat` | The text format of mapping fields in forms: `left = right` and `claim = value => target`, one rule per line |
| `Crypto\SecretBox` | Authenticated encryption of stored secrets and cookies with keys derived per purpose |
| `Http\TransactionCookie` | A `TransactionStore` in an encrypted cookie, for applications without a session before the login |
| `Http\StateCookie` | A short-lived encrypted cookie, e.g. for the state of an RP-initiated logout |

```php
use Sritterkh\IntegrationKit\Access\AccessRules;

$rules = AccessRules::fromArray(['match' => 'all', 'rules' => [
    ['claim' => 'groups', 'value' => 'editors'],
    ['claim' => 'email_verified', 'value' => true],
]], 'backend.access');

if (!$rules->allows($result->claims()->all())) {
    // refuse the login
}
```

## License

MIT, see [LICENSE](LICENSE).
