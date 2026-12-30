# Changelog

All notable changes to `sritterkh/integration-kit` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-30

### Added

- `CredentialReferences`: secrets and keys a framework already resolved (environment variables, vaults) become the
  references of the array schema (`plain:…`, `inline:…`), for client authentication, `extensions.jar`,
  `extensions.dpop` and `openid_connect.id_token_decryption`.

## [1.2.0] - 2026-12-29

### Added

- `SessionRevocations`: provider sessions ended by back- or front-channel logout, kept in a PSR-16 cache, for
  applications that cannot look up their sessions by provider session.

### Changed

- Other php-openid packages are required with version ranges (e.g. `^1.1`) instead of the same version: a release
  tag only releases the packages it changes and their dependents.

## [1.1.0] - 2026-12-29

### Added

- Access conditions on claims (`AccessRules`, `AccessCondition`), the line format of mapping fields (`LineFormat`),
  authenticated encryption with keys per purpose (`SecretBox`), encrypted transaction and state cookies
  (`TransactionCookie`, `StateCookie`); extracted from the TYPO3 extension and the WordPress plugin.
- `ClaimSet`: claims by reference with source prefixes (`id_token:`, `userinfo:`, `access_token:`) and dotted paths
  for nested claims; access conditions and mapping rules use it; `ClaimSet::enableAccessTokenClaims()` turns on
  reading JWT access tokens when a reference needs them.
- `TargetPath`: targets after login and logout restricted to paths of the application (open redirect protection),
  shared by the Symfony bundle and the Laravel package.
