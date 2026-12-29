# Changelog

All notable changes to `sritterkh/integration-kit` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Access conditions on claims (`AccessRules`, `AccessCondition`), the line format of mapping fields (`LineFormat`),
  authenticated encryption with keys per purpose (`SecretBox`), encrypted transaction and state cookies
  (`TransactionCookie`, `StateCookie`); extracted from the TYPO3 extension and the WordPress plugin.
- `TargetPath`: targets after login and logout restricted to paths of the application (open redirect protection),
  shared by the Symfony bundle and the Laravel package.
