# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.2] - 2026-12-02

### Changed

- GitHub Actions dependencies updated, including the shared CI workflows to
  v1.2.0.
- CI runs only on pull requests targeting `main`.
- Dart interop now requires Dart 3.14.

### Fixed

- GitHub Pages deploys from `main` after merge, avoiding environment-protection
  failures on pull requests.

## [0.3.1] - 2026-11-30

### Added

- A static landing page under `landing/`, published to GitHub Pages.

## [0.3.0] - 2026-11-26

### Added

- Resource indicators (RFC 8707). The `resource` parameter on authorization,
  pushed authorization and token requests selects a token's `aud` from the
  new `OAUTH_RESOURCES` setting; the default audience stays valid. A request
  for anything unregistered, or outside what the grant covered, is refused
  with `invalid_target`. Refreshing stays within the original grant.
- Clients carry a `resources` allow-list (`manage.py create_client
  --resource`, or the admin); the default audience needs no entry. The consent
  page names the resources a request asks for.

### Changed

- Dependencies updated to their latest releases.
- Migration `0002_resource_indicators` adds `resources` to authorization codes
  and token families.

## [0.2.0] - 2026-10-15

### Added

- `manage.py purge_expired` deletes expired authorization codes, pushed
  requests, token families and access tokens, which otherwise accumulate
  forever.

### Changed

- Django 6.1 is supported alongside 5.2.
- Dependencies updated to their latest releases.

### Fixed

- `ninja_dpop` keeps serving its cached signing keys when a JWKS refresh
  fails, and waits before retrying, instead of failing every request.
- PKCE challenges, scope tokens and DPoP nonces with a trailing newline are
  refused rather than slipping past an anchored pattern.
- The system-check smoke test runs with database access, which Django 6.1's
  JSONField check needs.

## [0.1.0] - 2026-09-29

The first release.

### Added

- Authorization Code grant with mandatory S256 PKCE, exact redirect URI
  matching, server-rendered login and consent, and `iss` in responses
  (RFC 9207).
- Client Credentials grant for confidential clients.
- Refresh tokens: opaque, stored as SHA-256 digests, and rotated on every
  use. Reuse revokes the whole token family, and a public client's refresh
  token is bound to its DPoP key.
- DPoP (RFC 9449) at the token endpoint, covering every check of §4.3, a
  Redis `jti` replay cache, server nonces with the `use_dpop_nonce` flow,
  `cnf.jkt` binding, `dpop_jkt` authorization code binding, and `token_type`
  `DPoP`.
- RFC 9068 JWT access tokens signed with ES256 keys that rotate through
  pending, active and retired; private keys are encrypted at rest.
- Authorization server metadata (RFC 8414), a JWKS endpoint, token
  introspection (RFC 7662), token revocation (RFC 7009) and pushed
  authorization requests (RFC 9126).
- A per-address rate limit on the token endpoint.
- `ninja_dpop`: a Django Ninja auth class for resource servers that checks
  the token, the proof and `ath`, and answers with `WWW-Authenticate: DPoP`
  challenges.
- An example protected orders API.
- Interop with the Dart `dpop_client`, in-process under pytest and against
  a live server in CI.
- `manage.py create_client` and `manage.py rotate_signing_keys`.
- A Docker image, a Compose stack, and CI through the shared
  `ci-workflows`.

[Unreleased]: https://github.com/CtrlAltDevelop/oauth-dpop-server/compare/v0.3.2...HEAD
[0.3.2]: https://github.com/CtrlAltDevelop/oauth-dpop-server/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/CtrlAltDevelop/oauth-dpop-server/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/CtrlAltDevelop/oauth-dpop-server/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/CtrlAltDevelop/oauth-dpop-server/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/CtrlAltDevelop/oauth-dpop-server/releases/tag/v0.1.0
