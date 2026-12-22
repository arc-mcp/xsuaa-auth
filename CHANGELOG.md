# Changelog

## [2.0.0-beta.1](https://github.com/arc-mcp/xsuaa-auth/compare/v2.0.0-beta...v2.0.0-beta.1) (2026-12-22)


### Bug Fixes

* **btp:** remove the extra token request from principal propagation ([#144](https://github.com/arc-mcp/xsuaa-auth/issues/144)) ([ab5e012](https://github.com/arc-mcp/xsuaa-auth/commit/ab5e012e86bd02772204ad2c6c0946055c4b4150))
* **oauth:** accept a DCR loopback redirect on another port ([#131](https://github.com/arc-mcp/xsuaa-auth/issues/131)) ([78629f5](https://github.com/arc-mcp/xsuaa-auth/commit/78629f515e2c997cbd054c42fa935cf5d8a2318e))

## [2.0.0-beta](https://github.com/arc-mcp/xsuaa-auth/compare/v1.2.2...v2.0.0-beta) (2026-11-19)


### ⚠ BREAKING CHANGES

* the @modelcontextprotocol/sdk peer dependency is removed. Consumers that mount mcpAuthRouter / requireBearerAuth themselves, or import the SDK's OAuth error classes, must import them from @arc-mcp/xsuaa-auth; an SDK's own copies do not recognise this package's errors and answer 500 where 401 or 400 is due. setupHttpAuth users need no change.

### Features

* run beside MCP SDK v1 or v2 without an SDK peer dependency ([#117](https://github.com/arc-mcp/xsuaa-auth/issues/117)) ([f0a0694](https://github.com/arc-mcp/xsuaa-auth/commit/f0a06949bac60cddbf381e34e8b5870bbbeb0cab)), closes [#116](https://github.com/arc-mcp/xsuaa-auth/issues/116)

## [1.2.2](https://github.com/arc-mcp/xsuaa-auth/compare/v1.2.1...v1.2.2) (2026-11-16)


### Bug Fixes

* **deps:** patch transitive Hono vulnerabilities ([#114](https://github.com/arc-mcp/xsuaa-auth/issues/114)) ([64e0745](https://github.com/arc-mcp/xsuaa-auth/commit/64e074513c702bd060564310a8c3f6eaf6509fb4))

## [1.2.1](https://github.com/arc-mcp/xsuaa-auth/compare/v1.2.0...v1.2.1) (2026-11-12)

### Upgrade notes

- **Sign in again after upgrading:** refresh tokens issued before 1.2.1 are rejected by the new client-binding checks. Users must complete one fresh sign-in; there is no legacy raw-refresh-token fallback.
- **Coordinate all instances:** upgrade every instance before resuming OAuth traffic. Old instances still accept raw refresh tokens and cannot use the new signed envelopes. Existing access tokens remain valid until they expire or are revoked upstream.
- **Refresh application dependency locks:** resolve transitive `node-forge` to **1.4.3 or later**. This library's lockfile update does not rewrite consuming applications' lockfiles.

### Bug Fixes

* **deps:** patch redirect and static-path vulnerabilities ([#106](https://github.com/arc-mcp/xsuaa-auth/issues/106)) ([2557e18](https://github.com/arc-mcp/xsuaa-auth/commit/2557e18bc5fb374fcf7065ecca118dc9c20a8c19))
* **deps:** update node-forge and pin release npm integrity ([#101](https://github.com/arc-mcp/xsuaa-auth/issues/101)) ([e207c8a](https://github.com/arc-mcp/xsuaa-auth/commit/e207c8aa4ca13db885e22b69101823c20403bc0e))
* **deps:** update node-forge to 1.4.3 ([#112](https://github.com/arc-mcp/xsuaa-auth/issues/112)) ([a4eaafc](https://github.com/arc-mcp/xsuaa-auth/commit/a4eaafc70e9809dc4e649b7e658ac551121f0847))
* **oauth:** bind refresh grants to the issuing client ([#111](https://github.com/arc-mcp/xsuaa-auth/issues/111)) ([a8c77bc](https://github.com/arc-mcp/xsuaa-auth/commit/a8c77bcb49d89cb35bcade396f96ab9e60ca7ce4))
* **oauth:** bound dynamically-registered redirect_uris on the default client ([#99](https://github.com/arc-mcp/xsuaa-auth/issues/99)) ([35fc120](https://github.com/arc-mcp/xsuaa-auth/commit/35fc120fe7fae99c2306f78db166c552a2d67b6d))

## [1.2.0](https://github.com/arc-mcp/xsuaa-auth/compare/v1.1.1...v1.2.0) (2026-10-23)


### Features

* **oauth:** add optional DCR redirect allowlist ([#92](https://github.com/arc-mcp/xsuaa-auth/issues/92)) ([0819530](https://github.com/arc-mcp/xsuaa-auth/commit/081953085dda3d19ce268ad51aca802c99a231aa))


### Bug Fixes

* **auth:** clarify client approval and improve accessibility ([#93](https://github.com/arc-mcp/xsuaa-auth/issues/93)) ([442dd14](https://github.com/arc-mcp/xsuaa-auth/commit/442dd14f15d43d4eed05b09144793e091ca724b6))

## [1.1.1](https://github.com/arc-mcp/xsuaa-auth/compare/v1.1.0...v1.1.1) (2026-10-22)


### Bug Fixes

* **oauth:** answer invalid_grant when XSUAA rejects a refresh token ([#85](https://github.com/arc-mcp/xsuaa-auth/issues/85)) ([5c7029a](https://github.com/arc-mcp/xsuaa-auth/commit/5c7029aff9f309798ee26fb527165036009aa44b))
* **oauth:** require browser-bound client consent ([#90](https://github.com/arc-mcp/xsuaa-auth/issues/90)) ([3f75258](https://github.com/arc-mcp/xsuaa-auth/commit/3f752589bf3f1c880a1ab2805692b960c89bc95a))

## [1.1.0](https://github.com/arc-mcp/xsuaa-auth/compare/v1.0.2...v1.1.0) (2026-09-17)


### Features

* add verified XSUAA user attributes and principal enforcement ([#70](https://github.com/arc-mcp/xsuaa-auth/issues/70)) ([f2042c1](https://github.com/arc-mcp/xsuaa-auth/commit/f2042c1952f2cb649fe9fc13935fa137bf109c7d))

## [1.0.2](https://github.com/arc-mcp/xsuaa-auth/compare/v1.0.1...v1.0.2) (2026-08-10)


### Bug Fixes

* **deps:** remediate npm audit findings ([#52](https://github.com/arc-mcp/xsuaa-auth/issues/52)) ([cbcfd9b](https://github.com/arc-mcp/xsuaa-auth/commit/cbcfd9b4ea0ce1c2b5f9fe76e165371b45032036))

## [1.0.1](https://github.com/arc-mcp/xsuaa-auth/compare/v1.0.0...v1.0.1) (2026-07-27)


### Bug Fixes

* **deps:** align Biome schema with installed version ([#46](https://github.com/arc-mcp/xsuaa-auth/issues/46)) ([090144d](https://github.com/arc-mcp/xsuaa-auth/commit/090144d3e83d422a0e83550befb73ae7d47e3f5b))

## [1.0.0](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.8...v1.0.0) (2026-07-23)


### Bug Fixes

* align Biome schema with installed version ([4afc543](https://github.com/arc-mcp/xsuaa-auth/commit/4afc5438751c8a7ca8574c4936158560bf2462fc))

## [0.1.8](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.7...v0.1.8) (2026-07-20)


### Features

* add uncached and level-specific destination APIs ([#31](https://github.com/arc-mcp/xsuaa-auth/issues/31)) ([a54cbc5](https://github.com/arc-mcp/xsuaa-auth/commit/a54cbc5d9001ffeb9f4a4f0ee98f5ad1c94374d4))
* arc-mcp-xsuaa-auth 0.1.0 — XSUAA/OAuth + BTP PP auth for MCP servers ([245795d](https://github.com/arc-mcp/xsuaa-auth/commit/245795d36088f449868b8ba9e47c1f8af53bed34))
* **facade:** add oidc.acceptedScopes for OIDC-only deployments ([#14](https://github.com/arc-mcp/xsuaa-auth/issues/14)) ([35a9364](https://github.com/arc-mcp/xsuaa-auth/commit/35a9364b6e6a6b579bfd73811ce53f66ab8873e7))
* support for saml assertion destinations ([#21](https://github.com/arc-mcp/xsuaa-auth/issues/21)) ([645e998](https://github.com/arc-mcp/xsuaa-auth/commit/645e9985710a2afd04f04fd0770f189accad5419))


### Bug Fixes

* do not issue client_secret for public DCR clients (auth method "none") ([#6](https://github.com/arc-mcp/xsuaa-auth/issues/6)) ([a756986](https://github.com/arc-mcp/xsuaa-auth/commit/a7569860f0f49adc13c9f3ab0751771a8ba47c0f))
* exclude package.json from biome so release-please bumps do not break lint ([#8](https://github.com/arc-mcp/xsuaa-auth/issues/8)) ([c03413f](https://github.com/arc-mcp/xsuaa-auth/commit/c03413f4a47d725cd49ef3efd58c2db2482686a5))
* harden Destination Service Find handling ([#33](https://github.com/arc-mcp/xsuaa-auth/issues/33)) ([ba30e8d](https://github.com/arc-mcp/xsuaa-auth/commit/ba30e8de544d973fa5f6a60e7c97b1fc11123dca))
* harden XSUAA verifier + OAuth callback, export DEFAULT_ACCEPTED_SCOPES ([#17](https://github.com/arc-mcp/xsuaa-auth/issues/17)) ([84f7526](https://github.com/arc-mcp/xsuaa-auth/commit/84f7526cb76bc2315970dfb001775698832ec097))
* time out BTP service requests ([#35](https://github.com/arc-mcp/xsuaa-auth/issues/35)) ([70196f9](https://github.com/arc-mcp/xsuaa-auth/commit/70196f9d928cf990e80eb02d35abd41474020c50))

## [0.1.7](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.6...v0.1.7) (2026-07-20)


### Bug Fixes

* time out BTP service requests ([#35](https://github.com/arc-mcp/xsuaa-auth/issues/35)) ([70196f9](https://github.com/arc-mcp/xsuaa-auth/commit/70196f9d928cf990e80eb02d35abd41474020c50))

## [0.1.6](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.5...v0.1.6) (2026-07-19)


### Bug Fixes

* harden Destination Service Find handling ([#33](https://github.com/arc-mcp/xsuaa-auth/issues/33)) ([ba30e8d](https://github.com/arc-mcp/xsuaa-auth/commit/ba30e8de544d973fa5f6a60e7c97b1fc11123dca))

## [0.1.5](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.4...v0.1.5) (2026-07-17)


### Features

* add uncached and level-specific destination APIs ([#31](https://github.com/arc-mcp/xsuaa-auth/issues/31)) ([a54cbc5](https://github.com/arc-mcp/xsuaa-auth/commit/a54cbc5d9001ffeb9f4a4f0ee98f5ad1c94374d4))

## [0.1.4](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.3...v0.1.4) (2026-06-26)


### Features

* support for saml assertion destinations ([#21](https://github.com/arc-mcp/xsuaa-auth/issues/21)) ([645e998](https://github.com/arc-mcp/xsuaa-auth/commit/645e9985710a2afd04f04fd0770f189accad5419))


### Bug Fixes

* harden XSUAA verifier + OAuth callback, export DEFAULT_ACCEPTED_SCOPES ([#17](https://github.com/arc-mcp/xsuaa-auth/issues/17)) ([84f7526](https://github.com/arc-mcp/xsuaa-auth/commit/84f7526cb76bc2315970dfb001775698832ec097))

## [0.1.3](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.2...v0.1.3) (2026-06-18)


### Features

* **facade:** add oidc.acceptedScopes for OIDC-only deployments ([#14](https://github.com/arc-mcp/xsuaa-auth/issues/14)) ([35a9364](https://github.com/arc-mcp/xsuaa-auth/commit/35a9364b6e6a6b579bfd73811ce53f66ab8873e7))

## [0.1.2](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.1...v0.1.2) (2026-06-17)


### Bug Fixes

* exclude package.json from biome so release-please bumps do not break lint ([#8](https://github.com/arc-mcp/xsuaa-auth/issues/8)) ([c03413f](https://github.com/arc-mcp/xsuaa-auth/commit/c03413f4a47d725cd49ef3efd58c2db2482686a5))

## [0.1.1](https://github.com/arc-mcp/xsuaa-auth/compare/v0.1.0...v0.1.1) (2026-06-17)


### Features

* arc-mcp-xsuaa-auth 0.1.0 — XSUAA/OAuth + BTP PP auth for MCP servers ([245795d](https://github.com/arc-mcp/xsuaa-auth/commit/245795d36088f449868b8ba9e47c1f8af53bed34))


### Bug Fixes

* do not issue client_secret for public DCR clients (auth method "none") ([#6](https://github.com/arc-mcp/xsuaa-auth/issues/6)) ([a756986](https://github.com/arc-mcp/xsuaa-auth/commit/a7569860f0f49adc13c9f3ab0751771a8ba47c0f))
