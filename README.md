# signet

Fluid Framework token primitives for Gleam: document-token **claims**, **HS256
JWT** signing/verification, and **claim validation** (tenant / document /
expiry / scope).

`signet_fluid` is the shared token domain consolidated out of three duplicate
implementations — `spillway/jwt`, `floodgate/auth`, and `levee_auth/token` —
so both the Levee and Floodgate server stacks (and Levee's general auth library)
verify and mint the same Fluid document tokens against one codebase. See
Levee ADR-007.

Pure Gleam (`gleam_stdlib`, `gleam_json`, `gleam_crypto`) — no FFI. Uses
`gleam_crypto` for HMAC-SHA256 and constant-time comparison.

## Modules

| Module | Contents |
|--------|----------|
| `signet_fluid/types` | `TokenClaims`, `User`, `Scope` + scope string conversions |
| `signet_fluid/claims` | Pure `validate_*` claim validators, scope predicates, validation errors, formatting, and HTTP status mapping |
| `signet_fluid/jwt` | HS256 `verify_signature` / `mint_token` / `extract_token`, plus compatibility forwards to `signet_fluid/claims` |
| `signet_fluid` | Convenience re-exports of the most-used API |

## Migration: package renamed

The Gleam package and module namespace are now **`signet_fluid`** to avoid
conflicting with the existing `signet` package. Change the dependency key in
`gleam.toml` to `signet_fluid`, pin a commit containing the rename, and replace
`import signet` / `import signet/...` with `import signet_fluid` /
`import signet_fluid/...`. Update root-module calls from `signet.*` to
`signet_fluid.*` (or use `import signet_fluid as signet`).
The repository URL and website branding remain signet; token behavior is unchanged.

## Migration: validation error constructors moved

**Source change:** import validation error constructors from `signet_fluid/claims`,
not `signet_fluid/jwt`. Replace `jwt.TokenExpired`, `jwt.TenantMismatch`,
`jwt.DocumentMismatch`, `jwt.MissingScope`, `jwt.MissingClaim`, and
`jwt.InvalidClaim` with the corresponding `claims.*` constructors in both
expressions and patterns. Gleam cannot re-export constructors.

`jwt.JwtValidationError` and `jwt.JwtValidationResult(a)` remain type aliases,
and all existing `jwt` validation functions forward to `signet_fluid/claims`. There
is only one error union: both paths return the same constructors. The crypto
API, validation order, error messages, and HTTP status codes are unchanged.

## Runtime boundary

Browser claim-only code should import **`signet_fluid/claims` and `signet_fluid/types`**.
Their generated JavaScript import graph does not load `node:crypto`.
`signet_fluid/jwt` and the root `signet_fluid` module still load `gleam_crypto`; this change
does not add browser signing or signature verification.

Claim validation does **not** authenticate a token or verify its signature.
Validate already-trusted claims; do not treat decoding an untrusted JWT as
authentication.

## Development

Install [mise](https://mise.jdx.dev/getting-started.html), then install the
toolchain pinned in `mise.toml`, including the native Trellis **1.8.0** CLI:

```sh
mise install
mise exec -- just
```

With mise activated in your shell, use `just` directly; otherwise prefix commands
with `mise exec --`.

| Command | Task |
|---------|------|
| `just build` | Build for Erlang and JavaScript |
| `just test` | Run tests on Erlang and Node.js |
| `just format` | Format Gleam source and tests |
| `just format-check` | Check formatting without changing files |
| `just check` | Type-check both targets |
| `just docs` | Generate API docs in `build/dev/docs/signet_fluid` |
| `just ci` | Run formatting checks, type-checking, and tests without auto-formatting |

These recipes use Trellis's built-in Gleam tasks for the root library. The
separate Astro site remains under `website/`; `just docs` generates API docs,
not the website. Signet's explicit Trellis `git_only` lifecycle preserves
changelog, version, tag, and Git release behavior without Hex publishing.
Consumers continue to use a pinned git-commit dependency.

Tests use [Unitest](https://hexdocs.pm/unitest/) and native Gleam `assert`
expressions. `just test` runs the full suite on both Erlang and Node.js. For
runner options such as a reproducible seed or test-name filtering, use
`mise exec -- gleam test -- --seed 123` (add `--target javascript` before `--`
for Node.js).

## Example

```gleam
import signet_fluid/claims
import signet_fluid/jwt
import signet_fluid/types.{DocRead, DocWrite}

let token =
  jwt.mint_token("tenant-1", "doc-1", [DocRead, DocWrite], "user-1", secret, now, 3600)

case jwt.verify_signature(token, secret) {
  Ok(token_claims) ->
    claims.validate_write_access(token_claims, "tenant-1", "doc-1", now)
  Error(_) -> Error(claims.MissingClaim("signature"))
}
```
