---
title: Quickstart
description: Add signet by pinning a commit, then mint, verify, and validate a Fluid document token in a few lines of Gleam.
---

signet gives you three things for Fluid Framework document tokens: the **claim
types**, **HS256** signing and verification, and a set of **claim validators**.
This page takes you from zero to a verified, validated token.

:::caution[Validation constructor migration]
Validation errors now belong to `signet_fluid/claims`. Import that module and change
`jwt.TokenExpired`, `jwt.TenantMismatch`, `jwt.DocumentMismatch`,
`jwt.MissingScope`, `jwt.MissingClaim`, and `jwt.InvalidClaim` to `claims.*`
in both expressions and patterns. Existing `jwt` validation functions and
error/result type aliases remain available; constructors cannot be re-exported
by Gleam.
:::

## Install

signet's Gleam package is named `signet_fluid` to avoid conflicting with the
existing `signet` package. It is not published to Hex. You depend on it by
**pinning a commit** in your `gleam.toml` — so every build resolves the exact same
token code, byte for byte.

```toml title="gleam.toml"
[dependencies]
signet_fluid = { git = "https://github.com/tylerbutler/signet.git", ref = "FULL_COMMIT_SHA" }
```

Replace `FULL_COMMIT_SHA` with a full commit SHA containing the `signet_fluid`
package rename. Older pins still use the `signet` package name and module paths.

When migrating, change the dependency key from `signet` to `signet_fluid` and
replace `import signet` / `import signet/...` with `import signet_fluid` /
`import signet_fluid/...`. Update root-module calls from `signet.*` to
`signet_fluid.*`, or alias the import with `import signet_fluid as signet`.
The repository URL and token behavior are unchanged.

Then fetch it:

```sh title="Terminal"
gleam deps download
```

:::note
Pin a full commit SHA, not a branch. A branch ref would let the token
implementation move underneath you between builds; a commit keeps mint and
verify reproducible across every stack that depends on signet.
:::

## Mint a token

`mint_token` builds a strict HS256 token (version `"1.0"`) with a random `jti`.
Scopes are typed — import the ones you need from `signet_fluid/types`.

```gleam title="mint.gleam"
import signet_fluid/jwt
import signet_fluid/types.{DocRead, DocWrite}

pub fn issue(secret: String, now: Int) -> String {
  jwt.mint_token(
    "tenant-1",           // tenant
    "doc-1",              // document id
    [DocRead, DocWrite],  // scopes
    "user-1",             // user id
    secret,
    now,
    3600,                 // expires in (seconds)
  )
}
```

## Verify a signature

`verify_signature` checks the HS256 signature with a constant-time comparison
and parses the payload into `TokenClaims`. It does **not** check tenant,
document, or expiry — that is the validators' job, kept deliberately separate.

```gleam title="verify.gleam"
import signet_fluid/jwt
import signet_fluid/types.{type TokenClaims}

pub fn read_claims(token: String, secret: String) -> Result(TokenClaims, Nil) {
  case jwt.verify_signature(token, secret) {
    Ok(claims) -> Ok(claims)
    Error(jwt.BadSignature) -> Error(Nil)
    Error(jwt.BadFormat) -> Error(Nil)
  }
}
```

Reading a token straight off an incoming request? `extract_token` pulls the JWT
out of an `Authorization` header — both the Routerlicious `Basic` scheme and a
conventional `Bearer` scheme.

```gleam
import signet_fluid/jwt

let assert Ok(token) = jwt.extract_token("Bearer " <> raw_jwt)
```

## Validate the claims

Once you trust the signature, check the claims against the request. The
validators compose: `validate_write_access` runs the connection checks
(expiry → tenant → document), then read scope, then write scope — in that order.

```gleam title="authorize.gleam"
import gleam/result
import signet_fluid/claims
import signet_fluid/jwt

pub fn authorize_write(
  token: String,
  secret: String,
  tenant: String,
  document: String,
  now: Int,
) -> Result(Nil, claims.JwtValidationError) {
  use token_claims <- result.try(
    jwt.verify_signature(token, secret)
    |> result.replace_error(claims.MissingClaim("signature")),
  )
  claims.validate_write_access(token_claims, tenant, document, now)
}
```

When validation fails, the error carries what to say and how to answer:

```gleam
case claims.validate_write_access(token_claims, tenant, document, now) {
  Ok(Nil) -> serve()
  Error(err) -> {
    let status = claims.error_to_http_code(err) // 401 or 403
    let message = claims.format_error(err)       // human-readable reason
    reject(status, message)
  }
}
```

For browser claim-only code, import `signet_fluid/claims` and `signet_fluid/types` without
`signet_fluid/jwt` or the root `signet_fluid` module. The pure modules do not load
`node:crypto`; the crypto modules still do. Claim validation expects trusted
claims and does not verify a JWT signature. This extraction adds no browser
signing or signature-verification support.

## Try it live

Want to see the bytes? The [token playground](/#playground) mints and verifies
real signet tokens in your browser — paste a secret, watch the
`header.payload.signature` take shape, then tamper with it and watch validation
catch it.

## Next

- **[signet_fluid/types](/reference/types/)** — the claim, user, and scope types.
- **[signet_fluid/jwt](/reference/jwt/)** — every crypto and validation function, with signatures.
