import gleam/dict
import gleam/list
import gleam/option
import gleam/result
import signet_fluid
import signet_fluid/claims as claim_validation
import signet_fluid/jwt
import signet_fluid/types.{DocRead, DocWrite, SummaryRead, SummaryWrite}
import unitest

pub fn main() -> Nil {
  unitest.main()
}

fn make_test_claims(
  tenant_id: String,
  document_id: String,
  scopes: List(types.Scope),
  exp: Int,
) -> types.TokenClaims {
  types.TokenClaims(
    document_id: document_id,
    scopes: scopes,
    tenant_id: tenant_id,
    user: types.User(id: "test-user", properties: dict.new()),
    issued_at: 1000,
    expiration: exp,
    version: "1.0",
    jti: option.None,
  )
}

fn assert_error_variant(result: Result(a, e), check: fn(e) -> b) -> Nil {
  case result {
    Error(err) -> {
      check(err)
      Nil
    }
    Ok(_) -> panic as "Expected Error, got Ok"
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// JWT claim validation (ported from spillway; typed scopes)
// ─────────────────────────────────────────────────────────────────────────────

pub fn validate_expiration_valid_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead], 2000)
  let assert True = result.is_ok(jwt.validate_expiration(claims, 1500))
}

pub fn validate_expiration_expired_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead], 1000)
  jwt.validate_expiration(claims, 1500)
  |> assert_error_variant(fn(err) {
    let assert claim_validation.TokenExpired(exp, current) = err
    let assert True = exp == 1000
    let assert True = current == 1500
  })
}

pub fn validate_tenant_match_test() {
  let claims = make_test_claims("my-tenant", "doc", [DocRead], 2000)
  let assert True = result.is_ok(jwt.validate_tenant(claims, "my-tenant"))
}

pub fn validate_tenant_mismatch_test() {
  let claims = make_test_claims("my-tenant", "doc", [DocRead], 2000)
  jwt.validate_tenant(claims, "other-tenant")
  |> assert_error_variant(fn(err) {
    let assert claim_validation.TenantMismatch(token, request) = err
    let assert True = token == "my-tenant"
    let assert True = request == "other-tenant"
  })
}

pub fn validate_document_match_test() {
  let claims = make_test_claims("tenant", "my-doc", [DocRead], 2000)
  let assert True = result.is_ok(jwt.validate_document(claims, "my-doc"))
}

pub fn validate_document_mismatch_test() {
  let claims = make_test_claims("tenant", "my-doc", [DocRead], 2000)
  jwt.validate_document(claims, "other-doc")
  |> assert_error_variant(fn(err) {
    let assert claim_validation.DocumentMismatch(token, request) = err
    let assert True = token == "my-doc"
    let assert True = request == "other-doc"
  })
}

pub fn validate_scope_present_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead, DocWrite], 2000)
  let assert True = result.is_ok(jwt.validate_scope(claims, DocRead))
  let assert True = result.is_ok(jwt.validate_scope(claims, DocWrite))
}

pub fn validate_scope_missing_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead], 2000)
  jwt.validate_scope(claims, DocWrite)
  |> assert_error_variant(fn(err) {
    let assert claim_validation.MissingScope(required, _available) = err
    let assert True = required == DocWrite
  })
}

pub fn has_scope_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead, DocWrite], 2000)
  let assert True = jwt.has_scope(claims, DocRead)
  let assert True = jwt.has_scope(claims, DocWrite)
  let assert True = !jwt.has_scope(claims, SummaryWrite)
}

pub fn has_read_scope_test() {
  let assert True =
    jwt.has_read_scope(make_test_claims("tenant", "doc", [DocRead], 2000))
  let assert True =
    !jwt.has_read_scope(make_test_claims("tenant", "doc", [DocWrite], 2000))
}

pub fn has_write_scope_test() {
  let assert True =
    jwt.has_write_scope(make_test_claims("tenant", "doc", [DocWrite], 2000))
  let assert True =
    !jwt.has_write_scope(make_test_claims("tenant", "doc", [DocRead], 2000))
}

pub fn has_summary_write_scope_test() {
  let assert True =
    jwt.has_summary_write_scope(make_test_claims(
      "tenant",
      "doc",
      [SummaryWrite],
      2000,
    ))
  let assert True =
    !jwt.has_summary_write_scope(make_test_claims(
      "tenant",
      "doc",
      [DocWrite],
      2000,
    ))
}

pub fn validate_connection_claims_test() {
  let claims =
    make_test_claims("my-tenant", "my-doc", [DocRead, DocWrite], 2000)
  let assert True =
    result.is_ok(jwt.validate_connection_claims(
      claims,
      "my-tenant",
      "my-doc",
      1500,
    ))
}

pub fn validate_connection_claims_expired_test() {
  let claims = make_test_claims("my-tenant", "my-doc", [DocRead], 1000)
  jwt.validate_connection_claims(claims, "my-tenant", "my-doc", 1500)
  |> assert_error_variant(fn(err) {
    let assert claim_validation.TokenExpired(_, _) = err
    Nil
  })
}

pub fn validate_connection_claims_tenant_mismatch_test() {
  let claims = make_test_claims("my-tenant", "my-doc", [DocRead], 2000)
  jwt.validate_connection_claims(claims, "other-tenant", "my-doc", 1500)
  |> assert_error_variant(fn(err) {
    let assert claim_validation.TenantMismatch(_, _) = err
    Nil
  })
}

pub fn validate_read_access_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead], 2000)
  let assert True =
    result.is_ok(jwt.validate_read_access(claims, "tenant", "doc", 1500))
}

pub fn validate_read_access_missing_scope_test() {
  let claims = make_test_claims("tenant", "doc", [DocWrite], 2000)
  jwt.validate_read_access(claims, "tenant", "doc", 1500)
  |> assert_error_variant(fn(err) {
    let assert claim_validation.MissingScope(required, _) = err
    let assert True = required == DocRead
  })
}

pub fn validate_write_access_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead, DocWrite], 2000)
  let assert True =
    result.is_ok(jwt.validate_write_access(claims, "tenant", "doc", 1500))
}

pub fn validate_write_access_missing_write_scope_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead], 2000)
  jwt.validate_write_access(claims, "tenant", "doc", 1500)
  |> assert_error_variant(fn(err) {
    let assert claim_validation.MissingScope(required, _) = err
    let assert True = required == DocWrite
  })
}

pub fn validate_summary_access_test() {
  let claims = make_test_claims("tenant", "doc", [DocRead, SummaryWrite], 2000)
  let assert True =
    result.is_ok(jwt.validate_summary_access(claims, "tenant", "doc", 1500))
}

pub fn format_error_test() {
  let assert True =
    jwt.format_error(claim_validation.TokenExpired(1000, 1500))
    == "Token expired at 1000 (current time: 1500)"
}

pub fn error_to_http_code_test() {
  let assert True =
    jwt.error_to_http_code(claim_validation.TokenExpired(0, 0)) == 401
  let assert True =
    jwt.error_to_http_code(claim_validation.TenantMismatch("", "")) == 403
  let assert True =
    jwt.error_to_http_code(claim_validation.DocumentMismatch("", "")) == 403
  let assert True =
    jwt.error_to_http_code(claim_validation.MissingScope(DocRead, [])) == 403
  let assert True =
    jwt.error_to_http_code(claim_validation.MissingClaim("")) == 401
  let assert True =
    jwt.error_to_http_code(claim_validation.InvalidClaim("", "")) == 401
}

// ─────────────────────────────────────────────────────────────────────────────
// Scope conversions
// ─────────────────────────────────────────────────────────────────────────────

pub fn scope_string_roundtrip_test() {
  [DocRead, DocWrite, SummaryRead, SummaryWrite]
  |> list.each(fn(scope) {
    let assert True =
      types.scope_from_string(types.scope_to_string(scope)) == Ok(scope)
  })
}

pub fn scopes_from_strings_drops_unknown_test() {
  let assert True =
    types.scopes_from_strings(["doc:read", "bogus", "summary:write"])
    == [
      DocRead,
      SummaryWrite,
    ]
}

// ─────────────────────────────────────────────────────────────────────────────
// JWT crypto (mint / verify)
// ─────────────────────────────────────────────────────────────────────────────

pub fn mint_and_verify_signature_roundtrip_test() {
  let token =
    signet_fluid.mint_token(
      "tenant-1",
      "doc-1",
      [DocRead, DocWrite],
      "user-1",
      "secret",
      1000,
      3600,
    )
  case signet_fluid.verify_signature(token, "secret") {
    Ok(claims) -> {
      let assert True = claims.tenant_id == "tenant-1"
      let assert True = claims.document_id == "doc-1"
      let assert True = claims.user.id == "user-1"
      let assert True = claims.expiration == 4600
      let assert True = claims.scopes == [DocRead, DocWrite]
    }
    Error(_) -> panic as "Expected token signature to verify"
  }
}

pub fn verify_signature_rejects_wrong_secret_test() {
  let token =
    signet_fluid.mint_token("t", "d", [DocRead], "u", "right", 1000, 3600)
  let rejected = case signet_fluid.verify_signature(token, "wrong") {
    Error(jwt.BadSignature) -> True
    _ -> False
  }
  let assert True = rejected
}

pub fn verify_signature_rejects_malformed_token_test() {
  let rejected = case signet_fluid.verify_signature("not-a-jwt", "secret") {
    Error(jwt.BadFormat) -> True
    _ -> False
  }
  let assert True = rejected
}

pub fn extract_token_parses_bearer_and_basic_schemes_test() {
  let assert True =
    signet_fluid.extract_token("Bearer abc.def.ghi") == Ok("abc.def.ghi")
  let assert True =
    signet_fluid.extract_token("Basic abc.def.ghi") == Ok("abc.def.ghi")
  let rejected = case signet_fluid.extract_token("Nonsense") {
    Error(jwt.BadFormat) -> True
    _ -> False
  }
  let assert True = rejected
}

// ─────────────────────────────────────────────────────────────────────────────
// Claim validation (integration with crypto)
// ─────────────────────────────────────────────────────────────────────────────

pub fn validate_write_access_end_to_end_test() {
  let token =
    signet_fluid.mint_token(
      "tenant-1",
      "doc-1",
      [DocRead, DocWrite],
      "user-1",
      "secret",
      1000,
      3600,
    )
  case signet_fluid.verify_signature(token, "secret") {
    Ok(claims) -> {
      // valid write access within the token window
      let assert True =
        jwt.validate_write_access(claims, "tenant-1", "doc-1", 2000) == Ok(Nil)
      // wrong tenant is rejected
      let tenant_ok = case
        jwt.validate_write_access(claims, "other", "doc-1", 2000)
      {
        Error(_) -> True
        Ok(_) -> False
      }
      let assert True = tenant_ok
    }
    Error(_) -> panic as "Expected token signature to verify"
  }
}
