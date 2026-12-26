import gleam/dict
import gleam/list
import gleam/option
import signet_fluid/claims
import signet_fluid/jwt
import signet_fluid/types.{
  type Scope, DocRead, DocWrite, SummaryWrite, TokenClaims, User,
}

fn token(scopes: List(Scope)) -> types.TokenClaims {
  TokenClaims(
    "doc",
    scopes,
    "tenant",
    User("user", dict.new()),
    1000,
    2000,
    "1.0",
    option.None,
  )
}

pub fn expiration_boundary_test() {
  let assert True = claims.validate_expiration(token([]), 1999) == Ok(Nil)
  let assert True =
    claims.validate_expiration(token([]), 2000)
    == Error(claims.TokenExpired(2000, 2000))
}

pub fn connection_validation_order_test() {
  let assert True =
    claims.validate_connection_claims(token([]), "other", "other", 2000)
    == Error(claims.TokenExpired(2000, 2000))
  let assert True =
    claims.validate_connection_claims(token([]), "other", "other", 1500)
    == Error(claims.TenantMismatch("tenant", "other"))
  let assert True =
    claims.validate_connection_claims(token([]), "tenant", "other", 1500)
    == Error(claims.DocumentMismatch("doc", "other"))
  let assert True =
    claims.validate_connection_claims(token([]), "tenant", "doc", 1500)
    == Ok(Nil)
}

pub fn typed_scope_validation_and_predicates_test() {
  let fixture = token([DocRead, DocWrite])
  let assert True = claims.validate_scope(fixture, DocWrite) == Ok(Nil)
  let assert True =
    claims.validate_scope(fixture, SummaryWrite)
    == Error(claims.MissingScope(SummaryWrite, [DocRead, DocWrite]))
  let assert True = claims.has_scope(fixture, DocRead)
  let assert True = !claims.has_scope(fixture, SummaryWrite)
  let assert True = claims.has_read_scope(fixture)
  let assert True = claims.has_write_scope(fixture)
  let assert True = !claims.has_summary_write_scope(fixture)
  let assert True = claims.has_summary_write_scope(token([SummaryWrite]))
}

pub fn composed_access_scope_order_test() {
  let assert True =
    claims.validate_read_access(token([]), "tenant", "doc", 1500)
    == Error(claims.MissingScope(DocRead, []))
  let assert True =
    claims.validate_write_access(token([DocWrite]), "tenant", "doc", 1500)
    == Error(claims.MissingScope(DocRead, [DocWrite]))
  let assert True =
    claims.validate_write_access(token([DocRead]), "tenant", "doc", 1500)
    == Error(claims.MissingScope(DocWrite, [DocRead]))
  let assert True =
    claims.validate_summary_access(token([SummaryWrite]), "tenant", "doc", 1500)
    == Error(claims.MissingScope(DocRead, [SummaryWrite]))
  let assert True =
    claims.validate_summary_access(token([DocRead]), "tenant", "doc", 1500)
    == Error(claims.MissingScope(SummaryWrite, [DocRead]))
  let assert True =
    claims.validate_read_access(token([DocRead]), "tenant", "doc", 1500)
    == Ok(Nil)
  let assert True =
    claims.validate_write_access(
      token([DocRead, DocWrite]),
      "tenant",
      "doc",
      1500,
    )
    == Ok(Nil)
  let assert True =
    claims.validate_summary_access(
      token([DocRead, SummaryWrite]),
      "tenant",
      "doc",
      1500,
    )
    == Ok(Nil)
}

pub fn error_messages_statuses_and_compatibility_test() {
  [
    #(
      claims.TokenExpired(1000, 1500),
      "Token expired at 1000 (current time: 1500)",
      401,
    ),
    #(
      claims.TenantMismatch("a", "b"),
      "Token tenant 'a' does not match request tenant 'b'",
      403,
    ),
    #(
      claims.DocumentMismatch("a", "b"),
      "Token document 'a' does not match request document 'b'",
      403,
    ),
    #(
      claims.MissingScope(DocWrite, [DocRead]),
      "Missing required scope: doc:write",
      403,
    ),
    #(claims.MissingClaim("exp"), "Missing required claim: exp", 401),
    #(
      claims.InvalidClaim("exp", "not an integer"),
      "Invalid claim 'exp': not an integer",
      401,
    ),
  ]
  |> list.each(fn(entry) {
    let #(error, message, status) = entry
    let legacy_error: jwt.JwtValidationError = error
    let assert True = claims.format_error(legacy_error) == message
    let assert True = claims.error_to_http_code(legacy_error) == status
    let assert True = jwt.format_error(error) == message
    let assert True = jwt.error_to_http_code(error) == status
  })
}

pub fn compatibility_validators_share_error_constructors_test() {
  let result: jwt.JwtValidationResult(Nil) =
    claims.validate_expiration(token([]), 2000)
  let assert True = result == jwt.validate_expiration(token([]), 2000)
  let assert Error(claims.TokenExpired(2000, 2000)) =
    jwt.validate_expiration(token([]), 2000)
  let assert True =
    jwt.validate_tenant(token([]), "other")
    == claims.validate_tenant(token([]), "other")
  let assert True =
    jwt.validate_document(token([]), "other")
    == claims.validate_document(token([]), "other")
  let assert True =
    jwt.validate_scope(token([]), DocRead)
    == claims.validate_scope(token([]), DocRead)
}
