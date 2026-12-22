# Parameter serialization

[中文](parameter-serialization.zh-CN.md) · [Back to the README](../README.md)

Configured parameter values keep their JSON types. `[10, 20]` is sent in the
array format the specification declares and `true` / `false` in lower case;
GrantTrace never sends a Python list or Python boolean text. Business paths,
parameter names and values are encoded separately, so an `&`, `/` or comma in
a value cannot change which parameter or resource is selected.

| Specification | Location | Supported forms |
|---|---|---|
| OpenAPI 3.x | path | `simple`, `label` and `matrix`; scalars, arrays and flat objects, following `explode` |
| OpenAPI 3.x | query | `form`; `spaceDelimited` and `pipeDelimited` for arrays; `deepObject` for flat objects |
| OpenAPI 3.x | header | Scalars, arrays and flat objects (RFC 7230 token names, `simple` style; arrays are comma separated whatever `explode` says; objects are `k1,v1,k2,v2` with `explode: false` and `k1=v1,k2=v2` with `explode: true`; CRLF, ambiguous separators and illegal characters are refused) |
| OpenAPI 3.x | cookie | Scalars only (RFC 6265 token names, `form` style; arrays and objects are refused because RFC 6265 and OpenAPI 3.0.4 conflict; CRLF, control characters, semicolons and separator injection are refused) |
| Swagger 2.0 | path / query | Scalars; `csv`, `ssv`, `tsv` and `pipes` for arrays; `multi` in query only |
| Swagger 2.0 | header | Scalars; `csv` arrays (RFC 7230 token names, `collectionFormat: csv` only; CRLF and illegal characters are refused; no non-body objects) |

Examples: a query `form` array `[10,20]` is `ids=10&ids=20` with
`explode: true` and `ids=10,20` with `explode: false` (the separator appears
encoded on the wire). A scalar boolean is `enabled=true`.

Header parameters can be scalars (`X-Request-ID: req-123`), arrays (`simple`
style, comma separated whatever `explode` says: `X-Roles: admin,reader`) or flat
objects (`X-Ctx: env,prod,region,us` with `explode: false`,
`X-Ctx: env=prod,region=us` with `explode: true`). Swagger 2.0 header arrays
support only `collectionFormat: csv`, and non-body objects are not supported.

Cookie parameters are scalars only (`form` style, such as
`session_track=xyz789`). OpenAPI 3.0.4 Appendix D defines `&` as the separator
of repeated values in `form` style with `explode: true` (`color=blue&color=black`)
and `,` with `explode: false` (`color=blue,black`). The HTTP `Cookie` request
header follows RFC 6265, which makes those separators wrong or ambiguous:

1. **Legal characters and the wrong separator.** `&` (`%x26`) is a legal
   `cookie-octet`, but RFC 6265 separates cookie pairs in the request header
   with a semicolon and a space (`; `). Sent literally,
   `Cookie: tags=a&tags=b` is not split into two cookies: the server reads one
   cookie named `tags` whose value is `a&tags=b`, and the array is lost. A comma
   (`%x2C`) is not a `cookie-octet` at all, so `Cookie: tags=a,b` with
   `explode: false` is not valid syntax, and strict HTTP infrastructure may
   reject or truncate it.
2. **Cookies with the same name.** An implementation that turns `&` into `; `
   produces cookies with the same name (`Cookie: tags=a; tags=b`). RFC 6265
   section 4.2.2 says servers SHOULD NOT rely upon the order in which cookies
   appear, so backends, gateways and reverse proxies may parse or overwrite
   them differently. For objects, `explode: true` drops the parameter name and
   puts unnamespaced cookies into the request.
3. OpenAPI 3.2 adds `style: cookie` for this conflict. GrantTrace supports
   OpenAPI 2.0, 3.0.x and 3.1.x and does not implement `style: cookie` yet.

GrantTrace therefore refuses every cookie array and object parameter (whatever
`explode` says) and every parameter declared with `style: cookie` before any
request, and records `INCONCLUSIVE`. No request is sent, and nothing is
silently downgraded or sent as a non-conforming HTTP request.

Isolation and conformance rules:

- Header and cookie business parameters never replace authentication
  credentials such as `Authorization`. When a parameter conflicts with an
  identity header, or with the name of an identity cookie, the check stops
  (`ParameterSerializationError`); nothing is silently overwritten.
- Authentication headers come only from the requesting identity's `headers`.
  Authentication cookies come only from that identity's `Cookie` header or its
  explicit identity parameters, never from `common`, flat shared values or
  defaults. A session cookie of an `apiKey` `in: cookie` scheme written under
  `identities.*.parameters` is sent with every request of that identity, whether
  or not the operation declares it (see
  [Session cookies](configuration.md#session-cookies)). Owner and Visitor
  authentication cookies are checked for isolation by their serialized values.
  Authentication header parameters declared by the specification must come
  from the `headers` of both the Owner and the Visitor: when only one of them
  has it, when the value comes from `parameter_values`, or when it is required
  and neither has it, the check records `INCONCLUSIVE` before any request. When
  it is optional and neither has it, it is not sent, as with an optional
  authentication cookie.
- Authentication parameters in the query string (the parameter name of an
  `apiKey` scheme `in: query`, or RFC 6750's `access_token`) are not supported.
  Every URL is built from the resource owner's parameter values and sent by
  each identity, so the Visitor and Anonymous requests would carry the Owner's
  credential and a correctly protected API would look readable by others. An
  operation that declares such a parameter records `INCONCLUSIVE`
  (`invalid_input`) before any request; `granttrace init` does not draft its
  value. Ordinary query parameters whose name contains "token" (such as
  `page_token`) are not affected. Anonymous probes leave out authentication
  headers and cookies even when the specification marks them
  `required: true`; a missing required business parameter still records
  `INCONCLUSIVE` before any request, in the BOPLA shared-read flow too.
- Business headers cannot set transport fields such as `Host`,
  `Content-Length`, `Transfer-Encoding`, `Connection` and `User-Agent`; the
  comparison ignores case. `Authorization`, `Accept` and `Content-Type`
  declared as ordinary header parameters in OpenAPI 3.x and Swagger 2.0 are
  ignored, whatever their case; real credentials still come from each
  requester's identity. OpenAPI 3.x says to ignore these declarations, and the
  Swagger 2.0
  [guide](https://swagger.io/docs/specification/v2_0/describing-parameters/#header-parameters)
  describes them with `consumes` / `produces` and
  `securityDefinitions` / `security` instead.
- Business cookies and identity cookies are merged into one
  `Cookie: <auth>; <business>` request header.
- CRLF injection (a value containing `\r`, `\n` or `\0`) and control
  characters are refused. Cookie values accept only RFC 6265 cookie-octets:
  spaces, double quotes, commas, semicolons and backslashes are refused.
- Business header and cookie parameters are supported only for GET operations
  and GET readback. Write operations (PATCH/PUT) do not support header arrays,
  header objects or cookie parameters, and no new PATCH or PUT write path is
  enabled.
- Not supported yet: parameter `content` encoding; nested or empty containers
  (such as `[]` and `{}`); a path value without any text (`""`, `[""]` or
  `{"": ""}`), because the request would go to the collection or a parent
  resource; data that contains its own separator (such as a comma in a header
  array item); every cookie array and object parameter;
  OpenAPI 3.2 `style: cookie`; `allowReserved: true`; Swagger 2.0 cookie
  parameters and non-body objects. Each records `INCONCLUSIVE` with the
  specific reason before the endpoint is requested: nothing is guessed,
  silently turned into list text or left out when required. A missing required
  parameter or a failed validation sends no request. Do not claim that every
  OpenAPI 3.x parameter combination is supported.
- An optional query parameter without a configured value is not sent; when it
  declares a `default`, that default is sent, as for headers and cookies.
  GrantTrace no longer invents an example value, the first enum member or a
  boolean for it. Resource identifier query parameters (such as `owner_id`)
  still take the owning identity's `id`, and a required query parameter
  without a configured value is still generated from its schema.
- `deepObject` must declare `explode: true` explicitly. An account's `headers`
  can still provide Authorization, API keys and cookies; they and the automatic
  serialization of declared business header and cookie parameters are each
  protected by their own isolation rules.

Independent readback uses the same encoder as the operation under test. A
readback can give its GET parameter metadata explicitly in
`readbacks.<operation>.parameters`; check the business meaning of the selected
resource and parameter mapping.

Sources: [OpenAPI 3.0.3 Parameter Object](https://spec.openapis.org/oas/v3.0.3#parameter-object)
and [Swagger 2.0 Parameter Object](https://spec.openapis.org/oas/v2.0#parameter-object).
The implementation and its tests cover the subset in the table above.
