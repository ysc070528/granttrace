# First Single-Operation Guide: From `UNKNOWN` to an Offline Plan

[简体中文](first-operation.zh-CN.md) · [Back to the README](../README.md) · [Read-only policy](read-only-request-policy.md)

After running `granttrace demo`, the first milestone on your own API is **not**
scanning every endpoint at once — it is producing an **explainable offline
plan (`granttrace plan`) for one endpoint you maintain**, with 0 requests sent.

---

## Answer on screen 1: Why did GrantTrace plan `0` GETs?

A GET or HEAD is sent only when its `operationId` provides read evidence:
a leading read verb (`getOrder`, `list_items`), or, since 3.0, the
drf-spectacular form `<path words>_list` / `<path words>_retrieve` whose words
all come from the operation's own path (`orders_retrieve` on
`/orders/{order_id}`). Many specifications name reads some other way
(`order_details`, `ordersIndex`) or omit `operationId` altogether; those
operations are `UNKNOWN` and are not sent.

> An operationId tells you how someone named the route — it does not prove what
> the server handler does.
>
> **What to do:** pick **one** query operation you maintain, verify in code that
> its handler is genuinely read-only, add that exact operation key to
> `read_authorizations`, and inspect its `authorization_source` in the plan.
> Hard-blocked `WRITE` operations appear separately under `not_releasable` and
> cannot be released by any authorization.

> **Important semantic rule:** `read_authorizations` is **per-operation
> authorization**, not a scan-scope filter. To focus your first onboarding run
> on one endpoint, start from a single-operation local excerpt of your OpenAPI
> spec (retaining its `securitySchemes` and referenced schemas) — just like
> [`examples/first-operation/openapi.yaml`](../examples/first-operation/openapi.yaml).
> Do **not** treat `--authorize-unverified-reads` as a shortcut to clear zero
> coverage; authorize individual reviewed operations first.

---

## Step 1 — Draft from a single-operation OpenAPI spec (0 requests)

Start in an empty working directory using GrantTrace `v3.0.0` and the bundled
single-operation sample (or your own 1-operation spec excerpt):

```bash
granttrace init --spec examples/first-operation/openapi.yaml config.local.json
```

This creates two local files and sends **0 requests**:

- `config.local.json` — incomplete draft containing `__GRANTTRACE_INPUT__:` placeholders
- `config.local.checklist.json` — review checklist

> **Reading the terminal message:** `granttrace init` says how many GET/HEAD
> operations have no read evidence (`1` here), and also prints generic next
> steps that mention reviewing PATCH/PUT readback mappings even on a GET-only
> spec. For read-only onboarding, keep `"write_allowlist": []` and
> `"readbacks": {}`, and look straight at **`read_authorization_review`** near
> the bottom of `config.local.checklist.json` (abridged):

```json
"read_authorization_review": {
  "status": "needs_user_input",
  "pending": [
    {
      "operation": "GET /orders/{order_id}",
      "risk_class": "UNKNOWN",
      "reason": "operation_id_not_read"
    }
  ],
  "not_releasable": []
}
```

Here you see **why** `GET /orders/{order_id}` (`operationId: order_details`)
is paused (`UNKNOWN` / `operation_id_not_read`) and confirm `not_releasable` is
empty (no hard path/query/body write signal).

---

## Step 2 — Supply the 3 business facts OpenAPI cannot infer

Before running `granttrace plan`, replace the placeholders in `config.local.json` and
remove `_granttrace_draft`. When adapting to your own API, **you** must supply
these three facts:

1. **Two distinct test identities** (`identities.owner` and `identities.visitor`) with separate valid credentials; keep `identities.anonymous` empty.
2. **Each identity's own disposable resource** (`parameter_values["GET /orders/{order_id}"].owner.order_id` and `.visitor.order_id`).
3. **Expected access policy** (`bola["GET /orders/{order_id}"].expected_visitor_access`: `"deny"` unless sharing is intended, plus `resource_id_paths` / `private_data_paths`).

A complete fictional example lives at
[`examples/first-operation/config.example.json`](../examples/first-operation/config.example.json).

---

## Step 3 — Compare the plan before and after `read_authorizations`

### Before authorizing (`"read_authorizations": []`)

```bash
granttrace validate --quiet --spec examples/first-operation/openapi.yaml \
  --config config-before.json
granttrace plan --quiet --spec examples/first-operation/openapi.yaml \
  --config config-before.json --export-json plan-before.json
```

`granttrace validate` exits `0` with 1 warning (`risk_class=UNKNOWN evidence=operation_id_not_read`), and `plan-before.json` blocks the operation offline (abridged):

```json
{
  "mode": "DRY_RUN",
  "requests_sent": 0,
  "operations": [
    {
      "endpoint": "GET /orders/{order_id}",
      "check": "BOLA",
      "writes_enabled": false,
      "risk_class": "UNKNOWN",
      "safety_blocked": true,
      "reason_category": "safety_policy",
      "safety_signal": "unverified_read"
    }
  ],
  "read_authorization": {
    "operator_authorizations": [],
    "operations": [
      {
        "endpoint": "GET /orders/{order_id}",
        "risk_class": "UNKNOWN",
        "allowed": false,
        "evidence": "operation_id_not_read",
        "safety_signal": "unverified_read"
      }
    ],
    "unverified_authorized": []
  }
}
```

### After verifying the handler is read-only and adding `read_authorizations`

Verify in your service code that `GET /orders/{order_id}` performs no state
mutation, then add its exact operation key to `read_authorizations`:

```json
"read_authorizations": [
  "GET /orders/{order_id}"
]
```

Re-run offline validation and the plan:

```bash
granttrace validate --quiet --spec examples/first-operation/openapi.yaml \
  --config examples/first-operation/config.example.json
granttrace plan --quiet --spec examples/first-operation/openapi.yaml \
  --config examples/first-operation/config.example.json --export-json plan-after.json
```

Now inspect `plan-after.json` (still **0 requests sent**; abridged):

```json
{
  "mode": "DRY_RUN",
  "requests_sent": 0,
  "operations": [
    {
      "endpoint": "GET /orders/{order_id}",
      "check": "BOLA",
      "writes_enabled": false,
      "risk_class": "UNKNOWN",
      "authorization_source": "operator_authorization"
    }
  ],
  "read_authorization": {
    "blanket_authorization": false,
    "operator_authorizations": [
      "GET /orders/{order_id}"
    ],
    "operations": [
      {
        "endpoint": "GET /orders/{order_id}",
        "risk_class": "UNKNOWN",
        "allowed": true,
        "evidence": "operation_id_not_read",
        "authorization_source": "operator_authorization"
      }
    ],
    "unverified_authorized": [
      {
        "endpoint": "GET /orders/{order_id}",
        "authorization_source": "operator_authorization",
        "requests_attempted": 0
      }
    ]
  }
}
```

Look at the three fields that prove your plan is ready and auditable:
- `requests_sent: 0` and `writes_enabled: false`
- `allowed: true` with `authorization_source: "operator_authorization"` (and `blanket_authorization: false`)
- `operations` lists the exact planned check (`BOLA` on `GET /orders/{order_id}`)

---

## Step 4 — Run your first real read-only scan (authorized test target only)

Once you replace the fictional values with real disposable test accounts and
resources on an **authorized test environment** (credentials can stay out of the
file as `${OWNER_TOKEN}` references; see
[credentials from environment variables](configuration.md#credentials-from-environment-variables)),
run:

```bash
granttrace scan --spec your-single-op.yaml --config config.local.json \
  --target https://authorized-test.example \
  -o report.local.html --export-json result.local.json
```

Only after this single operation produces a clean verdict (`CONFIRMED`, `SECURE`,
`PUBLIC`, `AUTHORIZED`, or a clear `SUSPICIOUS` / `INCONCLUSIVE` reason you
understand) should you expand to more operations or wire `granttrace diff` into
CI (see [CI security gate](ci-gate.md)).
