# Mock server

[Back to the examples](../README.md)

The tests and verification scripts scan a small local API with fictional data.
This folder holds its OpenAPI specification and a matching configuration; the
server itself is `granttrace/mock_server.py`.

| File | Contents |
|---|---|
| `openapi.json` | Three GET operations (a public article, a confidential document, a user profile with a planted BOLA) and two PATCH operations (user settings with a planted mass-assignment flaw, and a nickname) |
| `config.json` | Owner `1001` and Visitor `1002` with fictional tokens, their resource values, the BOLA policies and the readbacks of both PATCH operations |

Start the server on `127.0.0.1:8080` and scan it from a second terminal:

```bash
python -m granttrace.mock_server
granttrace scan --spec examples/mock-server/openapi.json \
  --config examples/mock-server/config.json --target http://127.0.0.1:8080
```

The scan confirms the BOLA on `GET /api/users/{user_id}/profile` and sends no
PATCH: a read-only scan skips both PATCH checks, and even with the hidden write
option GrantTrace cannot verify the authoritative state of a target given on
the command line, so they stop before any write (`INCONCLUSIVE`,
`unverified_state_authority`). `granttrace demo` runs the same
fixture with direct access to its data and shows the complete write, readback
and rollback.

The server listens on loopback only and resets its data when it starts. The
tokens in `config.json` are fictional and work only against this server.
