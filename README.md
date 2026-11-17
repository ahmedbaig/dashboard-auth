# dashboard-auth

Auth service of the baig.home dashboard: users, email and password login, access and refresh tokens, sessions per browser or device, sign-out tombstones and user access. Started from [go-backend-template](https://github.com/ahmedbaig/go-backend-template) with `scripts/new-service.sh dashboard-auth`.

`dashboard-edge` will call it over gRPC. Until edge exists, the same services are also reachable over a temporary REST API on the admin HTTP port (`httpApi: true`), so every function can be checked from Postman or curl. Both transports call the same service methods; the REST routes get switched off once edge is in place. Design: Obsidian `Go Backend/Auth Design.md`.

## Ports

| Port | What |
|---|---|
| HTTP `127.0.0.1:8081` | `/healthz`, `/healthp`, `/readyz`, `/metrics`, `/api/v1/admin/info`, and the temporary REST API when `httpApi` is on |
| gRPC `127.0.0.1:9081` | `dashboard.auth.v1.AuthService`, gRPC health, reflection on localhost/testing |

## Layout

```
cmd/server/main.go            config → logger → server.Build → run
api/                          module github.com/ahmedbaig/dashboard-auth/api: constants.go (paths, roles), types.go, client
authkit/                      module github.com/ahmedbaig/dashboard-auth/authkit, shared by edge, weather and messenger:
  tokens/                     Ed25519 keys, access JWT (auth signs), internal user JWT (edge signs)
  principal/                  signed user on the gRPC context, Require/RequireRole, server interceptor
proto/                        auth.proto, generated Go (gen/go) and OpenAPI (openapi), make proto
internal/
  constants/                  app-wide constants: name, issuers, environments, gRPC metadata keys, Redis keys, event names, timings
  config/                     dashboard-auth.json + shared dashboard-services.json + logger config
  server/                     Build: appctx, HTTP app, routes, jobs, gRPC
  appctx/                     context.go holds everything; db.go, redis.go, keys.go, services.go build each piece
  session/                    Redis session store, login lockout, caller + bearer middleware
  http/
    routes/                   REST routes (temporary) and admin info
    controllers/              bind the request, call a service, write the response
    services/                 business logic shared by REST and gRPC: auth, sessions, users
  grpc/                       gRPC server, edge user-token interceptor, handlers that call the same services
  jobs/                       background jobs (db-handler capabilities)
  testutil/fakedb/            in-memory db-handler for tests
test/e2e/                     end-to-end tests through server.Build (HTTP and gRPC)
migrations/                   schema (users, roles, features, auth_identities, auth_passkeys, auth_webauthn_handles), make migrate
seeds/admin.sql.sample        first admin user, make seed
```

Each package keeps its type declarations in `types.go`; the other files hold functions and methods. Constants shared across packages live in `internal/constants`, the REST contract constants in `api/constants.go`. Unit tests sit in their package as one `_test.go` file. The running version is `version` in `dashboard-auth.json`.

## Request flow

```mermaid
flowchart LR
  REST[REST route] --> C[controller]
  G[gRPC handler] --> S
  C --> S[services]
  S --> R[(Redis: sessions, lockout)]
  S --> D[db-handler: users, roles, features]
```

## Tokens and sessions

| | Access | Refresh |
|---|---|---|
| Form | Ed25519 JWT: `sub`, `sid`, `exp`, `kid` | opaque `sid.secret`, stored as sha256 |
| TTL | 10 min | 7 days, sliding |
| Rule | REST: `Authorization: Bearer`; gRPC: edge-signed `x-user-token` | rotated on every use; the previous token works for 30 s, then reuse revokes the session |

Redis keys (prefix `dashboard:`): `session:{sid}`, `user:{id}:sessions`, `revoked:{sid}` (tombstone, TTL = refresh time left), `user:{id}:history`, `grace:{sid}:{hash}`, `login:fail:{email}`. Changes go out on `dashboard:auth.events` as `session.revoked` and `session.changed`.

## Endpoints

| REST | RPC | Needs |
|---|---|---|
| `POST /api/v1/auth/login` | Login | email + password; 5 failures lock the email for 15 min |
| `POST /api/v1/auth/refresh` | Refresh | refresh token |
| `POST /api/v1/auth/logout` | Logout | bearer or refresh token |
| `GET /api/v1/session` | GetSession | a session |
| `GET /api/v1/auth/sessions` | ListSessions | a session |
| `DELETE /api/v1/auth/sessions/{sid}` | RevokeSession | a session |
| `POST /api/v1/auth/sessions/revoke-others` | RevokeOtherSessions | a session |
| `PUT /api/v1/auth/password` | ChangePassword | current password; signs out other sessions |
| `POST /api/v1/auth/users` | CreateUser | `admin` (or bootstrap: no admin yet + loopback) |
| `PUT /api/v1/auth/users/{userId}/access` | SetUserAccess | `admin` (or bootstrap); updates every live session of that user |
| `GET /api/v1/admin/info` | | `admin` |
| `GET /api/v1/auth/microsoft/start` (edge) | StartMicrosoftLogin | redirect to Microsoft |
| `GET /api/v1/auth/microsoft/callback` (edge) | CompleteMicrosoftLogin | sets cookies, redirects back |
| `GET /api/v1/auth/identities` | ListIdentities | a session |
| `DELETE /api/v1/auth/identities/{id}` | DeleteIdentity | a session |
| `POST /api/v1/auth/passkeys/registration/begin` | BeginPasskeyRegistration | a session |
| `POST /api/v1/auth/passkeys/registration/finish` | FinishPasskeyRegistration | a session |
| `POST /api/v1/auth/passkeys/login/begin` | BeginPasskeyLogin | public |
| `POST /api/v1/auth/passkeys/login/finish` | FinishPasskeyLogin | public, sets cookies |
| `GET /api/v1/auth/passkeys` | ListPasskeys | a session |
| `PATCH /api/v1/auth/passkeys/{id}` | RenamePasskey | a session |
| `DELETE /api/v1/auth/passkeys/{id}` | DeletePasskey | a session |
| `GET /api/v1/auth/users?query&page&pageSize` | ListUsers | `admin` |
| `GET /api/v1/auth/users/{userId}` | GetUser | `admin` |
| `PUT /api/v1/auth/users/{userId}/disabled` | SetUserDisabled | `admin`; disabling signs them out |
| `GET /api/v1/auth/users/{userId}/sessions` | ListUserSessions | `admin` |
| `POST /api/v1/auth/users/{userId}/sessions/revoke` | RevokeUserSessions | `admin` |

Spec: `proto/openapi/auth.swagger.yaml`, also in the Postman workspace "baig.home dashboard" (`make api-docs`).

## Users

New users only come from the admin API. The first admin goes through the same API using a bootstrap window: while no user holds the `admin` role, `CreateUser` and `SetUserAccess` are allowed without an admin session, but only from loopback (edge forwards the client IP as `x-client-ip`). Each bootstrap call is logged at warn. As soon as one admin exists the window closes and both calls need `admin` again. The window only exists while `bootstrap` is `true` in `dashboard-auth.json` (default `false`); set it back to `false` after creating the first admin.

```sh
H='-H content-type:application/json -H X-Dashboard-Request:1'
curl $H -X POST localhost:8080/api/v1/auth/users -d '{"email":"you@example.com","name":"You","password":"a long password"}'
curl $H -X PUT localhost:8080/api/v1/auth/users/1/access -d '{"roles":["admin"],"features":["weather:read"]}'
```

`seeds/admin.sql.sample` and `make seed` remain only as a fallback.

## Microsoft sign in

Personal Microsoft accounts only (the consumers endpoint), OIDC code flow with PKCE. Edge sends the browser to Microsoft, the callback lands on edge, auth exchanges the code, checks the ID token (issuer, audience, nonce, signature) and links the Microsoft account to the dashboard user with the same email. There is no sign up: an address with no dashboard user gets 403. After the first link the account is matched by its Microsoft subject, so changing the Microsoft email keeps working. Linked accounts are listed and unlinked under `/api/v1/auth/identities`.

Azure portal, signed in with your personal account:

1. Microsoft Entra ID → App registrations → New registration.
2. Supported account types: **Personal Microsoft accounts only**.
3. Redirect URI: platform **Web**, `http://localhost:8080/api/v1/auth/microsoft/callback` (add `https://dashboard.baig.home…/api/v1/auth/microsoft/callback` later).
4. Copy the Application (client) ID into `microsoft.clientId`.
5. Certificates & secrets → New client secret → copy the value into `microsoft.clientSecret`. (A Mobile and desktop platform redirect works without a secret; then leave it empty.)
6. API permissions: `openid`, `email`, `profile` (Microsoft Graph, delegated) are the defaults.
7. Set `microsoft.enabled` to true and restart auth.

## Passkeys

`go-webauthn/webauthn`, discoverable credentials (resident keys). A signed-in user adds a passkey with registration begin → `navigator.credentials.create(options)` → registration finish. Sign in is login begin (returns `flowId` + options) → `navigator.credentials.get(options)` → login finish with the `flowId`, which sets the cookies like a password login. Challenges live in Redis for 5 minutes and are single use. Each user gets a random 32 byte WebAuthn user handle (`auth_webauthn_handles`). The RP ID is `localhost` in dev, so passkeys made now only work on localhost; real ones come once the dashboard has its domain.

## Config

`CONFIG_DIR` (default `../dashboard-env/var/secrets` with make, `/app/var/secrets` in Docker):

| File | Keys |
|---|---|
| `dashboard-services.json` (shared) | `auth.{http,grpc}`, `dbHandler.{http,grpc}`, `redis`, `serviceToken`, `keys.{auth,edge}` |
| `dashboard-auth.json` | `version`, `host`, `environment`, `privateKey`, `accessTtl`, `refreshTtl`, `refreshGrace`, `historySize`, `minPasswordLength`, `login`, `dbHandler.{host,instance,timeout}`, `jobs`, `httpApi`, `microsoft.{enabled,clientId,clientSecret,redirectUrl}`, `passkeys.{enabled,rpId,rpName,origins}` |
| `dashboard-auth-logger.json` | go-backend-logging |

## Commands

```sh
make setup        # configs + keys in dashboard-env (keeps existing)
make migrate      # apply migrations
make seed         # first admin from dashboard-auth-seed.sql
make run          # needs db-handler running
make test         # race detector
make proto        # after editing proto/
make api-docs     # regenerate, lint and upload the OpenAPI spec to Postman
make help         # everything else from go-backend-pipelines (lint, check, docker, ...)
```

Until the dashboard repos are published, modules resolve through `GoLangExperiments/go.work`, so `make docker` and CI only work after the push.

## License

MIT
