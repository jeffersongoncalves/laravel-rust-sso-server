![Laravel Rust SSO Server](banners/laravel-rust-sso-server.png)

# Laravel Rust SSO Server

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-sso-server?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-sso-server/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-sso-server/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-sso-server/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-sso-server?style=flat-square)](LICENSE.md)

SSO server (identity provider) for [Laravel for Rust](https://laravel.com/rust). It provides:

- OAuth2 authorization code with PKCE (S256).
- RS256 access tokens, signed with rotating keys published as JWKS.
- An HMAC-signed userinfo endpoint.
- Single logout webhooks to every client the user is signed in to.

Use it with [laravel-rust-sso-client](https://github.com/jeffersongoncalves/laravel-rust-sso-client) or the PHP [laravel-sso-client](https://github.com/jeffersongoncalves/laravel-sso-client).

Rust port of [jeffersongoncalves/laravel-sso-server](https://github.com/jeffersongoncalves/laravel-sso-server).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-sso-server = { git = "https://github.com/jeffersongoncalves/laravel-rust-sso-server" }
```

The crate enables `laravel-rust`'s `database` feature. Your app picks the driver.

Your app says what a client learns about a user by implementing `ServesSsoUsers`. Then register the provider with your user type, the one the session guard logs in:

```rust
use laravel_rust_sso_server::{Claims, ServesSsoUsers, SsoClient, SsoServerServiceProvider};

#[derive(Clone)]
struct Users;

impl ServesSsoUsers for Users {
    async fn claims(&self, user_id: &str, _client: &SsoClient) -> laravel::Result<Option<Claims>> {
        let Ok(id) = user_id.parse() else { return Ok(None) };
        Ok(User::find(id).await?.map(|user| {
            serde_json::json!({ "name": user.name, "email": user.email, "email_verified": user.email_verified_at.is_some() })
                .as_object().cloned().unwrap_or_default()
        }))
    }
}

Application::configure()
    .with_providers(|providers| {
        providers.add(SsoServerServiceProvider::<User, Users>::new(Users));
    })
```

Then create a signing key and register a client:

```bash
cargo run -- migrate
cargo run -- sso-server:keys                       # rotate later with the same command (keeps 2)
cargo run -- sso-server:client "Shop" https://shop.test/sso/callback --slo https://shop.test/sso/slo-webhook
# prints SSO_CLIENT_ID / SSO_CLIENT_SECRET for the client app
cargo run -- sso-server:prune --hours 24           # schedule it
```

## Routes

| Route | Group | |
|---|---|---|
| `GET /sso/authorize` | web + `Authenticate` | Guests log in first (your login page, then back here). Checks the client, its **exact** redirect URI and the S256 challenge, then redirects with `code` and `state` |
| `POST /sso/token` | none, 60/min | Form body. Authenticates the client and burns the code (any attempt uses it up). Checks client, redirect URI and PKCE, then returns `{access_token, token_type, expires_in}` |
| `GET /sso/userinfo` | none, 60/min | Bearer token. Fresh claims plus `sub`, signed with the client secret (`X-SSO-Timestamp`, `X-SSO-Signature`) |
| `GET /.well-known/jwks.json` | none, 60/min | Current and previous public keys |
| `GET /sso/logout` | web | Client-initiated logout (below) |

### How `/sso/logout` works

It is client-initiated.

- **`token_hint` check**: it must be a token this server issued to the calling client. Expired tokens are accepted.
- **Revocation**: the server revokes the user's tokens and calls the webhook of every other client the user is signed in to. The calling client is skipped.
- **Server session**: ended only when it belongs to that same user.
- **Redirect**: `post_logout_redirect_uri` must share the origin of the client's registered redirect URI.

An invalid request, client, redirect URI or token hint answers `400` and never redirects. Token errors are OAuth JSON (`invalid_request`, `invalid_client`, `invalid_grant`, `invalid_token`).

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SSO_SERVER_ISSUER` | `APP_URL` | `iss` of the tokens; clients must expect the same |
| `SSO_SERVER_PREFIX` | `sso` | Route prefix |
| `SSO_SERVER_KEYS_PATH` | `storage/sso-server` | Signing keys (PKCS#1 DER, `0600` on Unix); keep it out of the web root and back it up |

`SsoServerConfig` also holds the code TTL (60 s), token TTL (1 h), keys kept (2) and the webhook timeout (10 s).

## Logging out from your own app

When users log out of the server itself, call `laravel_rust_sso_server::logout_user(&user_id, None)` before `auth.logout()`. That revokes their tokens and notifies every client.

Webhooks are sent inline, one after another. A failure is logged and does not stop the logout.

## Notes

- **Client secrets**: stored with Laravel's `Encrypted` cast, because the server needs the plain secret to sign userinfo and webhooks.
- **Shared cache**: codes live in the cache. Use a shared store (database or Redis) when you run more than one process.
- **`rsa` crate**: used only to generate keys. Signing and verification use `ring`.

## Testing

```bash
cargo test
```

The tests use `refresh_database` with SQLite, which fails on Windows (sqlx can't rebuild drive-letter paths as URLs). Run them in CI or in Linux/WSL.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
