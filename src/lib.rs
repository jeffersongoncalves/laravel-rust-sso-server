//! SSO server (identity provider) for Laravel for Rust, the counterpart of
//! `laravel-rust-sso-client`: OAuth2 authorization code + PKCE, RS256 access tokens signed with
//! rotating keys published as JWKS, HMAC-signed userinfo, and single logout webhooks.

use std::future::Future;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::auth::{Auth, Authenticatable, Authenticate, Authenticated};
use laravel::axum::body::to_bytes;
use laravel::axum::http::Uri;
use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::{Inject, Registrar};
use laravel::crypt::Encrypted;
use laravel::foundation::ServiceProvider;
use laravel::http::client::PendingRequest;
use laravel::http::middleware::Throttle;
use laravel::http::{Redirect, Request, Response};
use laravel::model::{create, model};
use laravel::time::Timestamp;
use ring::rand::SystemRandom;
use ring::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// Claims about a user (`name`, `email`, `email_verified`...).
pub type Claims = Map<String, Value>;

pub const TIMESTAMP_HEADER: &str = "X-SSO-Timestamp";
pub const SIGNATURE_HEADER: &str = "X-SSO-Signature";

/// Package config, read from `SSO_SERVER_*` env vars.
#[derive(Debug, Clone)]
pub struct SsoServerConfig {
    /// `SSO_SERVER_ISSUER`, default `APP_URL`.
    pub issuer: String,
    /// `SSO_SERVER_PREFIX`, default `sso`.
    pub prefix: String,
    /// Authorization code lifetime.
    pub code_ttl: Duration,
    /// Access token lifetime.
    pub token_ttl: Duration,
    /// `SSO_SERVER_KEYS_PATH`, default `storage/sso-server`.
    pub keys_path: PathBuf,
    /// Signing keys kept (current + previous) after a rotation.
    pub keep: usize,
    /// Timeout of single logout webhook calls.
    pub slo_timeout: Duration,
}

impl Default for SsoServerConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            prefix: "sso".into(),
            code_ttl: Duration::from_secs(60),
            token_ttl: Duration::from_secs(3600),
            keys_path: PathBuf::from("storage/sso-server"),
            keep: 2,
            slo_timeout: Duration::from_secs(10),
        }
    }
}

fn config() -> SsoServerConfig {
    laravel::config::config()
        .section::<SsoServerConfig>()
        .clone()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// A registered client application.
#[model(table = "sso_clients")]
pub struct SsoClient {
    pub id: i64,
    pub name: String,
    pub client_id: String,
    #[serde(skip)]
    pub client_secret: Encrypted<String>,
    pub redirect_uri: String,
    pub slo_webhook_url: Option<String>,
    pub is_active: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl SsoClient {
    /// An active client by its public `client_id`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn find_active(client_id: &str) -> laravel::Result<Option<Self>> {
        Self::query()
            .filter(Self::client_id.eq(client_id) & Self::is_active.eq(true))
            .first()
            .await
    }

    /// Constant-time secret check.
    #[must_use]
    pub fn secret_matches(&self, secret: &str) -> bool {
        same(&self.client_secret, secret)
    }
}

/// An access token issued to a client for a user; deleting it revokes the token.
#[model(table = "sso_active_sessions")]
pub struct SsoActiveSession {
    pub id: i64,
    pub client_id: i64,
    pub user_id: String,
    pub session_token_hash: String,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Looks up users for tokens and userinfo. Implemented by the app.
pub trait ServesSsoUsers: Clone + Send + Sync + 'static {
    /// The claims a client gets about this user (`name`, `email`, `email_verified`...), or `None`
    /// when the user no longer exists. `sub` is added by the server.
    fn claims(
        &self,
        user_id: &str,
        client: &SsoClient,
    ) -> impl Future<Output = laravel::Result<Option<Claims>>> + Send;
}

/// `X-SSO-Timestamp` and `X-SSO-Signature` (hex HMAC-SHA256 of `timestamp.body`) headers.
#[must_use]
pub fn signature_headers(body: &str, secret: &str) -> [(&'static str, String); 2] {
    let timestamp = now().to_string();
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(format!("{timestamp}.{body}").as_bytes());
    [
        (TIMESTAMP_HEADER, timestamp),
        (SIGNATURE_HEADER, hex::encode(mac.finalize().into_bytes())),
    ]
}

// ---- Keys -------------------------------------------------------------------------------------

/// Generate a new RSA-2048 signing key (it becomes current) and prune keys beyond `keep`.
/// Returns its `kid`.
///
/// # Errors
///
/// Fails when the key can't be generated or written.
pub fn generate_key_pair(keep: Option<usize>) -> laravel::Result<String> {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    let config = config();
    std::fs::create_dir_all(&config.keys_path)?;
    let key = rsa::PrivateKey::new(&mut rand::rng(), 2048)
        .map_err(|error| laravel::Error::msg(format!("Unable to generate an RSA key: {error}")))?;
    let der = key
        .to_pkcs1_der()
        .map_err(|error| laravel::Error::msg(format!("Unable to encode the RSA key: {error}")))?;
    let stamp = Timestamp::now().strftime("%Y%m%d%H%M%S%6f").to_string();
    let kid = format!("{stamp}-{}", laravel::str::random(6).to_lowercase());
    let path = config.keys_path.join(format!("{kid}.der"));
    std::fs::write(&path, der.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    let kids = kids()?;
    let keep = keep.unwrap_or(config.keep).max(1);
    for old in kids.iter().take(kids.len().saturating_sub(keep)) {
        std::fs::remove_file(config.keys_path.join(format!("{old}.der")))?;
    }
    Ok(kid)
}

/// Key ids, oldest first (the last one signs).
fn kids() -> laravel::Result<Vec<String>> {
    let path = config().keys_path;
    let Ok(entries) = std::fs::read_dir(&path) else {
        return Ok(Vec::new());
    };
    let mut kids: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()?
                .strip_suffix(".der")
                .map(str::to_owned)
        })
        .collect();
    kids.sort();
    Ok(kids)
}

fn load(kid: &str) -> laravel::Result<RsaKeyPair> {
    let der = std::fs::read(config().keys_path.join(format!("{kid}.der")))?;
    RsaKeyPair::from_der(&der)
        .map_err(|error| laravel::Error::msg(format!("Invalid SSO key {kid}: {error}")))
}

/// The public keys as a JWKS document.
///
/// # Errors
///
/// Fails when a key file can't be read.
pub fn jwks() -> laravel::Result<Value> {
    let mut keys = Vec::new();
    for kid in kids()? {
        let components: ring::rsa::PublicKeyComponents<Vec<u8>> = load(&kid)?.public_key().into();
        keys.push(json!({
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "n": URL_SAFE_NO_PAD.encode(&components.n),
            "e": URL_SAFE_NO_PAD.encode(&components.e),
        }));
    }
    Ok(json!({ "keys": keys }))
}

fn encode_jwt(claims: &Claims) -> laravel::Result<String> {
    let kid = kids()?.pop().ok_or_else(|| {
        laravel::Error::msg("No SSO signing key found. Run `cargo run -- sso-server:keys`.")
    })?;
    let pair = load(&kid)?;
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(json!({ "alg": "RS256", "typ": "JWT", "kid": kid }).to_string()),
        URL_SAFE_NO_PAD.encode(Value::Object(claims.clone()).to_string())
    );
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .map_err(|_| laravel::Error::msg("Unable to sign the SSO token."))?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// Claims of a token this server signed (signature and issuer checked; expiry is not).
#[must_use]
pub fn verified_claims(token: &str) -> Option<Claims> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let head: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    if head["alg"] != "RS256" {
        return None;
    }
    let kid = head["kid"].as_str()?;
    if !kids().ok()?.iter().any(|known| known == kid) {
        return None;
    }
    let pair = load(kid).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        pair.public_key().as_ref(),
    )
    .verify(format!("{header}.{payload}").as_bytes(), &signature)
    .ok()?;
    let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    (claims.get("iss").and_then(Value::as_str) == Some(config().issuer.as_str())).then_some(claims)
}

// ---- Codes and tokens -------------------------------------------------------------------------

fn code_key(code: &str) -> String {
    format!("sso-server:code:{}", sha256_hex(code))
}

/// Issue a one-time authorization code for this client, user and PKCE challenge.
///
/// # Errors
///
/// Fails when the cache fails.
pub async fn issue_code(
    client: &SsoClient,
    user_id: &str,
    challenge: &str,
    redirect_uri: &str,
) -> laravel::Result<String> {
    let code = laravel::str::random(64);
    let payload = json!({
        "client_id": client.id, "user_id": user_id,
        "code_challenge": challenge, "redirect_uri": redirect_uri,
    });
    laravel::cache::put(&code_key(&code), payload, config().code_ttl).await?;
    Ok(code)
}

/// Use up a code (any attempt burns it) and return its payload.
///
/// # Errors
///
/// Fails when the cache fails.
pub async fn consume_code(code: &str) -> laravel::Result<Option<Value>> {
    let key = code_key(code);
    if !laravel::cache::add(&format!("{key}:used"), true, config().code_ttl).await? {
        return Ok(None);
    }
    laravel::cache::pull(&key).await
}

/// `base64url(sha256(verifier)) == challenge`, in constant time.
#[must_use]
pub fn verify_pkce(verifier: &str, challenge: &str) -> bool {
    same(
        &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        challenge,
    )
}

/// Sign an access token for the user and record it as an active session.
///
/// # Errors
///
/// Fails without a signing key or when the insert fails.
pub async fn issue_access_token(
    client: &SsoClient,
    user_id: &str,
    mut claims: Claims,
) -> laravel::Result<Value> {
    let config = config();
    let now = now();
    let exp = now + config.token_ttl.as_secs();
    for (name, value) in [
        ("iss", json!(config.issuer)),
        ("sub", json!(user_id)),
        ("aud", json!(client.client_id)),
        ("iat", json!(now)),
        ("nbf", json!(now)),
        ("exp", json!(exp)),
        ("jti", json!(laravel::str::uuid().to_string())),
    ] {
        claims.insert(name.into(), value);
    }
    let token = encode_jwt(&claims)?;
    create!(SsoActiveSession {
        client_id: client.id,
        user_id,
        session_token_hash: sha256_hex(&token),
        expires_at: Timestamp::from_second(i64::try_from(exp).unwrap_or(i64::MAX))?,
    })
    .await?;
    Ok(
        json!({ "access_token": token, "token_type": "Bearer", "expires_in": config.token_ttl.as_secs() }),
    )
}

/// Claims of a valid token: signed here, not expired and not revoked.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn validate_access_token(token: &str) -> laravel::Result<Option<Claims>> {
    let Some(claims) = verified_claims(token) else {
        return Ok(None);
    };
    if claims
        .get("exp")
        .and_then(Value::as_u64)
        .is_none_or(|exp| exp < now())
    {
        return Ok(None);
    }
    let alive = SsoActiveSession::query()
        .filter(
            SsoActiveSession::session_token_hash.eq(sha256_hex(token))
                & SsoActiveSession::expires_at.gt(Timestamp::now()),
        )
        .exists()
        .await?;
    Ok(alive.then_some(claims))
}

/// Revoke every token of the user and call the single logout webhook of each other client the
/// user is signed in to (not `initiator`, which started the logout).
///
/// # Errors
///
/// Fails when a query fails. Webhook failures are logged, not returned.
pub async fn logout_user(user_id: &str, initiator: Option<&SsoClient>) -> laravel::Result<()> {
    let sessions = SsoActiveSession::query()
        .filter(SsoActiveSession::user_id.eq(user_id))
        .get()
        .await?;
    if sessions.is_empty() {
        return Ok(());
    }
    let mut client_ids: Vec<i64> = sessions.iter().map(|session| session.client_id).collect();
    client_ids.sort_unstable();
    client_ids.dedup();
    for session in sessions {
        session.delete().await?;
    }
    let clients = SsoClient::query()
        .filter(SsoClient::id.is_in(client_ids))
        .get()
        .await?;
    let timeout = config().slo_timeout;
    // ponytail: webhooks run inline, one after another; queue them when clients are many or slow.
    for client in clients {
        let Some(url) = client.slo_webhook_url.clone().filter(|url| !url.is_empty()) else {
            continue;
        };
        if !client.is_active || initiator.is_some_and(|initiator| initiator.id == client.id) {
            continue;
        }
        let body = json!({
            "event": "logout", "sub": user_id, "aud": client.client_id,
            "iat": now(), "jti": laravel::str::uuid().to_string(),
        })
        .to_string();
        let mut request = PendingRequest::new().timeout(timeout);
        for (name, value) in signature_headers(&body, &client.client_secret) {
            request = request.header(name, value);
        }
        let failure = match request
            .post(&url)
            .body(body, "application/json")
            .send()
            .await
        {
            Ok(response) if response.failed() => {
                Some(format!("HTTP {}", response.status().as_u16()))
            }
            Ok(_) => None,
            Err(error) => Some(error.to_string()),
        };
        if let Some(failure) = failure {
            tracing::warn!(client = %client.client_id, "SSO single logout webhook failed: {failure}");
        }
    }
    Ok(())
}

// ---- Handlers ---------------------------------------------------------------------------------

fn query_map(request: &Request) -> Map<String, Value> {
    serde_urlencoded::from_str(request.uri().query().unwrap_or_default()).unwrap_or_default()
}

fn text<'a>(params: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn bad_request(message: &str) -> laravel::Error {
    laravel::abort_with(400, message)
}

fn with_query(url: &str, pairs: &[(&str, &str)]) -> String {
    let separator = if url.contains('?') { '&' } else { '?' };
    format!(
        "{url}{separator}{}",
        serde_urlencoded::to_string(pairs).unwrap_or_default()
    )
}

/// `GET /<prefix>/authorize` (behind `Authenticate`): check the client, its exact redirect URI and
/// the PKCE challenge, then send the browser back with a one-time code.
///
/// # Errors
///
/// `400` on an invalid request, client or redirect URI (never redirects to an unverified URI).
pub async fn authorize<U: Authenticatable>(
    user: Authenticated<U>,
    request: Request,
) -> laravel::Result<Redirect> {
    let params = query_map(&request);
    if text(&params, "response_type").is_some_and(|kind| kind != "code") {
        return Err(bad_request("invalid_request: response_type must be code."));
    }
    let (Some(client_id), Some(redirect_uri), Some(state), Some(challenge)) = (
        text(&params, "client_id"),
        text(&params, "redirect_uri"),
        text(&params, "state"),
        text(&params, "code_challenge"),
    ) else {
        return Err(bad_request("invalid_request: missing parameter."));
    };
    if !(16..=255).contains(&state.len()) {
        return Err(bad_request(
            "invalid_request: state must be 16 to 255 characters.",
        ));
    }
    if challenge.len() != 43
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(bad_request(
            "invalid_request: code_challenge must be base64url(sha256(verifier)).",
        ));
    }
    if text(&params, "code_challenge_method") != Some("S256") {
        return Err(bad_request(
            "invalid_request: code_challenge_method must be S256.",
        ));
    }
    let Some(client) = SsoClient::find_active(client_id).await? else {
        return Err(bad_request("invalid_client"));
    };
    if !same(&client.redirect_uri, redirect_uri) {
        return Err(bad_request("invalid_redirect_uri"));
    }
    let user_id = id_string(&user.auth_id());
    let code = issue_code(&client, &user_id, challenge, redirect_uri).await?;
    Ok(Redirect::to(with_query(
        &client.redirect_uri,
        &[("code", &code), ("state", state)],
    )))
}

fn id_string(id: &impl serde::Serialize) -> String {
    match serde_json::to_value(id) {
        Ok(Value::String(id)) => id,
        Ok(other) => other.to_string(),
        Err(_) => String::new(),
    }
}

fn oauth_error(status: u16, error: &str, description: &str) -> Response {
    let body = json!({ "error": error, "error_description": description }).to_string();
    let mut response = Response::new(body).with_headers([("content-type", "application/json")]);
    *response.status_mut() = laravel::axum::http::StatusCode::from_u16(status).unwrap_or_default();
    response
}

/// `POST /<prefix>/token` (form): authenticate the client, burn the code, check client,
/// redirect URI and PKCE, then issue an RS256 access token.
///
/// # Errors
///
/// Fails when the database or cache fails; OAuth errors are JSON responses.
pub async fn token<S: ServesSsoUsers>(
    users: Inject<S>,
    request: Request,
) -> laravel::Result<Response> {
    let body = to_bytes(request.into_http().into_body(), 16 * 1024)
        .await
        .map_err(|_| laravel::abort(413))?;
    let form: Map<String, Value> = serde_urlencoded::from_bytes(&body).unwrap_or_default();
    let (
        Some("authorization_code"),
        Some(client_id),
        Some(secret),
        Some(code),
        Some(redirect_uri),
        Some(verifier),
    ) = (
        text(&form, "grant_type"),
        text(&form, "client_id"),
        text(&form, "client_secret"),
        text(&form, "code"),
        text(&form, "redirect_uri"),
        text(&form, "code_verifier"),
    )
    else {
        return Ok(oauth_error(
            400,
            "invalid_request",
            "Missing or invalid parameter.",
        ));
    };
    if !(43..=128).contains(&verifier.len()) {
        return Ok(oauth_error(
            400,
            "invalid_request",
            "code_verifier must be 43 to 128 characters.",
        ));
    }

    // Burn the code first: any exchange attempt, valid or not, uses it up.
    let payload = consume_code(code).await?;
    let client = match SsoClient::find_active(client_id).await? {
        Some(client) if client.secret_matches(secret) => client,
        _ => {
            return Ok(oauth_error(
                401,
                "invalid_client",
                "Client authentication failed.",
            ));
        }
    };
    let valid = payload.as_ref().is_some_and(|payload| {
        payload["client_id"].as_i64() == Some(client.id)
            && same(
                payload["redirect_uri"].as_str().unwrap_or_default(),
                redirect_uri,
            )
            && verify_pkce(
                verifier,
                payload["code_challenge"].as_str().unwrap_or_default(),
            )
    });
    let Some(payload) = payload.filter(|_| valid) else {
        return Ok(oauth_error(
            400,
            "invalid_grant",
            "The authorization code is invalid, expired or already used.",
        ));
    };
    let user_id = payload["user_id"].as_str().unwrap_or_default();
    let Some(claims) = users.claims(user_id, &client).await? else {
        return Ok(oauth_error(
            400,
            "invalid_grant",
            "The user no longer exists.",
        ));
    };
    let issued = issue_access_token(&client, user_id, claims).await?;
    Ok(Response::new(issued.to_string()).with_headers([
        ("content-type", "application/json"),
        ("cache-control", "no-store"),
        ("pragma", "no-cache"),
    ]))
}

/// `GET /<prefix>/userinfo` (Bearer): fresh claims, signed with the client secret.
///
/// # Errors
///
/// Fails when the database fails; an invalid token is a `401` response.
pub async fn userinfo<S: ServesSsoUsers>(
    users: Inject<S>,
    request: Request,
) -> laravel::Result<Response> {
    let token = request.bearer_token().unwrap_or_default().to_owned();
    let claims = validate_access_token(&token).await?;
    let client = match claims
        .as_ref()
        .and_then(|c| c.get("aud"))
        .and_then(Value::as_str)
    {
        Some(aud) => SsoClient::find_active(aud).await?,
        None => None,
    };
    let sub = claims
        .as_ref()
        .and_then(|c| c.get("sub"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let found = match &client {
        Some(client) => users.claims(sub, client).await?,
        None => None,
    };
    let (Some(client), Some(mut found)) = (client, found) else {
        let mut response = oauth_error(401, "invalid_token", "The access token is invalid.");
        response = response.with_headers([("www-authenticate", "Bearer error=\"invalid_token\"")]);
        return Ok(response);
    };
    found.insert("sub".into(), json!(sub));
    let body = Value::Object(found).to_string();
    let [(timestamp_name, timestamp), (signature_name, signature)] =
        signature_headers(&body, &client.client_secret);
    Ok(Response::new(body).with_headers([
        ("content-type", "application/json".to_owned()),
        ("cache-control", "no-store".to_owned()),
        (timestamp_name, timestamp),
        (signature_name, signature),
    ]))
}

/// `GET /.well-known/jwks.json`.
///
/// # Errors
///
/// Fails when a key file can't be read.
pub async fn jwks_endpoint() -> laravel::Result<Response> {
    Ok(Response::new(jwks()?.to_string()).with_headers([
        ("content-type", "application/json"),
        ("cache-control", "public, max-age=300"),
    ]))
}

fn origin(url: &str) -> Option<(String, String, Option<u16>)> {
    let uri: Uri = url.parse().ok()?;
    Some((
        uri.scheme_str()?.to_lowercase(),
        uri.host()?.to_lowercase(),
        uri.port_u16(),
    ))
}

/// `GET /<prefix>/logout`: client-initiated logout. `token_hint` must be a token this server
/// issued to that client (expired is fine); the user's tokens are revoked, the other clients get
/// a webhook, and the server session is ended when it belongs to the same user.
///
/// # Errors
///
/// `400` on an invalid request, token hint or redirect.
pub async fn logout<U: Authenticatable>(
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Redirect> {
    let params = query_map(&request);
    let (Some(client_id), Some(hint)) = (text(&params, "client_id"), text(&params, "token_hint"))
    else {
        return Err(bad_request("invalid_request: missing parameter."));
    };
    let client = SsoClient::find_active(client_id).await?;
    let claims = client.as_ref().and_then(|_| verified_claims(hint));
    let (Some(client), Some(claims)) = (client, claims) else {
        return Err(bad_request("invalid_token_hint"));
    };
    if claims.get("aud").and_then(Value::as_str) != Some(client.client_id.as_str()) {
        return Err(bad_request("invalid_token_hint"));
    }
    let redirect = text(&params, "post_logout_redirect_uri");
    if let Some(redirect) = redirect
        && (origin(redirect).is_none() || origin(redirect) != origin(&client.redirect_uri))
    {
        return Err(bad_request("invalid_post_logout_redirect_uri"));
    }
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    logout_user(&sub, Some(&client)).await?;

    // Never log out a different person who shares this browser.
    if let Some(current) = auth.id().await?
        && id_string(&current) == sub
    {
        auth.logout().await?;
    }
    Ok(Redirect::to(match redirect {
        None => "/".to_owned(),
        Some(redirect) => match text(&params, "state") {
            Some(state) => with_query(redirect, &[("state", state)]),
            None => redirect.to_owned(),
        },
    }))
}

// ---- Commands ---------------------------------------------------------------------------------

/// `sso-server:client <name> <redirect_uri> [--slo <url>]`.
#[derive(clap::Parser)]
#[command(
    name = "sso-server:client",
    about = "Register an SSO client application"
)]
pub struct CreateClientCommand {
    name: String,
    redirect_uri: String,
    /// Single logout webhook URL of the client (`https://app.test/sso/slo-webhook`).
    #[arg(long)]
    slo: Option<String>,
}

#[laravel::console::command]
impl CreateClientCommand {
    async fn handle(self) -> laravel::Result<()> {
        let client = create_client(&self.name, &self.redirect_uri, self.slo.as_deref()).await?;
        println!("SSO client created. Store the secret on the client app (SSO_CLIENT_SECRET).");
        println!("SSO_CLIENT_ID={}", client.client_id);
        println!("SSO_CLIENT_SECRET={}", *client.client_secret);
        Ok(())
    }
}

/// Register a client with a random id and a 64-character secret.
///
/// # Errors
///
/// `422` for a URL that isn't http(s), or when the insert fails.
pub async fn create_client(
    name: &str,
    redirect_uri: &str,
    slo: Option<&str>,
) -> laravel::Result<SsoClient> {
    for url in std::iter::once(redirect_uri).chain(slo) {
        if origin(url).is_none_or(|(scheme, _, _)| scheme != "http" && scheme != "https") {
            return Err(laravel::abort_with(422, format!("Invalid URL: {url}")));
        }
    }
    create!(SsoClient {
        name,
        client_id: laravel::str::uuid().to_string(),
        client_secret: laravel::str::random(64),
        redirect_uri,
        slo_webhook_url: slo.map(str::to_owned),
        is_active: true,
    })
    .await
}

/// `sso-server:keys [--keep N]`: rotate the signing key.
#[derive(clap::Parser)]
#[command(
    name = "sso-server:keys",
    about = "Generate a new SSO signing key (older keys stay in the JWKS until pruned)"
)]
pub struct GenerateKeysCommand {
    #[arg(long)]
    keep: Option<usize>,
}

#[laravel::console::command]
impl GenerateKeysCommand {
    async fn handle(self) -> laravel::Result<()> {
        let kid = generate_key_pair(self.keep)?;
        println!("New signing key: {kid}. Older keys stay in the JWKS until pruned.");
        Ok(())
    }
}

/// `sso-server:prune [--hours 24]`: delete sessions expired longer ago than that.
#[derive(clap::Parser)]
#[command(
    name = "sso-server:prune",
    about = "Delete expired SSO active sessions"
)]
pub struct PruneCommand {
    #[arg(long, default_value_t = 24)]
    hours: u64,
}

#[laravel::console::command]
impl PruneCommand {
    async fn handle(self) -> laravel::Result<()> {
        let cutoff = Timestamp::now() - Duration::from_secs(self.hours * 3600);
        let expired = SsoActiveSession::query()
            .filter(SsoActiveSession::expires_at.lt(cutoff))
            .get()
            .await?;
        let count = expired.len();
        for session in expired {
            session.delete().await?;
        }
        println!("Pruned {count} expired SSO session(s).");
        Ok(())
    }
}

// ---- Provider ---------------------------------------------------------------------------------

/// Registers the migration, commands and routes: `GET /sso/authorize` and `GET /sso/logout`
/// (web group), `POST /sso/token`, `GET /sso/userinfo` and `GET /.well-known/jwks.json` (no group,
/// 60 requests per minute).
pub struct SsoServerServiceProvider<U, S> {
    users: S,
    user: PhantomData<fn() -> U>,
}

impl<U, S> SsoServerServiceProvider<U, S> {
    #[must_use]
    pub const fn new(users: S) -> Self {
        Self {
            users,
            user: PhantomData,
        }
    }
}

impl<U: Authenticatable, S: ServesSsoUsers> ServiceProvider for SsoServerServiceProvider<U, S> {
    fn config(&self, config: &mut Config, env: &Env) {
        let defaults = SsoServerConfig::default();
        let issuer = env
            .get::<String>("SSO_SERVER_ISSUER")
            .filter(|issuer| !issuer.is_empty())
            .unwrap_or_else(|| config.app.url.clone());
        config.set(SsoServerConfig {
            issuer: issuer.trim_end_matches('/').to_owned(),
            prefix: env
                .get("SSO_SERVER_PREFIX")
                .unwrap_or(defaults.prefix.clone()),
            keys_path: env
                .get::<String>("SSO_SERVER_KEYS_PATH")
                .map_or(defaults.keys_path.clone(), PathBuf::from),
            ..defaults
        });
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.users.clone());
        app.migrations().add(migrations());
        app.commands().add::<CreateClientCommand>();
        app.commands().add::<GenerateKeysCommand>();
        app.commands().add::<PruneCommand>();

        let prefix = app
            .config()
            .section::<SsoServerConfig>()
            .prefix
            .trim_matches('/')
            .to_owned();
        let web = prefix.clone();
        app.routing().web(move |route| {
            route
                .get(&format!("/{web}/authorize"), authorize::<U>)
                .middleware(Authenticate);
            route.get(&format!("/{web}/logout"), logout::<U>);
        });
        app.routing().routes(move |route| {
            route
                .post(&format!("/{prefix}/token"), token::<S>)
                .middleware(Throttle::per_minute(60));
            route
                .get(&format!("/{prefix}/userinfo"), userinfo::<S>)
                .middleware(Throttle::per_minute(60));
            route
                .get("/.well-known/jwks.json", jwks_endpoint)
                .middleware(Throttle::per_minute(60));
        });
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
