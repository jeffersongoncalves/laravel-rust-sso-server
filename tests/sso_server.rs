use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::auth::{Authenticatable, RememberToken};
use laravel::config::Env;
use laravel::http::client;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel_rust_sso_server::{
    Claims, ServesSsoUsers, SsoActiveSession, SsoClient, SsoServerServiceProvider, create_client,
    generate_key_pair, jwks, verified_claims,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: Option<laravel::hash::PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

#[derive(Clone)]
struct Users;

impl ServesSsoUsers for Users {
    async fn claims(&self, user_id: &str, _client: &SsoClient) -> laravel::Result<Option<Claims>> {
        let Ok(id) = user_id.parse::<i64>() else {
            return Ok(None);
        };
        Ok(User::find(id).await?.map(|user| {
            let Value::Object(claims) =
                json!({ "name": user.name, "email": user.email, "email_verified": true })
            else {
                unreachable!()
            };
            claims
        }))
    }
}

fn app() -> Application {
    let keys = std::env::temp_dir().join(format!("sso-server-keys-{}", laravel::str::random(12)));
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing".to_owned()),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ),
            ("APP_URL", "https://id.test".to_owned()),
            ("SESSION_DRIVER", "memory".to_owned()),
            ("CACHE_STORE", "memory".to_owned()),
            ("DB_CONNECTION", "primary".to_owned()),
            ("DATABASE_URL", "sqlite::memory:".to_owned()),
            ("SSO_SERVER_KEYS_PATH", keys.display().to_string()),
        ]))
        .with_providers(|providers| {
            providers.add(SsoServerServiceProvider::<User, Users>::new(Users));
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .refresh_database()
        .create()
}

async fn seed(app: &Application) -> (User, SsoClient, SsoClient) {
    app.scope(async || {
        laravel::db::default_connection()?
            .schema()
            .create("users", |table| {
                table.id();
                table.string("name");
                table.string("email");
                table.string("password").nullable();
                table.remember_token();
            })
            .await?;
        generate_key_pair(None)?;
        let user = create!(User {
            name: "Taylor",
            email: "taylor@laravel.com"
        })
        .await?;
        let shop = create_client(
            "Shop",
            "https://shop.test/sso/callback",
            Some("https://shop.test/sso/slo-webhook"),
        )
        .await?;
        let blog = create_client(
            "Blog",
            "https://blog.test/sso/callback",
            Some("https://blog.test/sso/slo-webhook"),
        )
        .await?;
        Ok::<_, laravel::Error>((user, shop, blog))
    })
    .await
    .unwrap()
}

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-and-some-more-bytes";

fn challenge() -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
}

fn authorize_url(client: &SsoClient, redirect_uri: &str) -> String {
    format!(
        "/sso/authorize?{}",
        serde_urlencoded::to_string([
            ("response_type", "code"),
            ("client_id", client.client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("state", "state-0123456789abcdef"),
            ("code_challenge", challenge().as_str()),
            ("code_challenge_method", "S256"),
        ])
        .unwrap()
    )
}

fn token_form<'a>(client: &'a SsoClient, code: &'a str) -> Vec<(&'static str, &'a str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("client_id", &client.client_id),
        ("client_secret", &client.client_secret),
        ("code", code),
        ("redirect_uri", &client.redirect_uri),
        ("code_verifier", VERIFIER),
    ]
}

async fn login(app: &Application, user: &User, client: &SsoClient) -> String {
    let response = app
        .get(authorize_url(client, &client.redirect_uri))
        .acting_as(user)
        .await;
    response
        .assert_status(302)
        .assert_header_contains("location", &format!("{}?code=", client.redirect_uri));
    let location = response.header("location").unwrap().to_owned();
    assert!(
        location.ends_with("&state=state-0123456789abcdef"),
        "{location}"
    );
    let code = location
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_owned();

    let token = app.post("/sso/token").form(token_form(client, &code)).await;
    token.assert_ok().assert_header("cache-control", "no-store");
    let body: Value = serde_json::from_str(&token.text()).unwrap();
    assert_eq!(body["token_type"], "Bearer");

    // The code is single use.
    app.post("/sso/token")
        .form(token_form(client, &code))
        .await
        .assert_status(400)
        .assert_see("invalid_grant");
    body["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn keys_rotate_and_are_published() {
    let app = app();
    app.scope(async || {
        generate_key_pair(None)?;
        generate_key_pair(None)?;
        assert_eq!(jwks()?["keys"].as_array().unwrap().len(), 2);
        generate_key_pair(Some(2))?;
        let keys = jwks()?;
        assert_eq!(keys["keys"].as_array().unwrap().len(), 2, "pruned to keep");
        assert_eq!(keys["keys"][0]["alg"], "RS256");
        assert_eq!(keys["keys"][0]["e"], "AQAB");
        Ok::<_, laravel::Error>(())
    })
    .await
    .unwrap();
    app.get("/.well-known/jwks.json")
        .await
        .assert_ok()
        .assert_see("\"kty\":\"RSA\"");
}

#[tokio::test]
async fn authorization_code_flow_with_pkce() {
    let app = app();
    let (user, shop, _) = seed(&app).await;
    let token = login(&app, &user, &shop).await;

    let claims = app
        .scope(async || verified_claims(&token))
        .await
        .expect("signed by the server");
    assert_eq!(claims["iss"], "https://id.test");
    assert_eq!(claims["aud"], shop.client_id);
    assert_eq!(claims["sub"], user.id.to_string());
    assert_eq!(claims["email"], "taylor@laravel.com");

    let info = app.get("/sso/userinfo").token(&token).await;
    info.assert_ok();
    let body = info.text();
    let timestamp = info.header("x-sso-timestamp").unwrap().to_owned();
    let mut mac = Hmac::<Sha256>::new_from_slice(shop.client_secret.as_bytes()).unwrap();
    mac.update(format!("{timestamp}.{body}").as_bytes());
    assert_eq!(
        info.header("x-sso-signature").unwrap(),
        hex::encode(mac.finalize().into_bytes())
    );
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["sub"],
        user.id.to_string()
    );

    app.get("/sso/userinfo")
        .token("not-a-token")
        .await
        .assert_status(401);
}

#[tokio::test]
async fn bad_requests_are_refused_without_redirecting() {
    let app = app();
    let (user, shop, _) = seed(&app).await;
    app.get(authorize_url(&shop, "https://evil.test/callback"))
        .acting_as(&user)
        .await
        .assert_status(400);

    let response = app
        .get(authorize_url(&shop, &shop.redirect_uri))
        .acting_as(&user)
        .await;
    let code = response
        .header("location")
        .unwrap()
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_owned();
    let mut form = token_form(&shop, &code);
    form[5] = (
        "code_verifier",
        "wrong-verifier-wrong-verifier-wrong-verifier-wrong",
    );
    app.post("/sso/token")
        .form(form)
        .await
        .assert_status(400)
        .assert_see("invalid_grant");

    let mut form = token_form(&shop, &code);
    form[2] = ("client_secret", "nope");
    app.post("/sso/token")
        .form(form)
        .await
        .assert_status(401)
        .assert_see("invalid_client");
}

#[tokio::test]
async fn logout_revokes_tokens_and_notifies_the_other_clients() {
    let app = app();
    let (user, shop, blog) = seed(&app).await;
    let http = app.scope(async || client::fake()).await;
    let shop_token = login(&app, &user, &shop).await;
    let _blog_token = login(&app, &user, &blog).await;

    let url = format!(
        "/sso/logout?{}",
        serde_urlencoded::to_string([
            ("client_id", shop.client_id.as_str()),
            ("token_hint", shop_token.as_str()),
            ("post_logout_redirect_uri", "https://shop.test/bye"),
            ("state", "s"),
        ])
        .unwrap()
    );
    app.get(&url)
        .acting_as(&user)
        .await
        .assert_redirect_to("https://shop.test/bye?state=s");

    let sent = http.sent();
    assert_eq!(sent.len(), 1, "only the other client is notified");
    assert_eq!(sent[0].url(), "https://blog.test/sso/slo-webhook");
    let body: Value = sent[0].json().unwrap();
    assert_eq!(body["event"], "logout");
    assert_eq!(body["aud"], blog.client_id);
    assert!(sent[0].header("x-sso-signature").is_some());

    assert_eq!(
        app.scope(async || SsoActiveSession::query().count().await)
            .await
            .unwrap(),
        0
    );
    app.get("/sso/userinfo")
        .token(&shop_token)
        .await
        .assert_status(401);

    let evil = url.replace("shop.test%2Fbye", "evil.test%2Fbye");
    app.get(&evil).acting_as(&user).await.assert_status(400);
}
