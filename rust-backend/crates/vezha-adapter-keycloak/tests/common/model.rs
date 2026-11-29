//! TEST ONLY: a model of the parts of a Keycloak realm the adapter talks to, served over real HTTP by the hand-written server: the
//! token endpoints (client credentials, the admin-cli password grant, a user's password / refresh / authorization-code grants),
//! userinfo, the key set, and the admin REST calls the adapter makes. It lets the contract suites run on the ADAPTER in the plain
//! tier; the same suites run against a REAL Keycloak in `real_keycloak.rs`, which is what checks the model's answers (every status
//! here is one the real server was seen to give, or is marked `UNCHECKED` and checked there).

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};

use super::server::{Reply, Request, Server};
use super::{
    ADMIN_PASSWORD, ADMIN_USER, CLIENT_ID, PRIMARY, PRIMARY_KID, REALM, SERVICE_ID, SERVICE_SECRET,
    TestKey, jwks, mint, now,
};

#[derive(Clone)]
pub struct User {
    pub email: String,
    pub password: String,
    pub first: String,
    pub last: String,
    pub enabled: bool,
    pub email_verified: bool,
    pub roles: BTreeSet<String>,
}

#[derive(Default)]
pub struct State {
    next: u64,
    pub users: BTreeMap<String, User>,
    admin_tokens: BTreeSet<String>,
    codes: HashMap<String, String>,
    /// `expires_in` of the access tokens (seconds).
    pub access_lifespan: u64,
    /// `expires_in` of the admin tokens.
    pub admin_lifespan: u64,
    /// The keys the certs endpoint publishes, and the one that signs.
    pub published: Vec<(String, &'static TestKey)>,
    pub signing: Option<(String, &'static TestKey)>,
    /// How many times each endpoint was asked.
    pub hits: HashMap<String, u64>,
    /// Admin tokens issued so far are valid until this many seconds after issue (0: for ever); the model stores the deadline.
    admin_deadline: HashMap<String, u64>,
}

impl State {
    fn mint_id(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}{:012}", self.next)
    }
}

pub struct Model {
    pub server: Server,
    pub state: Arc<Mutex<State>>,
    pub issuer: String,
}

impl Model {
    pub async fn start() -> Model {
        let state = Arc::new(Mutex::new(State {
            access_lifespan: 300,
            admin_lifespan: 60,
            published: vec![(PRIMARY_KID.to_string(), &PRIMARY)],
            signing: Some((PRIMARY_KID.to_string(), &PRIMARY)),
            ..State::default()
        }));
        // The issuer has to be known by the handler before the port is: bind, then fill it in.
        let issuer_cell: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let handler_state = state.clone();
        let handler_issuer = issuer_cell.clone();
        let server = Server::start(move |req| {
            let issuer = handler_issuer.lock().unwrap().clone();
            handle(&handler_state, &issuer, req)
        })
        .await;
        let issuer = format!("{}/realms/{REALM}", server.origin());
        *issuer_cell.lock().unwrap() = issuer.clone();
        Model {
            server,
            state,
            issuer,
        }
    }

    pub fn hits(&self, endpoint: &str) -> u64 {
        self.state
            .lock()
            .unwrap()
            .hits
            .get(endpoint)
            .copied()
            .unwrap_or(0)
    }

    pub fn issue_code(&self, code: &str, user_id: &str) {
        self.state
            .lock()
            .unwrap()
            .codes
            .insert(code.to_string(), user_id.to_string());
    }

    pub fn set_access_lifespan(&self, seconds: u64) {
        self.state.lock().unwrap().access_lifespan = seconds;
    }

    pub fn publish(&self, keys: Vec<(String, &'static TestKey)>) {
        self.state.lock().unwrap().published = keys;
    }

    pub fn sign_with(&self, kid: &str, key: &'static TestKey) {
        self.state.lock().unwrap().signing = Some((kid.to_string(), key));
    }
}

fn json_error(status: u16, error: &str) -> Reply {
    Reply::json(status, &json!({ "error": error }))
}

fn bearer(req: &Request) -> Option<&str> {
    req.header("authorization")?.strip_prefix("Bearer ")
}

fn handle(state: &Arc<Mutex<State>>, issuer: &str, req: &Request) -> Reply {
    let mut st = state.lock().unwrap();
    let path = req.path().to_string();
    let method = req.method.as_str();
    let admin_prefix = format!("/admin/realms/{REALM}");
    let token_path = format!("/realms/{REALM}/protocol/openid-connect/token");
    let master_token_path = "/realms/master/protocol/openid-connect/token";
    let userinfo_path = format!("/realms/{REALM}/protocol/openid-connect/userinfo");
    let certs_path = format!("/realms/{REALM}/protocol/openid-connect/certs");

    if method == "POST" && (path == token_path || path == master_token_path) {
        *st.hits.entry("token".into()).or_default() += 1;
        return token_endpoint(&mut st, issuer, req, path == master_token_path);
    }
    if method == "GET" && path == userinfo_path {
        *st.hits.entry("userinfo".into()).or_default() += 1;
        return userinfo(&st, req);
    }
    if method == "GET" && path == certs_path {
        *st.hits.entry("certs".into()).or_default() += 1;
        let keys: Vec<(&str, &TestKey)> =
            st.published.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        return Reply::ok_json(&jwks(&keys));
    }
    if let Some(rest) = path.strip_prefix(&admin_prefix) {
        *st.hits.entry("admin".into()).or_default() += 1;
        // every admin call needs a live admin token
        let valid = bearer(req).is_some_and(|t| {
            st.admin_tokens.contains(t)
                && st
                    .admin_deadline
                    .get(t)
                    .is_none_or(|deadline| *deadline == 0 || *deadline > now())
        });
        if !valid {
            return json_error(401, "HTTP 401 Unauthorized");
        }
        return admin(&mut st, req, rest);
    }
    Reply::status(404)
}

fn token_endpoint(st: &mut State, issuer: &str, req: &Request, master: bool) -> Reply {
    let form = req.form_map();
    let grant = form.get("grant_type").map(String::as_str).unwrap_or("");
    let client = form.get("client_id").map(String::as_str).unwrap_or("");
    match (grant, master) {
        ("client_credentials", false) => {
            if client == SERVICE_ID
                && form.get("client_secret").map(String::as_str) == Some(SERVICE_SECRET)
            {
                issue_admin(st)
            } else {
                json_error(401, "unauthorized_client")
            }
        }
        ("password", true) => {
            if client == "admin-cli"
                && form.get("username").map(String::as_str) == Some(ADMIN_USER)
                && form.get("password").map(String::as_str) == Some(ADMIN_PASSWORD)
            {
                issue_admin(st)
            } else {
                json_error(401, "invalid_grant")
            }
        }
        ("password", false) => {
            if client != CLIENT_ID {
                return json_error(401, "invalid_client");
            }
            let username = form.get("username").map(|s| s.to_lowercase());
            let found = st
                .users
                .iter()
                .find(|(_, u)| Some(u.email.to_lowercase()) == username);
            let Some((id, user)) = found else {
                return json_error(401, "invalid_grant");
            };
            if user.password != form.get("password").cloned().unwrap_or_default() {
                return json_error(401, "invalid_grant");
            }
            if !user.enabled {
                return json_error(400, "invalid_grant");
            }
            let id = id.clone();
            issue_user_tokens(st, issuer, &id)
        }
        ("refresh_token", false) => {
            // a refresh token is `refresh.<user id>`: reusable until the user is gone
            let user = form
                .get("refresh_token")
                .and_then(|t| t.strip_prefix("refresh."))
                .filter(|id| st.users.get(*id).is_some_and(|u| u.enabled))
                .map(str::to_string);
            match user {
                Some(id) => issue_user_tokens(st, issuer, &id),
                None => json_error(400, "invalid_grant"),
            }
        }
        ("authorization_code", false) => {
            let code = form.get("code").cloned().unwrap_or_default();
            match st.codes.remove(&code) {
                Some(id) if st.users.contains_key(&id) => issue_user_tokens(st, issuer, &id),
                _ => json_error(400, "invalid_grant"),
            }
        }
        _ => json_error(400, "unsupported_grant_type"),
    }
}

fn issue_admin(st: &mut State) -> Reply {
    let token = st.mint_id("admin-");
    st.admin_tokens.insert(token.clone());
    let deadline = if st.admin_lifespan == 0 {
        0
    } else {
        now() + st.admin_lifespan
    };
    st.admin_deadline.insert(token.clone(), deadline);
    Reply::ok_json(&json!({
        "access_token": token,
        "expires_in": st.admin_lifespan,
        "token_type": "Bearer",
    }))
}

fn issue_user_tokens(st: &mut State, issuer: &str, id: &str) -> Reply {
    let user = st.users.get(id).expect("the caller checked").clone();
    let (kid, key) = st.signing.clone().expect("a signing key");
    let roles: Vec<&String> = user.roles.iter().collect();
    let claims = json!({
        "iss": issuer,
        "exp": now() + st.access_lifespan,
        "iat": now(),
        "sub": id,
        "azp": CLIENT_ID,
        "aud": "account",
        "email": user.email,
        "realm_access": { "roles": roles },
    });
    Reply::ok_json(&json!({
        "access_token": mint(key, &kid, &claims),
        "refresh_token": format!("refresh.{id}"),
        "expires_in": st.access_lifespan,
        "token_type": "Bearer",
    }))
}

fn userinfo(st: &State, req: &Request) -> Reply {
    let Some(token) = bearer(req) else {
        return json_error(401, "invalid_token");
    };
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0;
    validation.validate_aud = false;
    let key = DecodingKey::from_rsa_components(PRIMARY.n, PRIMARY.e).expect("key");
    let Ok(data) = jsonwebtoken::decode::<Value>(token, &key, &validation) else {
        return json_error(401, "invalid_token");
    };
    let id = data.claims["sub"].as_str().unwrap_or("");
    match st.users.get(id) {
        Some(user) if user.enabled => Reply::ok_json(&json!({
            "sub": id,
            "email": user.email.to_lowercase(),
            "email_verified": user.email_verified,
            "name": format!("{} {}", user.first, user.last),
        })),
        _ => json_error(401, "invalid_token"),
    }
}

fn admin(st: &mut State, req: &Request, rest: &str) -> Reply {
    let method = req.method.as_str();
    let segments: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        ("POST", ["users"]) => {
            let body = req.json();
            let email = body["email"].as_str().unwrap_or("").to_string();
            if st
                .users
                .values()
                .any(|u| u.email.to_lowercase() == email.to_lowercase())
            {
                return json_error(409, "User exists with same username");
            }
            let id = st.mint_id("00000000-0000-4000-8000-");
            st.users.insert(
                id.clone(),
                User {
                    email,
                    password: String::new(),
                    first: body["firstName"].as_str().unwrap_or("").to_string(),
                    last: body["lastName"].as_str().unwrap_or("").to_string(),
                    enabled: body["enabled"].as_bool().unwrap_or(true),
                    email_verified: body["emailVerified"].as_bool().unwrap_or(false),
                    roles: BTreeSet::new(),
                },
            );
            Reply::created(&format!(
                "http://{}/admin/realms/{REALM}/users/{id}",
                req.header("host").unwrap_or("x")
            ))
        }
        ("PUT", ["users", id, "reset-password"]) => match st.users.get_mut(*id) {
            Some(user) => {
                user.password = req.json()["value"].as_str().unwrap_or("").to_string();
                Reply::status(204)
            }
            None => json_error(404, "User not found"),
        },
        ("PUT", ["users", id]) => match st.users.get_mut(*id) {
            Some(user) => {
                if let Some(enabled) = req.json()["enabled"].as_bool() {
                    user.enabled = enabled;
                }
                Reply::status(204)
            }
            None => json_error(404, "User not found"),
        },
        ("DELETE", ["users", id]) => match st.users.remove(*id) {
            Some(_) => Reply::status(204),
            None => json_error(404, "User not found"),
        },
        ("GET", ["users", id]) => match st.users.get(*id) {
            Some(user) => Reply::ok_json(&json!({
                "id": id,
                "username": user.email.to_lowercase(),
                "email": user.email.to_lowercase(),
                "enabled": user.enabled,
                "emailVerified": user.email_verified,
                "firstName": user.first,
                "lastName": user.last,
            })),
            None => json_error(404, "User not found"),
        },
        ("GET", ["roles", name]) => {
            if *name == "platform-admin" {
                Reply::ok_json(&json!({ "id": "role-platform-admin-id", "name": "platform-admin" }))
            } else {
                json_error(404, "Could not find role")
            }
        }
        ("POST" | "DELETE", ["users", id, "role-mappings", "realm"]) => {
            let grant = method == "POST";
            let names: Vec<String> = req
                .json()
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(|r| r["name"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            match st.users.get_mut(*id) {
                Some(user) => {
                    for name in names {
                        if grant {
                            user.roles.insert(name);
                        } else {
                            user.roles.remove(&name);
                        }
                    }
                    Reply::status(204)
                }
                None => json_error(404, "User not found"),
            }
        }
        _ => json_error(404, "unknown admin path"),
    }
}
