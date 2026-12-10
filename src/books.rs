//! What the authority's ACME server keeps and how a request is answered:
//! its nonces, its accounts and the orders and authorizations each has
//! placed (RFC 8555 section 7).
//!
//! Every signed request is held to the same rules before it is routed: a
//! nonce this server gave and has not taken back, the URL it was sent to,
//! and a signature by the account's key — the key itself only on
//! `newAccount` and on a `revokeCert` signed by the certificate's own key,
//! the account's URL after.
//!
//! Accounts outlive the server: each is kept in the authority's folder,
//! `acme/accounts/<n>.json`, so a client on the premises — Xmip's own or a
//! third party's — keeps its account across a restart of the node that
//! serves; and each certificate an account was issued is noted beside it,
//! `acme/ordered/<serial>`, so the account may revoke it after one.
//! Orders and authorizations live until they expire, or as long as the
//! server where it stops first: a client orders again. Nonces live ten
//! minutes, and only the newest are kept (`nonces`), so a client that asks
//! for them and never uses one does not grow the server.

use std::collections::HashSet;
use std::fmt::NumBuffer;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use xcore::lock::Locked;

use acme::signed::{Signed, Signer};
use jose::jwk::Key;
use net::http::{Request, Response};
use serde_json::{Value, json};

use crate::Authority;
use crate::expiring::{Expires, Expiring};
use crate::nonces::Nonces;
use crate::problem::Problem;
use crate::validation::DnsLookup;

/// How the authority issues and validates.
pub struct Policy {
    /// How long a node's certificate is valid, in seconds.
    pub lifetime: i64,
    /// The port http-01 is asked on.
    pub challenge_port: u16,
    /// The cluster's nodes, by name: an order is taken only where its
    /// first name, the certificate's subject, is one of them
    /// (`tls::Name::one_of`; ADR-0034, amendment 2026-12-06).
    pub nodes: Vec<String>,
    /// The DNS lookup dns-01 is validated by; without one, http-01 alone is
    /// offered.
    pub dns: Option<Arc<dyn DnsLookup>>,
}

/// What it issues by: the DNS lookup has no words of its own.
impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("lifetime", &self.lifetime)
            .field("challenge_port", &self.challenge_port)
            .field("nodes", &self.nodes)
            .field("dns", &self.dns.is_some())
            .finish()
    }
}

/// One order an account placed.
pub(crate) struct OrderBook {
    pub(crate) account: usize,
    pub(crate) names: Vec<String>,
    pub(crate) authorizations: Vec<usize>,
    pub(crate) status: &'static str,
    pub(crate) chain: Option<String>,
    pub(crate) expires: i64,
}

/// One name to prove.
pub(crate) struct AuthorizationBook {
    pub(crate) account: usize,
    pub(crate) name: String,
    pub(crate) token: String,
    pub(crate) status: &'static str,
    pub(crate) error: Option<String>,
    pub(crate) expires: i64,
}

impl Expires for OrderBook {
    fn expires(&self) -> i64 {
        self.expires
    }
}

impl Expires for AuthorizationBook {
    fn expires(&self) -> i64 {
        self.expires
    }
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) nonces: Nonces,
    pub(crate) accounts: Vec<Key>,
    pub(crate) orders: Expiring<OrderBook>,
    pub(crate) authorizations: Expiring<AuthorizationBook>,
    /// The certificates an order said it replaces (RFC 9773 section 5).
    pub(crate) replaced: HashSet<String>,
}

impl State {
    /// Drop every order and authorization expired by `now`.
    fn prune(&mut self, now: i64) {
        self.orders.prune(now);
        self.authorizations.prune(now);
    }
}

/// The server's books, and the authority it issues from.
pub(crate) struct Books {
    pub(crate) base: String,
    pub(crate) authority: Arc<Authority>,
    pub(crate) policy: Policy,
    /// Where accounts and who ordered what are kept; none for an authority
    /// held in memory.
    kept: Option<PathBuf>,
    state: Mutex<State>,
}

/// Where it is reached, its authority, its policy and where it keeps its
/// books: what it holds now is its own.
impl std::fmt::Debug for Books {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Books")
            .field("base", &self.base)
            .field("authority", &self.authority)
            .field("policy", &self.policy)
            .field("kept", &self.kept)
            .finish_non_exhaustive()
    }
}

/// A request signed and verified: the account that sent it and what it said.
pub(crate) struct Asked {
    pub(crate) account: usize,
    pub(crate) payload: Value,
}

/// The folder accounts are kept in, beneath the ACME service's.
const ACCOUNTS: &str = "accounts";
/// The folder the account each certificate was ordered by is noted in.
const ORDERED: &str = "ordered";
/// Where renewal information is asked for, the certificate's identifier
/// after it (RFC 9773 section 4).
const RENEWAL_INFO: &str = "/renewal-info/";

impl Books {
    /// Books for a server reached at `base`, `https://host:port`, its
    /// accounts read from the authority's folder where it keeps one.
    #[must_use]
    pub(crate) fn new(base: String, authority: Arc<Authority>, policy: Policy) -> Self {
        let kept = authority
            .issuer()
            .register()
            .map(|register| register.place().join("acme"));
        let mut state = State::default();
        if let Some(folder) = &kept {
            state.accounts = read_accounts(&folder.join(ACCOUNTS));
        }
        Self {
            base,
            authority,
            policy,
            kept,
            state: Mutex::new(state),
        }
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.locked()
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// The directory's URL.
    #[must_use]
    pub(crate) fn directory(&self) -> String {
        self.url("/directory")
    }

    /// The answer to `request`, a fresh nonce on every one.
    #[must_use]
    pub(crate) fn answer(&self, request: &Request) -> Response {
        let answer = match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/directory") => Ok(json_response(200, &self.directory_json())),
            ("GET", "/new-nonce") => Ok(Response::new(204)),
            ("HEAD", "/new-nonce") => Ok(Response::new(200)),
            ("GET", path) if path.starts_with(RENEWAL_INFO) => {
                self.renewal_info(path.trim_prefix(RENEWAL_INFO))
            }
            ("GET", path) => crate::server::published(&self.authority, path)
                .ok_or_else(|| Problem::new(404, "malformed", format!("nothing at {path}"))),
            ("POST", path) => self.signed(path, &request.body),
            (_, path) => Err(Problem::new(404, "malformed", format!("nothing at {path}"))),
        };
        let nonce = codec::random::array::<16>();
        let response = answer
            .unwrap_or_else(|problem| problem.response())
            .header("Replay-Nonce", &codec::base64::encode_url_unpadded(&nonce))
            .header("Cache-Control", "no-store")
            .header("Link", &format!("<{}/directory>;rel=\"index\"", self.base));
        self.state().nonces.give(nonce, provision::now());
        response
    }

    /// The directory object (RFC 8555 section 7.1.1), `renewalInfo` its
    /// RFC 9773 member; no terms of service and no external account.
    fn directory_json(&self) -> Value {
        json!({
            "newNonce": self.url("/new-nonce"),
            "newAccount": self.url("/new-account"),
            "newOrder": self.url("/new-order"),
            "revokeCert": self.url("/revoke-cert"),
            "renewalInfo": self.url("/renewal-info"),
            "meta": { "externalAccountRequired": false },
        })
    }

    /// A signed request, held to the rules, then routed.
    fn signed(&self, path: &str, body: &[u8]) -> Result<Response, Problem> {
        let signed = Signed::read(body)?;
        if !self.state().nonces.take(&signed.nonce, provision::now()) {
            return Err(Problem::new(
                400,
                "badNonce",
                "a nonce this server did not give",
            ));
        }
        if signed.url.strip_prefix(self.base.as_str()) != Some(path) {
            return Err(Problem::unauthorized(format!(
                "signed for {} and sent to {}{path}",
                signed.url, self.base
            )));
        }
        if path == "/new-account" {
            return self.new_account(&signed);
        }
        let account_url = match &signed.signer {
            Signer::Key(key) if path == "/revoke-cert" => {
                return self.revoke_by_key(&signed, key);
            }
            Signer::Key(_) => {
                return Err(Problem::malformed(
                    "only newAccount and revokeCert are signed by a key",
                ));
            }
            Signer::Account(account_url) => account_url,
        };
        let account = account_url
            .strip_prefix(self.base.as_str())
            .and_then(|rest| rest.strip_prefix("/account/"))
            .and_then(|index| index.parse::<usize>().ok())
            .filter(|index| {
                // Verified outside the lock: a signature checked holds no
                // other request up.
                let key = self.state().accounts.get(*index).cloned();
                key.is_some_and(|key| signed.verified_by(&key))
            })
            .ok_or_else(|| Problem::new(400, "accountDoesNotExist", "no such account"))?;
        let from = Asked {
            account,
            payload: signed.json()?,
        };
        self.route(path, &from)
    }

    /// `newAccount`: the key's account, opened or found again; with
    /// `onlyReturnExisting`, found or refused.
    fn new_account(&self, signed: &Signed) -> Result<Response, Problem> {
        let Signer::Key(key) = &signed.signer else {
            return Err(Problem::malformed(
                "newAccount is signed by the account's key",
            ));
        };
        if !signed.verified_by(key) {
            return Err(Problem::unauthorized("the signature is not the key's"));
        }
        let existing = signed.json()?.get("onlyReturnExisting") == Some(&Value::Bool(true));
        let mut state = self.state();
        let found = state.accounts.iter().position(|known| known == key);
        let (index, status) = match found {
            Some(index) => (index, 200),
            None if existing => {
                return Err(Problem::new(400, "accountDoesNotExist", "no such account"));
            }
            None => {
                let index = state.accounts.len();
                state.accounts.push(key.clone());
                (index, 201)
            }
        };
        drop(state);
        // Kept outside the lock: a file written holds no other request up.
        if status == 201 {
            self.keep_account(index, key)?;
        }
        Ok(json_response(status, &self.account_json(index))
            .header("Location", &self.url(&format!("/account/{index}"))))
    }

    /// An account object (RFC 8555 section 7.1.2).
    fn account_json(&self, index: usize) -> Value {
        json!({
            "status": "valid",
            "orders": self.url(&format!("/account/{index}/orders")),
        })
    }

    /// A request from an account, to the object `path` names.
    fn route(&self, path: &str, from: &Asked) -> Result<Response, Problem> {
        self.state().prune(provision::now());
        let mut segments = path.trim_start_matches('/').split('/');
        let (kind, index, rest) = (segments.next(), segments.next(), segments.next());
        let index = index.and_then(|index| index.parse::<usize>().ok());
        match (kind, index, rest) {
            (Some("new-order"), None, None) => self.new_order(from),
            (Some("revoke-cert"), None, None) => self.revoke_by_account(from),
            (Some("account"), Some(index), None) if index == from.account => {
                Ok(json_response(200, &self.account_json(index)))
            }
            (Some("account"), Some(index), Some("orders")) if index == from.account => Ok(
                json_response(200, &json!({ "orders": self.orders_of(index) })),
            ),
            (Some("order"), Some(index), None) => self.order(from, index),
            (Some("authz"), Some(index), None) => self.authorization(from, index),
            (Some("challenge"), Some(index), Some(kind)) => self.challenge(from, index, kind),
            (Some("finalize"), Some(index), None) => self.finalize(from, index),
            (Some("certificate"), Some(index), None) => self.certificate(from, index),
            _ => Err(Problem::new(404, "malformed", format!("nothing at {path}"))),
        }
    }

    /// The URL of every order `account` placed.
    fn orders_of(&self, account: usize) -> Vec<String> {
        let state = self.state();
        state
            .orders
            .iter()
            .filter(|(_, order)| order.account == account)
            .map(|(index, _)| self.url(&format!("/order/{index}")))
            .collect()
    }

    /// Keep the account `index`, its key, so it outlives the server.
    fn keep_account(&self, index: usize, key: &Key) -> Result<(), Problem> {
        let Some(folder) = &self.kept else {
            return Ok(());
        };
        let jwk = key.json().ok_or_else(|| {
            Problem::new(
                500,
                "serverInternal",
                "an account key that is not a P-256 key",
            )
        })?;
        let folder = folder.join(ACCOUNTS);
        let path = folder.join(format!("{index}.json"));
        secret::private_file::directory(&folder)
            .and_then(|()| secret::private_file::create_readable(&path, jwk.to_string().as_bytes()))
            .map_err(|failure| Problem::new(500, "serverInternal", failure.to_string()))
    }

    /// Note that `account` was issued the certificate `serial`.
    pub(crate) fn note_ordered(&self, serial: &str, account: usize) -> Result<(), Problem> {
        let Some(folder) = &self.kept else {
            return Ok(());
        };
        let folder = folder.join(ORDERED);
        secret::private_file::directory(&folder)
            .and_then(|()| {
                secret::private_file::create_readable(
                    &folder.join(serial),
                    account.format_into(&mut NumBuffer::new()).as_bytes(),
                )
            })
            .map_err(|failure| Problem::new(500, "serverInternal", failure.to_string()))
    }

    /// The account the certificate `serial` was ordered by, where one was.
    pub(crate) fn ordered_by(&self, serial: &str) -> Option<usize> {
        let folder = self.kept.as_ref()?.join(ORDERED);
        std::fs::read_to_string(folder.join(serial))
            .ok()
            .and_then(|text| text.trim().parse().ok())
    }
}

/// Every account kept in `folder`, in the order they were opened; one that
/// does not read leaves its place empty of any key.
fn read_accounts(folder: &Path) -> Vec<Key> {
    let mut accounts = Vec::new();
    for index in 0.. {
        let Ok(text) = std::fs::read_to_string(folder.join(format!("{index}.json"))) else {
            break;
        };
        match serde_json::from_str(&text).map(|value: Value| Key::read(&value)) {
            Ok(Ok(Some(key))) if key.algorithm() == jose::jws::Algorithm::Es256 => {
                accounts.push(key);
            }
            _ => break,
        }
    }
    accounts
}

/// `value` as a JSON answer with `status`.
pub(crate) fn json_response(status: u16, value: &Value) -> Response {
    Response::new(status)
        .header("Content-Type", "application/json")
        .body(value.to_string().as_bytes())
}

/// `unix` as RFC 3339 writes it, in UTC (`codec::civil`).
pub(crate) fn rfc3339(unix: i64) -> String {
    codec::civil::rfc3339_nanos(i128::from(unix).saturating_mul(1_000_000_000))
}
