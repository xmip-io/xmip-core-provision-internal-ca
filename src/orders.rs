//! An account's orders: placed, each name's authorization proven by the
//! challenge the node answered, finalized with a CSR into a certificate
//! the cluster's authority issues for server and client authentication.

use net::http::Response;
use provision::{Purpose, csr};
use serde_json::{Value, json};

use crate::books::{Asked, AuthorizationBook, Books, OrderBook, State, json_response, rfc3339};
use crate::expiring::Expiring;
use crate::problem::Problem;
use crate::validation;

/// How long an order and its authorizations wait to be proven and
/// finalized: a day.
const PENDING: i64 = 86_400;

impl Books {
    /// `newOrder`: an authorization a name, each with its challenges. Taken
    /// only where its first name, the certificate's subject, is one of the
    /// cluster's nodes: the authority issues node certificates, and to the
    /// cluster's nodes alone (ADR-0034, amendment 2026-12-06). Until
    /// 2026-12-06 it issued one to any client that proved a name, a node's
    /// certificate that Xmip Storage admitted as a node's (the code review
    /// of 2026-12-06).
    pub(crate) fn new_order(&self, from: &Asked) -> Result<Response, Problem> {
        let identifiers = from
            .payload
            .get("identifiers")
            .and_then(Value::as_array)
            .filter(|listed| !listed.is_empty())
            .ok_or_else(|| Problem::malformed("an order names its identifiers"))?;
        let mut names = Vec::with_capacity(identifiers.len());
        for identifier in identifiers {
            let value = identifier
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if identifier.get("type").and_then(Value::as_str) != Some("dns")
                || value.is_empty()
                || value.starts_with("*.")
            {
                return Err(Problem::new(
                    400,
                    "rejectedIdentifier",
                    format!("the cluster's authority issues for DNS names, not {identifier}"),
                ));
            }
            names.push(value.to_ascii_lowercase());
        }
        let subject = names.first().map_or_default(String::as_str);
        if !tls::Name::one_of(subject, &self.policy.nodes) {
            return Err(Problem::new(
                400,
                "rejectedIdentifier",
                format!(
                    "the cluster's authority issues to the cluster's nodes alone, the first \
                     name an order gives its subject, and {subject} is none of them"
                ),
            ));
        }
        self.replaces(from)?;
        let expires = provision::now().saturating_add(PENDING);
        let mut state = self.state();
        let mut authorizations = Vec::with_capacity(names.len());
        for name in &names {
            let (number, _) = state.authorizations.insert(AuthorizationBook {
                account: from.account,
                name: name.clone(),
                token: codec::base64::encode_url_unpadded(&codec::random::array::<32>()),
                status: "pending",
                error: None,
                expires,
            });
            authorizations.push(number);
        }
        let (index, order) = state.orders.insert(OrderBook {
            account: from.account,
            names,
            authorizations,
            status: "pending",
            chain: None,
            expires,
        });
        let body = self.order_json(order, index);
        drop(state);
        Ok(json_response(201, &body).header(
            codec::header::LOCATION,
            &self.url(&format!("/order/{index}")),
        ))
    }

    /// An order, as its account asks for it again.
    pub(crate) fn order(&self, from: &Asked, index: usize) -> Result<Response, Problem> {
        let state = self.state();
        let order = state
            .orders
            .get(index)
            .filter(|order| order.account == from.account)
            .ok_or_else(|| Problem::new(404, "malformed", "no such order"))?;
        let body = self.order_json(order, index);
        drop(state);
        Ok(json_response(200, &body))
    }

    /// An authorization, with the challenges it may be proven by.
    pub(crate) fn authorization(&self, from: &Asked, index: usize) -> Result<Response, Problem> {
        let state = self.state();
        let found = owned(&state.authorizations, from, index)?;
        let body = self.authorization_json(found, index);
        drop(state);
        Ok(json_response(200, &body))
    }

    /// A challenge answered: validated at once, and the authorization and
    /// its order moved on by what was found.
    pub(crate) fn challenge(
        &self,
        from: &Asked,
        index: usize,
        kind: &str,
    ) -> Result<Response, Problem> {
        let state = self.state();
        let found = owned(&state.authorizations, from, index)?;
        let key = state
            .accounts
            .get(from.account)
            .cloned()
            .ok_or_else(|| Problem::new(400, "accountDoesNotExist", "no such account"))?;
        let (name, token) = (found.name.clone(), found.token.clone());
        drop(state);
        let authorization = acme::key_authorization(&key, &token)?;
        let checked = match (kind, &self.policy.dns) {
            ("http-01", _) => {
                validation::http01(&name, self.policy.challenge_port, &token, &authorization)
            }
            ("dns-01", Some(lookup)) => validation::dns01(lookup.as_ref(), &name, &authorization),
            _ => {
                return Err(Problem::malformed(format!(
                    "this authority offers no {kind}"
                )));
            }
        };
        let mut state = self.state();
        let found = state
            .authorizations
            .get_mut(index)
            .ok_or_else(|| Problem::new(404, "malformed", "the authorization expired"))?;
        match checked {
            Ok(()) => found.status = "valid",
            Err(failure) => {
                found.status = "invalid";
                found.error = Some(failure.message);
            }
        }
        let status = found.status;
        let State {
            orders,
            authorizations,
            ..
        } = &mut *state;
        let waiting = orders
            .values_mut()
            .filter(|order| order.status == "pending" && order.authorizations.contains(&index));
        for order in waiting {
            if status != "valid" {
                order.status = "invalid";
            } else if order.authorizations.iter().all(|one| {
                authorizations
                    .get(*one)
                    .is_some_and(|found| found.status == "valid")
            }) {
                order.status = "ready";
            }
        }
        drop(state);
        let url = self.url(&format!("/challenge/{index}/{kind}"));
        Ok(
            json_response(200, &challenge_json(kind, &url, &token, status, None)).header(
                "Link",
                &format!("<{}>;rel=\"up\"", self.url(&format!("/authz/{index}"))),
            ),
        )
    }

    /// `finalize`: the CSR's names must be the order's, and the certificate
    /// is issued for its key. The order is `processing` while it is issued
    /// (RFC 8555 section 7.1.6), outside the lock, so signing and the
    /// register's write hold no other request up; a failed issue leaves it
    /// `ready` again.
    pub(crate) fn finalize(&self, from: &Asked, index: usize) -> Result<Response, Problem> {
        let request = from
            .payload
            .get("csr")
            .and_then(Value::as_str)
            .ok_or_else(|| Problem::malformed("finalize carries a csr"))?;
        let requested = csr::read(
            &codec::base64::decode_url(request)
                .map_err(|failure| Problem::new(400, "badCSR", failure.message))?,
        )
        .map_err(|failure| Problem::new(400, "badCSR", failure.message))?;
        Purpose::Node
            .admit(&requested)
            .map_err(|failure| Problem::new(400, "badCSR", failure.message))?;
        let mut asked: Vec<String> = requested
            .names
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        asked.sort();
        let mut state = self.state();
        let order = state
            .orders
            .get_mut(index)
            .filter(|order| order.account == from.account)
            .ok_or_else(|| Problem::new(404, "malformed", "no such order"))?;
        if order.status != "ready" {
            return Err(Problem::new(
                403,
                "orderNotReady",
                format!("the order is {}", order.status),
            ));
        }
        let mut ordered: Vec<&str> = order.names.iter().map(String::as_str).collect();
        ordered.sort_unstable();
        if asked != ordered {
            return Err(Problem::new(
                400,
                "badCSR",
                "the CSR names other names than the order",
            ));
        }
        order.status = "processing";
        let names = order.names.clone();
        drop(state);
        let now = provision::now();
        let issued = self
            .authority
            .issue(
                &requested.public_key_info,
                &names,
                Purpose::Node,
                now,
                now.saturating_add(self.policy.lifetime),
            )
            .map_err(Problem::from)
            .and_then(|chain| {
                let serial = tls::certificate::Certificate::first(&chain)?.serial_hex();
                Ok((chain, serial))
            });
        let mut state = self.state();
        let order = state
            .orders
            .get_mut(index)
            .ok_or_else(|| Problem::new(404, "malformed", "the order expired"))?;
        let (chain, serial) = match issued {
            Ok(issued) => issued,
            Err(problem) => {
                order.status = "ready";
                return Err(problem);
            }
        };
        order.chain = Some(chain);
        order.status = "valid";
        let body = self.order_json(order, index);
        drop(state);
        self.note_ordered(&serial, from.account)?;
        Ok(json_response(200, &body))
    }

    /// The chain a valid order was issued, leaf first.
    pub(crate) fn certificate(&self, from: &Asked, index: usize) -> Result<Response, Problem> {
        let state = self.state();
        let chain = state
            .orders
            .get(index)
            .filter(|order| order.account == from.account)
            .and_then(|order| order.chain.as_deref())
            .ok_or_else(|| Problem::new(404, "malformed", "no such certificate"))?;
        let answer = Response::new(200)
            .header(
                codec::header::CONTENT_TYPE,
                "application/pem-certificate-chain",
            )
            .body(chain.as_bytes());
        drop(state);
        Ok(answer)
    }

    fn order_json(&self, order: &OrderBook, index: usize) -> Value {
        let identifiers: Vec<Value> = order
            .names
            .iter()
            .map(|name| json!({ "type": "dns", "value": name }))
            .collect();
        let authorizations: Vec<String> = order
            .authorizations
            .iter()
            .map(|at| self.url(&format!("/authz/{at}")))
            .collect();
        let mut body = json!({
            "status": order.status,
            "identifiers": identifiers,
            "authorizations": authorizations,
            "finalize": self.url(&format!("/finalize/{index}")),
            "expires": rfc3339(order.expires),
        });
        if order.chain.is_some()
            && let Some(fields) = body.as_object_mut()
        {
            fields.insert(
                "certificate".to_string(),
                Value::String(self.url(&format!("/certificate/{index}"))),
            );
        }
        body
    }

    fn authorization_json(&self, found: &AuthorizationBook, index: usize) -> Value {
        let mut kinds = vec!["http-01"];
        if self.policy.dns.is_some() {
            kinds.push("dns-01");
        }
        let challenges: Vec<Value> = kinds
            .into_iter()
            .map(|kind| {
                let url = self.url(&format!("/challenge/{index}/{kind}"));
                challenge_json(
                    kind,
                    &url,
                    &found.token,
                    found.status,
                    found.error.as_deref(),
                )
            })
            .collect();
        json!({
            "identifier": { "type": "dns", "value": found.name },
            "status": found.status,
            "expires": rfc3339(found.expires),
            "challenges": challenges,
        })
    }
}

/// The authorization `index`, where `from`'s account placed it and it has
/// not expired.
fn owned<'a>(
    authorizations: &'a Expiring<AuthorizationBook>,
    from: &Asked,
    index: usize,
) -> Result<&'a AuthorizationBook, Problem> {
    authorizations
        .get(index)
        .filter(|found| found.account == from.account)
        .ok_or_else(|| Problem::new(404, "malformed", "no such authorization"))
}

fn challenge_json(kind: &str, url: &str, token: &str, status: &str, error: Option<&str>) -> Value {
    let mut body = json!({ "type": kind, "url": url, "token": token, "status": status });
    if let Some(detail) = error
        && let Some(fields) = body.as_object_mut()
    {
        fields.insert(
            "error".to_string(),
            json!({
                "type": "urn:ietf:params:acme:error:incorrectResponse",
                "detail": detail,
            }),
        );
    }
    body
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use acme::signed::{Signer, sign};
    use jose::jwk::Key;
    use net::http::{Request, Response};
    use provision::KeyPair;
    use serde_json::{Value, json};

    use crate::Authority;
    use crate::books::{Books, Policy};

    /// Where the books say they are reached.
    const BASE: &str = "https://ca.example";

    /// `books`' answer to `payload` posted to `path`, signed by `key` as
    /// `signer`.
    fn posted(
        books: &Books,
        key: &KeyPair,
        signer: &Signer,
        path: &str,
        payload: &Value,
    ) -> Response {
        let given = books.answer(&Request::new("GET", "/new-nonce"));
        let nonce = given
            .headers
            .iter()
            .find(|(name, _)| name == "Replay-Nonce")
            .map(|(_, value)| value.clone())
            .expect("the answer should carry a nonce");
        let url = format!("{BASE}{path}");
        let body = sign(key, signer, &nonce, &url, Some(payload)).expect("the request should sign");
        books.answer(&Request::new("POST", path).body(&body))
    }

    fn said(response: &Response) -> String {
        String::from_utf8_lossy(&response.body).into_owned()
    }

    /// Until 2026-12-06 the cluster's authority took an order for any name
    /// a client proved, and issued it a node's certificate, which Xmip
    /// Storage admitted as a node's.
    #[test]
    fn an_order_whose_subject_is_none_of_the_cluster_s_nodes_is_refused() {
        let authority = Authority::create("Ordering Root", provision::now(), 86_400)
            .expect("the authority should be created");
        let policy = Policy {
            lifetime: 3_600,
            challenge_port: 80,
            nodes: vec!["Store-02".to_string()],
            dns: None,
        };
        let books = Books::new(BASE.to_string(), Arc::new(authority), policy);
        let key = KeyPair::generate().expect("an account key should generate");
        let jwk = Key::p256_point(None, key.point()).expect("the point should be a JWK");
        let agreed = json!({ "termsOfServiceAgreed": true });
        let opened = posted(&books, &key, &Signer::Key(jwk), "/new-account", &agreed);
        assert_eq!(opened.status, 201, "{}", said(&opened));
        let account = opened
            .headers
            .iter()
            .find(|(name, _)| name == codec::header::LOCATION)
            .map(|(_, value)| value.clone())
            .expect("the answer should carry the account's URL");
        let order = |names: &[&str]| {
            let identifiers: Vec<Value> = names
                .iter()
                .map(|name| json!({ "type": "dns", "value": name }))
                .collect();
            let asked = json!({ "identifiers": identifiers });
            posted(
                &books,
                &key,
                &Signer::Account(account.clone()),
                "/new-order",
                &asked,
            )
        };

        let refused = order(&["thief.example", "store-02"]);
        assert_eq!(refused.status, 400, "{}", said(&refused));
        assert!(
            said(&refused).contains("rejectedIdentifier"),
            "{}",
            said(&refused)
        );
        assert!(
            said(&refused).contains("thief.example"),
            "{}",
            said(&refused)
        );

        let taken = order(&["store-02", "store-02.example"]);
        assert_eq!(taken.status, 201, "a node's name first: {}", said(&taken));
        let cased = order(&["STORE-02"]);
        assert_eq!(cased.status, 201, "case aside: {}", said(&cased));
    }
}
