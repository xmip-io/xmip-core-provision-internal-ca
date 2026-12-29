//! What a client on the premises asks about a certificate it holds: when to
//! renew it, by ACME Renewal Information (RFC 9773), and to revoke it
//! (RFC 8555 section 7.6). Both read and write the authority's register,
//! the one an operator inspects and revokes from on every surface
//! (ADR-0034, amendment 2026-10-22), so a revocation by ACME and one by an
//! operator are the same revocation, listed at once.

use std::fmt::NumBuffer;

use acme::signed::Signed;
use jose::jwk::Key;
use net::http::Response;
use provision::crl::Reason;
use provision::renewal::{self, window};
use serde_json::{Value, json};
use tls::certificate::Certificate;

use crate::books::{Asked, Books, json_response, rfc3339};
use crate::problem::Problem;

/// How long a client waits before it asks for renewal information again:
/// six hours (RFC 9773 section 4.3, `Retry-After`).
const ASK_AGAIN: u32 = 6 * 3_600;

impl Books {
    /// `GET renewalInfo/<identifier>`: the window the certificate is
    /// renewed in — two thirds to three quarters of its life, the moment
    /// every Xmip reader renews at — and, for one revoked, a window already
    /// passed, so its client renews at once.
    pub(crate) fn renewal_info(&self, identifier: &str) -> Result<Response, Problem> {
        let (authority, serial) =
            renewal::halves(identifier).map_err(|refused| Problem::malformed(refused.message))?;
        let own = Certificate::first(self.authority.anchor())?;
        let ours = authority == provision::key_identifier(&own.public_key_info)?;
        let register = self.authority.issuer().register();
        let found = register
            .filter(|_| ours)
            .and_then(|kept| kept.find(&codec::hex::encode(&serial)).ok())
            .ok_or_else(|| Problem::new(404, "malformed", "this authority issued no such"))?;
        let (start, end) = match &found.revoked {
            Some(_) => {
                // Two hours ago to one: a window already passed.
                let now = provision::now();
                (now.saturating_sub(7_200), now.saturating_sub(3_600))
            }
            None => window(found.not_before, found.not_after),
        };
        let body = json!({
            "suggestedWindow": { "start": rfc3339(start), "end": rfc3339(end) },
        });
        Ok(json_response(200, &body).header(
            codec::header::RETRY_AFTER,
            ASK_AGAIN.format_into(&mut NumBuffer::new()),
        ))
    }

    /// A new order's `replaces` (RFC 9773 section 5): a certificate this
    /// authority issued, replaced once.
    pub(crate) fn replaces(&self, from: &Asked) -> Result<(), Problem> {
        let Some(identifier) = from.payload.get("replaces").and_then(Value::as_str) else {
            return Ok(());
        };
        let (_, serial) =
            renewal::halves(identifier).map_err(|refused| Problem::malformed(refused.message))?;
        let serial = codec::hex::encode(&serial).to_ascii_uppercase();
        let issued = self
            .authority
            .issuer()
            .register()
            .is_some_and(|register| register.find(&serial).is_ok());
        if !issued {
            return Err(Problem::malformed(format!(
                "the order replaces {identifier}, which this authority did not issue"
            )));
        }
        if !self.state().replaced.insert(serial) {
            return Err(Problem::new(
                409,
                "alreadyReplaced",
                format!("{identifier} was replaced by an order already"),
            ));
        }
        Ok(())
    }

    /// `revokeCert` signed by an account: one this authority issued the
    /// certificate to.
    pub(crate) fn revoke_by_account(&self, from: &Asked) -> Result<Response, Problem> {
        let (der, read, reason) = asked(&from.payload)?;
        if self.ordered_by(&read.serial_hex()) != Some(from.account) {
            return Err(Problem::unauthorized(
                "this account was not issued the certificate",
            ));
        }
        self.revoked(&der, &read, reason)
    }

    /// `revokeCert` signed by the certificate's own key.
    pub(crate) fn revoke_by_key(&self, signed: &Signed, key: &Key) -> Result<Response, Problem> {
        if !signed.verified_by(key) {
            return Err(Problem::unauthorized("the signature is not the key's"));
        }
        let (der, read, reason) = asked(&signed.json()?)?;
        let point = tls::certificate::point_of(&read.public_key_info)?;
        if key.point() != Some(point.as_slice()) {
            return Err(Problem::unauthorized(
                "the request is signed by another key than the certificate's",
            ));
        }
        self.revoked(&der, &read, reason)
    }

    /// The certificate presented, `der`, revoked in the register and listed
    /// at once: only where it is, byte for byte, the one this authority
    /// signed under its serial (`Register::issued`), so a serial alone never
    /// stands for a certificate. Until 2026-12-06 the serial alone was read:
    /// a certificate of any signer, carrying a serial seen on the premises
    /// and the key that signed the request, revoked the node's certificate
    /// of that serial (the code review of 2026-12-06).
    fn revoked(&self, der: &[u8], read: &Certificate, reason: Reason) -> Result<Response, Problem> {
        let serial = read.serial_hex();
        let issuer = self.authority.issuer();
        let signed = issuer
            .register()
            .and_then(|register| register.issued(&serial).ok());
        if signed.as_deref() != Some(der) {
            return Err(Problem::unauthorized(
                "the certificate is not one this authority signed, as it signed it",
            ));
        }
        match issuer.revoke(&serial, reason, provision::now()) {
            Ok(_) => Ok(Response::new(200)),
            Err(refused) if refused.message.contains("revoked already") => {
                Err(Problem::new(400, "alreadyRevoked", refused.message))
            }
            Err(refused) => Err(Problem::malformed(refused.message)),
        }
    }
}

/// The certificate a `revokeCert` names, as sent and as read, and the
/// reason it gives, held to the reasons this authority revokes for.
fn asked(payload: &Value) -> Result<(Vec<u8>, Certificate, Reason), Problem> {
    let der = payload
        .get("certificate")
        .and_then(Value::as_str)
        .ok_or_else(|| Problem::malformed("revokeCert names the certificate"))
        .and_then(|text| {
            codec::base64::decode_url(text).map_err(|failure| Problem::malformed(failure.message))
        })?;
    let reason = match payload.get("reason").and_then(Value::as_u64) {
        None => Reason::Unspecified,
        Some(code) => Reason::of_code(code)
            .map_err(|refused| Problem::new(400, "badRevocationReason", refused.message))?,
    };
    let read = Certificate::read(&der)?;
    Ok((der, read, reason))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use acme::signed::{Signer, sign};
    use jose::jwk::Key;
    use net::http::{Request, Response};
    use provision::{KeyPair, Purpose};
    use serde_json::json;
    use tls::certificate::Certificate;

    use crate::Authority;
    use crate::books::{Books, Policy};

    /// Where the books say they are reached.
    const BASE: &str = "https://ca.example";

    /// `books`' answer to a `revokeCert` for `der`, signed by `key` itself.
    fn revoke(books: &Books, key: &KeyPair, der: &[u8]) -> Response {
        let given = books.answer(&Request::new("GET", "/new-nonce"));
        let nonce = given
            .headers
            .iter()
            .find(|(name, _)| name == "Replay-Nonce")
            .map(|(_, value)| value.clone())
            .expect("the answer should carry a nonce");
        let jwk = Key::p256_point(None, key.point()).expect("the point should be a JWK");
        let payload = json!({ "certificate": codec::base64::encode_url_unpadded(der) });
        let url = format!("{BASE}/revoke-cert");
        let body = sign(key, &Signer::Key(jwk), &nonce, &url, Some(&payload))
            .expect("the request should sign");
        books.answer(&Request::new("POST", "/revoke-cert").body(&body))
    }

    /// `der` with the key `from` it holds swapped for `to`, as anyone who
    /// saw the certificate can make it: its serial and every other byte
    /// kept, its signature no longer the authority's.
    fn swapped(der: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        assert_eq!(from.len(), to.len(), "two P-256 keys, alike in length");
        let at = der
            .windows(from.len())
            .position(|window| window == from)
            .expect("the certificate should hold the key");
        let mut forged = der.to_vec();
        forged[at..at + to.len()].copy_from_slice(to);
        forged
    }

    /// Until 2026-12-06 the forged certificate below revoked the node's.
    #[test]
    fn a_certificate_under_a_serial_this_authority_signed_is_revoked_only_as_it_was_signed() {
        let place = file::temporary::Folder::new("internal-ca-revoke");
        let now = provision::now();
        let authority = Authority::kept(&place, "Revoking Root", now, 86_400)
            .expect("the authority should be kept");
        let node = KeyPair::generate().expect("the node's key should generate");
        let names = ["node-1.example".to_string()];
        let chain = authority
            .issue(
                &node.public_key_info(),
                &names,
                Purpose::Node,
                now,
                now + 3_600,
            )
            .expect("the certificate should issue");
        let der = codec::pem::decode("CERTIFICATE", &chain)
            .expect("the chain should be PEM")
            .remove(0);
        let serial = Certificate::read(&der)
            .expect("the certificate should read")
            .serial_hex();
        let policy = Policy {
            lifetime: 3_600,
            challenge_port: 80,
            nodes: names.to_vec(),
            dns: None,
        };
        let books = Books::new(BASE.to_string(), Arc::new(authority), policy);
        let revoked_now = || {
            let register = books
                .authority
                .issuer()
                .register()
                .expect("the authority should keep a register");
            register
                .find(&serial)
                .expect("the certificate should be in the register")
                .revoked
                .is_some()
        };

        let thief = KeyPair::generate().expect("the thief's key should generate");
        let forged = swapped(&der, &node.public_key_info(), &thief.public_key_info());
        assert_eq!(
            Certificate::read(&forged)
                .expect("the forged certificate should read")
                .serial_hex(),
            serial
        );
        let refused = revoke(&books, &thief, &forged);
        assert_eq!(
            refused.status,
            403,
            "{}",
            String::from_utf8_lossy(&refused.body)
        );
        assert!(!revoked_now(), "the node's certificate stands");

        let revoked = revoke(&books, &node, &der);
        assert_eq!(
            revoked.status,
            200,
            "{}",
            String::from_utf8_lossy(&revoked.body)
        );
        assert!(revoked_now(), "revoked by its own key, as it was signed");
    }
}
