//! The authority served over ACME, so every node of the cluster obtains its
//! certificate by the one protocol it would use against any authority.
//!
//! HTTPS through Xmip's own TLS, the server presenting a certificate the
//! authority issued itself for the names it is reached by; a node trusts it
//! through the anchor it already holds. One connection a request, the
//! connections answered side by side, each within one deadline in all, its
//! handshake, request and answer (`acme::Listening`).

use std::borrow::Cow;
use std::io::BufReader;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

use acme::{Connection, Listening};
use net::http::{Response, read_request_or_refuse, write_response};
use provision::{KeyPair, ProvisionError, Purpose, Result};
use tls::bounded::{Exchange, handshaken_by};

use crate::Authority;
use crate::books::{Books, Policy};

/// The authority's ACME server, answering until stopped
/// ([`Serving::stop`]) or dropped.
#[derive(Debug)]
pub struct Serving {
    directory: String,
    listening: Listening,
}

impl Serving {
    /// Serve `authority` on `listen`, reached by `names` — the first is the
    /// host in its URLs, and the server presents a certificate for all —
    /// under `policy`.
    ///
    /// # Errors
    ///
    /// Where `listen` cannot be bound or the server's own certificate
    /// cannot be issued.
    pub fn start(
        authority: Arc<Authority>,
        listen: &str,
        names: &[String],
        policy: Policy,
    ) -> Result<Self> {
        let host = names
            .first()
            .ok_or_else(|| ProvisionError::new("the ACME server is reached by a name"))?;
        let key = KeyPair::generate()?;
        let now = provision::now();
        let chain = authority.issue(
            &key.public_key_info(),
            names,
            Purpose::Receive,
            now,
            now.saturating_add(policy.lifetime),
        )?;
        let config = tls::server_config(chain.as_bytes(), key.pem().as_bytes())
            .map(Arc::new)
            .map_err(|failure| ProvisionError::new(failure.message))?;
        let listener = TcpListener::bind(listen).map_err(|failure| {
            ProvisionError::new(format!(
                "the ACME server cannot listen on {listen}: {failure}"
            ))
        })?;
        let port = listener
            .local_addr()
            .map_err(|failure| ProvisionError::new(format!("the bound address: {failure}")))?
            .port();
        let books = Arc::new(Books::new(
            format!("https://{host}:{port}"),
            authority,
            policy,
        ));
        let directory = books.directory();
        let listening = Listening::on(
            listener,
            "the cluster authority's ACME",
            move |connection| {
                answer(&connection, &config, &books);
            },
        )?;
        Ok(Self {
            directory,
            listening,
        })
    }

    /// The directory's URL, which a node names as its ACME directory.
    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }

    /// The address it listens on.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.listening.address()
    }

    /// Stop serving, every connection in progress ended and joined
    /// (`acme::Listening::stop`).
    ///
    /// # Errors
    ///
    /// Where a thread serving the authority panicked.
    pub fn stop(self) -> Result<()> {
        self.listening.stop()
    }
}

/// One connection: the handshake, one request, its answer, `400` where
/// HTTP refuses the request; all of it within the connection's deadline,
/// and ended where its listener stops.
fn answer(connection: &Connection, config: &Arc<tls::ServerConfig>, books: &Books) {
    let Ok(tcp) = connection.tcp.try_clone() else {
        return;
    };
    let Ok(mut guarded) = tls::server(tcp, Arc::clone(config)) else {
        return;
    };
    if handshaken_by(&mut guarded, connection.until, &connection.reads).is_err() {
        return;
    }
    let mut exchange = Exchange::until(&mut guarded, connection.until, &connection.reads);
    let Ok(Some(request)) = read_request_or_refuse(&mut BufReader::new(&mut exchange)) else {
        return;
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "an answer that fails is what the asking node sees; it asks again"
    )]
    let _ = write_response(&mut exchange, &books.answer(&request));
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the answer is written; a close that fails ends the connection all the same"
    )]
    let _ = exchange.close();
}

/// What the authority publishes, as `GET` answers it: its revocation list
/// at `/crl`, DER, and its certificate at `/authority.cer`, DER, and
/// `/authority.pem`, PEM — the addresses its leaves name, fetched by every
/// verifier on the premises; `None` for any other path.
pub(crate) fn published(authority: &Authority, path: &str) -> Option<Response> {
    let anchor = || {
        codec::pem::decode("CERTIFICATE", authority.anchor())
            .ok()
            .and_then(|mut blocks| blocks.pop())
    };
    let (kind, body) = match path {
        provision::CRL_PATH => (
            "application/pkix-crl",
            Cow::Owned(authority.issuer().revocation_list(provision::now()).ok()?),
        ),
        provision::AUTHORITY_PATH => ("application/pkix-cert", Cow::Owned(anchor()?)),
        "/authority.pem" => (
            "application/x-pem-file",
            Cow::Borrowed(authority.anchor().as_bytes()),
        ),
        _ => return None,
    };
    Some(
        Response::new(200)
            .header(codec::header::CONTENT_TYPE, kind)
            .body(&body),
    )
}

/// The authority's plain-HTTP publication, answering until stopped
/// ([`Publishing::stop`]) or dropped: what
/// [`published`] answers and nothing else, for a verifier that fetches a
/// revocation list before it trusts any TLS (RFC 5280 section 4.2.1.13).
#[derive(Debug)]
pub struct Publishing {
    listening: Listening,
}

impl Publishing {
    /// Publish `authority` on `listen`.
    ///
    /// # Errors
    ///
    /// Where `listen` cannot be bound.
    pub fn start(authority: Arc<Authority>, listen: &str) -> Result<Self> {
        let listening = Listening::start(
            listen,
            "the cluster authority's publication",
            move |connection| {
                let mut bounded = connection.bounded();
                let mut reading = BufReader::new(&mut bounded);
                let Ok(Some(request)) = read_request_or_refuse(&mut reading) else {
                    return;
                };
                let answer = (request.method == "GET")
                    .then(|| published(&authority, &request.path))
                    .flatten()
                    .unwrap_or_else(|| Response::new(404));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "an answer that fails is what the verifier sees; it fetches again"
                )]
                let _ = write_response(reading.get_mut(), &answer);
            },
        )?;
        Ok(Self { listening })
    }

    /// The address it listens on.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.listening.address()
    }

    /// Stop publishing, every connection in progress ended and joined
    /// (`acme::Listening::stop`).
    ///
    /// # Errors
    ///
    /// Where a thread publishing the authority panicked.
    pub fn stop(self) -> Result<()> {
        self.listening.stop()
    }
}
