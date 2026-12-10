//! A node obtains its certificate by ACME from the cluster's authority, in
//! process and offline, and presents it on mutual TLS: open problem 27's
//! `identity-local`, without step-ca.

#[cfg(test)]
mod premises;
#[cfg(test)]
mod support;
#[cfg(test)]
mod third_party;

use std::path::Path;

use acme::Acme;
use help::{authority, client, mutual};
use internal_ca::InternalCa;
use provision::{Provisioned, Provisioner, Purpose, Source};
use support::{Place, configured, free_port, zone};
use xcore::settings::given;
use xmip_core_provision_internal_ca as internal_ca;

/// The name every certificate here is for: the loopback host, which the
/// authority's http-01 check and the TLS client both reach, and the
/// cluster's one node, which the authority issues to alone.
const HOST: &str = "localhost";

/// What the tests share, under the tests' rules: a helper's panic is the
/// failure of the test that called it.
#[cfg(test)]
mod help {
    use std::io::{Read, Write};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use acme::{Acme, DnsWriter, Listening};
    use provision::Provisioned;
    use xcore::settings::given;
    use xmip_core_provision_internal_ca::{self as internal_ca, DnsLookup, InternalCa, Serving};

    use super::HOST;
    use super::support::{configured, loopback};

    /// The authority, kept in `place`, served on loopback.
    pub(super) fn authority(
        place: &Path,
        dns: Option<Arc<dyn DnsLookup>>,
        port: u16,
    ) -> (InternalCa, Serving) {
        let read = provision::read(
            "node",
            &[
                given("source", internal_ca::TECHNOLOGY),
                given("names", HOST),
                given("lifetime", "24h"),
                given("authority_lifetime", "720h"),
                (
                    "challenge_port".to_string(),
                    xcore::settings::Given::Integer(i64::from(port)),
                ),
            ],
            &[internal_ca::SETTINGS],
        )
        .expect("the authority's settings should read");
        let ca = InternalCa::configured(&read.settings);
        let names = vec![HOST.to_string()];
        let serving = ca
            .serve(place, &loopback(0), &names, &names, dns)
            .expect("the authority should serve ACME");
        (ca, serving)
    }

    /// A node's ACME source pointed at `serving`, its anchor written beside
    /// it.
    pub(super) fn client(
        place: &Path,
        serving: &Serving,
        ca: &InternalCa,
        keep: &Path,
        challenge: (&str, u16),
        dns: Option<Arc<dyn DnsWriter>>,
    ) -> Acme {
        let anchor = ca
            .authority(keep, &[HOST.to_string()])
            .expect("the authority should be kept");
        std::fs::write(place.join("anchor.pem"), anchor.anchor()).expect("the anchor should write");
        let listen = loopback(challenge.1);
        let read = configured(
            "node",
            &[
                ("source", acme::TECHNOLOGY),
                ("directory", serving.directory()),
                ("names", HOST),
                ("challenge", challenge.0),
                ("challenge_listen", &listen),
                ("anchors", "anchor.pem"),
                ("validation_wait", "10s"),
            ],
            &[acme::SETTINGS, internal_ca::SETTINGS],
        )
        .expect("the node's settings should read");
        Acme::configured(&read.settings, place, dns).expect("ACME should be configured")
    }

    /// Both certificates presented and verified in one mutual TLS
    /// handshake.
    pub(super) fn mutual(server: &Provisioned, client: &Provisioned) {
        let identity = |held: &Provisioned| {
            tls::Identity::from_pem(
                held.chain.as_bytes(),
                held.key.as_bytes(),
                held.anchors.as_deref().unwrap_or_default().as_bytes(),
            )
            .expect("the identity should form")
        };
        let wait = Duration::from_secs(5);
        let config = Arc::new(
            identity(server)
                .server()
                .expect("the server configuration should form"),
        );
        let (heard, hearing) = std::sync::mpsc::channel();
        let serving = Listening::start(&loopback(0), "mutual", move |connection| {
            let tcp = connection.tcp;
            let Ok(()) = tcp.set_read_timeout(Some(wait)) else {
                return;
            };
            let Ok(mut stream) = tls::server(tcp, Arc::clone(&config)) else {
                return;
            };
            // What this side does not manage is what the client below fails
            // on.
            let mut asked = [0; 4];
            if stream.read_exact(&mut asked).is_ok()
                && stream.write_all(b"pong").is_ok()
                && stream.flush().is_ok()
            {
                heard
                    .send(asked)
                    .expect("the test should be hearing until it has heard");
            }
        })
        .expect("the serving should listen");
        let config = Arc::new(
            identity(client)
                .client()
                .expect("the client configuration should form"),
        );
        let tcp = net::connect(serving.address(), Some(wait)).expect("the connection should open");
        let mut stream =
            tls::client_with(HOST, tcp, config).expect("the client should complete TLS");
        stream.write_all(b"ping").expect("the ping should write");
        let mut answer = [0; 4];
        stream
            .read_exact(&mut answer)
            .expect("the answer should read");
        assert_eq!(&answer, b"pong");
        assert_eq!(
            &hearing
                .recv_timeout(wait)
                .expect("the server should hear the ping"),
            b"ping"
        );
        serving.stop().expect("the serving should stop");
    }
}

#[test]
fn a_node_obtains_its_certificate_by_http_01_and_presents_it_on_mutual_tls() {
    let (authority_place, node_place) = (Place::new(), Place::new());
    let port = free_port();
    let (ca, serving) = authority(&authority_place.0, None, port);
    let source = client(
        &node_place.0,
        &serving,
        &ca,
        &authority_place.0,
        ("http-01", port),
        None,
    );

    let started = std::time::Instant::now();
    let names = vec![HOST.to_string()];
    let mut provisioner = Provisioner::new(
        Box::new(source),
        Purpose::Node,
        names.clone(),
        node_place.0.join("node"),
    );
    assert!(
        provisioner
            .refresh(provision::now())
            .expect("a certificate should be obtained")
    );
    let obtained = provisioner
        .held()
        .expect("a certificate should be held")
        .clone();
    eprintln!("obtained by ACME in {:?}", started.elapsed());
    assert!(obtained.chain.contains("BEGIN CERTIFICATE"));
    assert_eq!(obtained.not_after - obtained.not_before, 24 * 3600);
    assert!(std::fs::metadata(node_place.0.join("node").join("account.key")).is_ok());

    // The authority's own node issues itself directly; the two present
    // their certificates to each other.
    let order = provision::Order {
        purpose: Purpose::Node,
        names: &names,
        keep: &authority_place.0,
    };
    let direct = ca
        .obtain(&order)
        .expect("the certificate should issue directly");
    mutual(&obtained, &direct);
}

#[test]
fn a_node_obtains_its_certificate_by_dns_01_and_its_records_are_withdrawn() {
    let (authority_place, node_place) = (Place::new(), Place::new());
    let (records, writer, lookup) = zone();
    let (ca, serving) = authority(&authority_place.0, Some(lookup), free_port());
    let source = client(
        &node_place.0,
        &serving,
        &ca,
        &authority_place.0,
        ("dns-01", free_port()),
        Some(writer),
    );
    let names = vec![HOST.to_string()];
    let order = provision::Order {
        purpose: Purpose::Node,
        names: &names,
        keep: &node_place.0,
    };
    let obtained = source
        .obtain(&order)
        .expect("the certificate should be obtained by dns-01");
    assert!(obtained.anchors.is_some());
    assert_eq!(records.count(), 0, "the challenge records are withdrawn");
}

#[test]
fn a_certificate_is_renewed_at_two_thirds_of_its_life_and_not_before() {
    let (authority_place, node_place) = (Place::new(), Place::new());
    let port = free_port();
    let (ca, serving) = authority(&authority_place.0, None, port);
    let source = client(
        &node_place.0,
        &serving,
        &ca,
        &authority_place.0,
        ("http-01", port),
        None,
    );
    let mut provisioner = Provisioner::new(
        Box::new(source),
        Purpose::Node,
        vec![HOST.to_string()],
        node_place.0.join("node"),
    );
    let now = provision::now();
    assert!(
        provisioner
            .refresh(now)
            .expect("the first certificate should be obtained")
    );
    let first = provisioner
        .held()
        .expect("a certificate should be held")
        .clone();
    assert_eq!(first.renew_at(), first.not_before + 16 * 3600);
    assert!(
        !provisioner
            .refresh(first.renew_at() - 1)
            .expect("a refresh before due should succeed")
    );
    assert!(
        provisioner
            .refresh(first.renew_at())
            .expect("the certificate should renew")
    );
    assert_ne!(
        provisioner
            .held()
            .expect("a certificate should be held")
            .chain,
        first.chain
    );

    // A provisioner started again reads what the place keeps.
    let again = Provisioned::read(&node_place.0.join("node"))
        .expect("the node's place should read")
        .expect("a generation should be kept");
    assert_eq!(
        again.chain,
        provisioner
            .held()
            .expect("a certificate should be held")
            .chain
    );
}

#[test]
fn a_challenge_nobody_answers_is_refused_with_the_authoritys_reason() {
    let (authority_place, node_place) = (Place::new(), Place::new());
    let (ca, serving) = authority(&authority_place.0, None, free_port());
    // The node answers on one port and the authority asks on another.
    let source = client(
        &node_place.0,
        &serving,
        &ca,
        &authority_place.0,
        ("http-01", free_port()),
        None,
    );
    let names = vec![HOST.to_string()];
    let order = provision::Order {
        purpose: Purpose::Node,
        names: &names,
        keep: &node_place.0,
    };
    let refused = source
        .obtain(&order)
        .expect_err("an order nothing answers should fail");
    assert!(refused.message.contains("invalid"), "{refused}");
    assert!(refused.message.contains("http-01"), "{refused}");
}

#[test]
fn an_acme_source_without_its_directory_is_refused_naming_it() {
    let refused = configured(
        "receive",
        &[("source", acme::TECHNOLOGY), ("names", HOST)],
        &[acme::SETTINGS],
    )
    .expect_err("settings without a directory should be refused");
    assert!(refused.to_string().contains("\"directory\""), "{refused}");
    let dns = configured(
        "receive",
        &[
            ("source", acme::TECHNOLOGY),
            ("names", HOST),
            ("directory", "https://acme.example/directory"),
            ("challenge", "dns-01"),
        ],
        &[acme::SETTINGS],
    )
    .expect("the settings should read");
    let refused = Acme::configured(&dns.settings, Path::new("."), None)
        .expect_err("dns-01 without a writer should be refused");
    assert!(refused.message.contains("DNS writer"), "{refused}");
}

#[test]
fn a_persons_request_signed_by_the_authority_is_presented_on_mutual_tls_to_its_node() {
    let place = Place::new();
    let names = vec![HOST.to_string()];
    let read = provision::read(
        "node",
        &[
            given("source", internal_ca::TECHNOLOGY),
            given("names", HOST),
            given("lifetime", "24h"),
            given("authority_lifetime", "720h"),
        ],
        &[internal_ca::SETTINGS],
    )
    .expect("the authority's settings should read");
    let ca = InternalCa::configured(&read.settings);
    let order = provision::Order {
        purpose: Purpose::Node,
        names: &names,
        keep: &place.0,
    };
    let node = ca
        .obtain(&order)
        .expect("the node's own certificate should issue");

    let asked =
        provision::operator::request("alice@example.org").expect("the request should be made");
    let der = codec::pem::decode(provision::operator::REQUEST_LABEL, &asked.request)
        .expect("the request should be PEM")
        .remove(0);
    let authority = ca
        .authority(&place.0, &names)
        .expect("the authority should be kept");
    let now = provision::now();
    let chain = authority
        .sign(&der, Purpose::Operator, now, now + 3600)
        .expect("the request should be signed");
    let person = Provisioned::new(chain, asked.key, Some(authority.anchor().to_string()))
        .expect("the person's chain and key should be held");
    mutual(&node, &person);

    let refused = authority
        .sign(&der, Purpose::Node, now, now + 3600)
        .expect_err("a person should be refused as a node");
    assert!(refused.message.contains("no DNS name"), "{refused}");
}
