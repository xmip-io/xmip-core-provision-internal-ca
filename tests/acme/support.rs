//! What the tests share: a place on disk, a free port, settings read as a
//! node's configuration would give them, and a DNS zone in memory that a
//! provider's writer and the authority's lookup both reach.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use acme::DnsWriter;
use file::temporary::Folder;
use provision::Configured;
use xcore::lock::Locked;
use xcore::settings::{Settings, given};
use xmip_core_provision_internal_ca::DnsLookup;

/// A fresh folder of its own, removed on drop.
pub(crate) struct Place(pub(crate) Folder);

impl Place {
    pub(crate) fn new() -> Self {
        Self(Folder::new("provision-internal-ca"))
    }
}

/// The address `localhost` resolves to first, which a connection to it
/// tries first: listening there, nothing waits on the refusal of another.
pub(crate) fn loopback(port: u16) -> String {
    use std::net::ToSocketAddrs;
    let mut first = ("localhost", port)
        .to_socket_addrs()
        .expect("localhost should resolve")
        .next()
        .expect("localhost should resolve to an address");
    first.set_port(port);
    first.to_string()
}

/// A port on [`loopback`] no one holds (`net::fixture::unheld_on`).
pub(crate) fn free_port() -> u16 {
    let first: std::net::SocketAddr = loopback(0)
        .parse()
        .expect("the loopback should be an address");
    net::fixture::unheld_on(first.ip()).port()
}

/// `[provision.<purpose>]` as `written`, each key and its text, read
/// against `sources`.
pub(crate) fn configured(
    purpose: &str,
    written: &[(&str, &str)],
    sources: &[&'static Settings],
) -> Result<Configured, xcore::settings::Refused> {
    let settings: Vec<_> = written
        .iter()
        .map(|&(key, value)| given(key, value))
        .collect();
    provision::read(purpose, &settings, sources)
}

/// A zone held in memory: TXT records by name, taken whether or not a
/// thread panicked under its lock (`xcore::lock`).
#[derive(Default)]
pub(crate) struct Zone(Mutex<HashMap<String, Vec<String>>>);

impl Zone {
    pub(crate) fn count(&self) -> usize {
        self.0.locked().values().map(Vec::len).sum()
    }
}

impl DnsWriter for Zone {
    fn publish(&self, name: &str, value: &str) -> provision::Result<()> {
        self.0
            .locked()
            .entry(name.to_string())
            .or_default()
            .push(value.to_string());
        Ok(())
    }

    fn withdraw(&self, name: &str, value: &str) -> provision::Result<()> {
        let mut zone = self.0.locked();
        if let Some(values) = zone.get_mut(name) {
            values.retain(|held| held != value);
        }
        drop(zone);
        Ok(())
    }
}

impl DnsLookup for Zone {
    fn txt(&self, name: &str) -> provision::Result<Vec<String>> {
        Ok(self.0.locked().get(name).cloned().unwrap_or_default())
    }
}

/// The zone as both halves.
pub(crate) fn zone() -> (Arc<Zone>, Arc<dyn DnsWriter>, Arc<dyn DnsLookup>) {
    let zone = Arc::new(Zone::default());
    let writer = Arc::clone(&zone) as Arc<dyn DnsWriter>;
    let lookup = Arc::clone(&zone) as Arc<dyn DnsLookup>;
    (zone, writer, lookup)
}
