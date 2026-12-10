//! The accounts the authority's ACME server keeps, and who ordered what.
//!
//! Accounts outlive the server: each is kept in the authority's folder,
//! `acme/accounts/<n>.json`, so a client on the premises — Xmip's own or a
//! third party's — keeps its account across a restart of the node that
//! serves; and each certificate an account was issued is noted beside it,
//! `acme/ordered/<serial>`, so the account may revoke it after one.

use std::fmt::NumBuffer;
use std::path::Path;

use jose::jwk::Key;
use serde_json::Value;

use crate::books::Books;
use crate::problem::Problem;

/// The folder accounts are kept in, beneath the ACME service's.
pub(crate) const ACCOUNTS: &str = "accounts";
/// The folder the account each certificate was ordered by is noted in.
const ORDERED: &str = "ordered";

impl Books {
    /// Keep the account `index`, its key, so it outlives the server.
    pub(crate) fn keep_account(&self, index: usize, key: &Key) -> Result<(), Problem> {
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
pub(crate) fn read_accounts(folder: &Path) -> Vec<Key> {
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
