# xmip-core-provision-internal-ca

The cluster's own certificate authority. A technology of
[xmip-core-provision](https://github.com/xmip-io/xmip-core-provision).

## What it does

- **Issues node certificates** for server and client authentication both,
  which mutual TLS between nodes needs (ADR-0063 clause 1) and a public
  authority no longer gives: Let's Encrypt has issued server authentication
  alone since 2026-07-08 (ADR-0033, amendment 2026-10-13).
- **Keeps its root** — a P-256 key and its self-signed certificate,
  `authority.key` and `authority.pem` — in the purpose's place; that
  certificate is the anchor every node trusts. How it is made and kept is
  the capability's, `Issuer::kept_or_made`, which keeps a web host's
  authority on this machine the same way, `Issuer::named_or_made` signing
  that one anew where it names another than its caller asks: both are
  private files (`xmip-core-secret`'s `private_file`) in a private folder;
  the key is written first, never over one, then a certificate for
  whichever key is kept, so makers racing for one folder and a crash
  between the two alike leave a matching pair (ADR-0034, amendment
  2026-10-27). Beside them the capability's register keeps every
  certificate it signs and every revocation, and the list it publishes
  (`provision::register`).
- **Signs a person's request** (`Authority::sign`, ADR-0034, amendment
  2026-10-15): an operator's certificate, client authentication alone, its
  subject the person, once the request's signature verifies and the
  `operator` purpose admits what it asks. What is signed and how is the
  capability's `Issuer`, which the surfaces reach through the runtime's
  export over the folder this keeps the root in.
- **Serves ACME** (`Serving`), so every other node obtains its certificate by
  the one protocol it would use against any authority: it names the
  authority's directory and anchor as `acme` settings. The node holding the
  authority issues its own directly (`InternalCa`). `xmip-service` serves it
  where `[provision.node]` names `serve` (ADR-0034, amendment 2026-10-22):
  the premises' own ACME service, for any standard client a node of the
  cluster runs. It takes an order only where its first name, the
  certificate's subject, is one of the cluster's nodes, as the slice the
  serving node runs lists them (`[service] nodes`), and answers
  `rejectedIdentifier` to any other (ADR-0034, amendment 2026-12-06); until
  2026-12-06 it issued to any client that proved a name, a certificate
  Xmip Storage admitted as a node's. The directory
  names `revokeCert` and `renewalInfo` and needs no external account;
  accounts are kept in the authority's folder (`acme/accounts/`) and
  outlive a restart; orders and authorizations say when they expire, a day
  after they are placed, and are dropped then (`expiring`); an order's
  `replaces` (RFC 9773 section 5) is held to a certificate it issued, once.
  A nonce lives ten minutes and at most 4,096 are kept, the oldest giving
  way (`nonces`), so a client that asks for nonces and never uses them does
  not grow the server; a nonce gone answers `badNonce`, which a client meets
  by sending again with the fresh one that answer carries.
- **Answers when to renew** (RFC 9773, `renewals.rs`): `renewalInfo/<id>`
  suggests from two thirds to three quarters of a certificate's life, every
  six hours; a revoked one's window has passed, so its client renews at
  once.
- **Revokes** (`revokeCert`): by the account the certificate was issued to
  (`acme/ordered/<serial>`) or signed by the certificate's own key, into the
  authority's register and its list at once; the certificate presented is
  held byte for byte to the one the register keeps under its serial
  (`Register::issued`), so a serial alone never stands for one. Until
  2026-12-06 a certificate of any signer carrying a serial seen on the
  premises, with the key that signed the request, revoked the node's.
- **Publishes** (`Publishing`, `publish`): its revocation list at `/crl` and
  its certificate at `/authority.cer` and `/authority.pem`, over plain HTTP,
  the addresses every leaf names where `published_at` is set; the same three
  answer over its ACME service's HTTPS too.
- **Validates** http-01 on the port it is configured with
  (`challenge_port`, 80 unless said) and dns-01 through a `DnsLookup` it is
  given, or by asking the DNS server on the premises `dns_server` names over
  UDP (`Resolver`, RFC 1035); an answer cut short is refused, TCP not built.

It rides on `xmip-core-provision-acme` as its carrier (ADR-0044 clause 1):
the signed requests and the objects it reads are the ones the client writes,
and an account's key, kept as its JWK, is checked by the estate's one JOSE
(`xmip-core-library-jose`). Nothing here reaches beyond the cluster
(ADR-0045).

## The cluster's authority on the premises

Xmip runs with no internet (ADR-0045), and its certificates still come by
ACME: the cluster's own authority is the premises' own ACME service
(ADR-0034, amendment 2026-10-22). Nothing in Xmip ships an authority for
production; the authority is yours, kept in a folder you choose, and an
`acme` source may name any other directory on the premises instead. Set it
up once, on the machine that will keep it:

```powershell
xmip certificate --authority D:\Xmip\authority --cluster CL1 --publish http://ca.xmip.test:8080
```

or `New-XmipCertificate -Authority D:\Xmip\authority -Cluster CL1 -Publish
http://ca.xmip.test:8080`. It answers with the authority's SHA-256: the
fingerprint every machine that comes to trust it compares by another way.
The node that keeps it serves ACME where its configuration says, and its
revocation list and certificate over plain HTTP at the address you
published, the one every certificate it signs names:

```toml
[provision.node]
source = "xmip-core-provision-internal-ca"
names = "ca.xmip.test"
lifetime = "2160h"                       # ninety days
authority_lifetime = "87600h"
authority = "D:/Xmip/authority"
serve = "0.0.0.0:14000"                  # ACME: https://ca.xmip.test:14000/directory
publish = "0.0.0.0:8080"                 # /crl and /authority.cer, plain HTTP
published_at = "http://ca.xmip.test:8080"
```

`xmip-service --listening` names both ports, so the environment opens them.
Any standard ACME client a node of the cluster runs uses it, for that node,
the node's name first — lego, the Go client, is proved against it with
renewal information (RFC 9773) and revocation, here for the node DS1, its
name as a host name writes it, `ds1`:

```powershell
$env:LEGO_CA_CERTIFICATES = 'D:\Xmip\authority.crt'   # --export --format pem wrote it
lego run --server https://ca.xmip.test:14000/directory --accept-tos `
    --email operator@example.org --domains ds1 --http
lego certificates revoke --server https://ca.xmip.test:14000/directory `
    --cert.name ds1 --reason 4
```

Inspect the authority, revoke from it, hand its anchor out and back it up:

```powershell
xmip certificate --inspect D:\Xmip\authority
xmip certificate --revoke 5B8E9CC6D36BF3DB --authority D:\Xmip\authority --reason keyCompromise
xmip certificate --export D:\Xmip\authority.cer --authority D:\Xmip\authority --format der
xmip certificate --export D:\Xmip\authority.crt --authority D:\Xmip\authority --format pem
xmip certificate --backup E:\backup\authority --authority D:\Xmip\authority
```

`Get-XmipCertificate -Authority D:\Xmip\authority` does the same, with
`-Revoke`, `-Export` and `-Backup`, and so does the desktop's Authority page.
The backup holds the authority's key: keep it as the key is kept.

**Handing the anchor out.** Each of these changes what a machine trusts, and
is that machine's owner's to run; Xmip runs none of them.

| where | how |
| --- | --- |
| Windows, one user | `certutil -user -addstore Root authority.cer`, or `Import-Certificate -FilePath authority.cer -CertStoreLocation Cert:\CurrentUser\Root` |
| Windows, the machine | the same into `Cert:\LocalMachine\Root`, in an elevated prompt |
| AlmaLinux, RHEL | copy `authority.crt` into `/etc/pki/ca-trust/source/anchors/`, then `update-ca-trust` |
| Debian, Ubuntu | copy `authority.crt` into `/usr/local/share/ca-certificates/`, then `update-ca-certificates` |
| Chrome, Edge on Windows | the Windows store above |
| Firefox | the enterprise policy `Certificates`, `Install` naming the file — on Linux the one way, since `ImportEnterpriseRoots` reads the Windows and macOS stores alone |
| Chrome on Linux | `certutil -d sql:$HOME/.local/share/pki/nssdb -A -t "C,," -n "Xmip CL1" -i authority.crt` |

**A node no network reaches the authority from.** Its certificate is
carried by hand, each step checking the file it is given and audited:

```powershell
# On the node: a fresh key that stays, and a request to carry.
xmip certificate --node RX1 --names RX1.xmip.test --out D:\Xmip\tls
# Where the authority is kept: its signature, its names, ninety days.
xmip certificate E:\RX1\node.csr --authority D:\Xmip\authority --names RX1,RX1.xmip.test --out E:\RX1\node.pem
# Back on the node: every signature, the key, the names, the anchor; then it is used.
xmip certificate E:\RX1\node.pem --import D:\Xmip\tls
```

`New-XmipCertificate -Node RX1 -Name RX1.xmip.test -Path D:\Xmip\tls`,
`New-XmipCertificate -Request E:\RX1\node.csr -Authority D:\Xmip\authority`
and `New-XmipCertificate -Import E:\RX1\node.pem -Path D:\Xmip\tls` are the
same three. The node says when its next request is due: at
`xmip:///CL1/node/RX1/certificate/operate`, Stressed and *renewal due* from
two thirds of its ninety days, which `xmip certificate --inspect
D:\Xmip\tls\node.pem` says too.

## Verification

Unit tests: a hundred thousand nonces asked for keep the store at its
bound; a nonce is taken once, and one past its lifetime not at all; an
order or authorization past its expiry is dropped and its number never
given again.

`tests/acme`, offline and in process: a node obtains its certificate by ACME
from the authority, by http-01 and by dns-01, and presents it on mutual TLS
to the authority's own node; a certificate is renewed at two thirds of its
life and not before; a challenge nobody answers is refused with the
authority's reason; an incomplete configuration is refused naming what is
missing; a person's request signed by the kept authority is presented on
mutual TLS to the authority's own node, and the same request is refused as a
node's. That is open problem 27's `identity-local`, without step-ca.
`tests/acme/premises.rs`: a client on the premises is told when to renew
by renewal information, revokes into the list fetched over plain HTTP, keeps
its account across a restart, and a stranger may not revoke.
`tests/acme/third_party.rs`: lego, the Go ACME client, run from where
`XMIP_ACME_LEGO` names it and SKIPPED otherwise, trusting the authority
through `LEGO_CA_CERTIFICATES` alone, obtains by http-01, is told by
renewal information it is not due, revokes, and renews at once. The
workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
