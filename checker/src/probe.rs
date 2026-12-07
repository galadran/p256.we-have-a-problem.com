//! One-shot TLS probe: send a ClientHello carrying key shares for X25519MLKEM768, secp384r1 and
//! x25519, and read which group the server picks. The handshake is never completed: the answer is
//! in the ServerHello (TLS 1.3) or the ServerKeyExchange (TLS 1.2), both sent in the clear.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use getrandom::SysRng;
use getrandom::rand_core::{Rng, UnwrapErr};
use ml_kem::MlKem768;
use ml_kem::kem::{Kem, KeyExport};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const X25519MLKEM768: u16 = 0x11EC;
pub const SECP384R1: u16 = 0x0018;
pub const X25519: u16 = 0x001D;
pub const SECP256R1: u16 = 0x0017;

const TLS13: u16 = 0x0304;
const TLS12: u16 = 0x0303;

/// Groups sent with a key share, in preference order.
const SHARE_GROUPS: [u16; 3] = [X25519MLKEM768, SECP384R1, X25519];
/// Groups listed in supported_groups without a key share. A server that insists on one of these
/// answers with a HelloRetryRequest naming it, which tells us what it wanted instead of an opaque
/// handshake_failure. Browsers list secp256r1 too.
const LISTED_ONLY_GROUPS: [u16; 1] = [SECP256R1];

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HANDSHAKE_BYTES: usize = 512 * 1024;

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// What the server's first flight told us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// Negotiated protocol version (0x0304 for TLS 1.3).
    pub version: u16,
    pub cipher: u16,
    /// Selected key exchange group. None for key exchanges without a named group (static RSA).
    pub group: Option<u16>,
    /// The server answered with a HelloRetryRequest: it wants `group`, for which we sent no share.
    pub hrr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    Dns(String),
    /// The name resolves only to addresses we refuse to connect to (private, loopback, ...).
    Blocked,
    Connect(u16, String),
    Timeout,
    Alert(u8),
    Protocol(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dns(e) => write!(f, "DNS lookup failed: {e}"),
            Self::Blocked => write!(f, "the name does not resolve to a public address"),
            Self::Connect(port, e) => write!(f, "could not connect on port {port}: {e}"),
            Self::Timeout => write!(f, "timed out"),
            Self::Alert(a) => write!(f, "the server refused the handshake (TLS alert: {})", alert_name(*a)),
            Self::Protocol(e) => write!(f, "unexpected response: {e}"),
        }
    }
}

/// The verdict shown to users, for a probed site or for a browser connecting to us.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// "pass" (ML-KEM hybrid), "moderate" (P-384, on any TLS version; shown as "Warning"), "fail"
    /// (anything else) or "error" (no answer).
    pub verdict: String,
    pub tls_version: Option<String>,
    pub group: Option<String>,
    pub group_id: Option<u16>,
    pub cipher: Option<String>,
    pub hrr: bool,
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

impl Report {
    /// Score a negotiated version and group. The same rule is used for sites and for browsers.
    pub fn new(version: u16, group: Option<u16>, cipher: Option<String>, hrr: bool) -> Self {
        let verdict = match group {
            Some(X25519MLKEM768) => "pass",
            Some(SECP384R1) => "moderate",
            _ => "fail",
        };
        let mut warnings = Vec::new();
        if version < TLS13 {
            let name = version_name(version);
            warnings.push(if group == Some(SECP384R1) {
                format!("P-384 was negotiated over {name}. Moving to the ML-KEM hybrid will need TLS 1.3 first.")
            } else {
                format!("{name} was negotiated. The ML-KEM hybrid needs TLS 1.3.")
            });
        }
        Self {
            verdict: verdict.into(),
            tls_version: Some(version_name(version)),
            group: Some(group.map_or_else(|| "none (static RSA key exchange)".into(), group_name)),
            group_id: group,
            cipher,
            hrr,
            warnings,
            error: None,
        }
    }

    pub fn error(e: &ProbeError) -> Self {
        Self {
            verdict: "error".into(),
            tls_version: None,
            group: None,
            group_id: None,
            cipher: None,
            hrr: false,
            warnings: Vec::new(),
            error: Some(e.to_string()),
        }
    }

    pub fn from_probe(r: &Result<Observed, ProbeError>) -> Self {
        match r {
            Ok(o) => Self::new(o.version, o.group, Some(cipher_name(o.cipher)), o.hrr),
            Err(e) => Self::error(e),
        }
    }
}

pub fn group_name(id: u16) -> String {
    match id {
        0x0017 => "P-256".into(),
        0x0018 => "P-384".into(),
        0x0019 => "P-521".into(),
        0x001D => "X25519".into(),
        0x001E => "X448".into(),
        0x0100..=0x0104 => "ffdhe (finite field Diffie-Hellman)".into(),
        0x11EB => "SecP256r1MLKEM768".into(),
        0x11EC => "X25519MLKEM768".into(),
        0x11ED => "SecP384r1MLKEM1024".into(),
        0x6399 => "X25519Kyber768Draft00".into(),
        other => format!("unknown group 0x{other:04x}"),
    }
}

pub fn version_name(v: u16) -> String {
    match v {
        0x0304 => "TLS 1.3".into(),
        0x0303 => "TLS 1.2".into(),
        0x0302 => "TLS 1.1".into(),
        0x0301 => "TLS 1.0".into(),
        0x0300 => "SSL 3.0".into(),
        other => format!("unknown version 0x{other:04x}"),
    }
}

/// Names in the style rustls prints, so sites and browsers read alike.
fn cipher_name(id: u16) -> String {
    let name = match id {
        0x1301 => "TLS13_AES_128_GCM_SHA256",
        0x1302 => "TLS13_AES_256_GCM_SHA384",
        0x1303 => "TLS13_CHACHA20_POLY1305_SHA256",
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xC009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC00A => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0x009C => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009D => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        other => return format!("0x{other:04x}"),
    };
    name.into()
}

fn alert_name(a: u8) -> String {
    match a {
        40 => "handshake_failure".into(),
        47 => "illegal_parameter".into(),
        70 => "protocol_version".into(),
        71 => "insufficient_security".into(),
        80 => "internal_error".into(),
        112 => "unrecognized_name".into(),
        other => format!("{other}"),
    }
}

/// Addresses the probe may connect to: public unicast only. Users choose the hostname, so
/// everything internal, link-local or otherwise special is refused.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            is_public_v6(v6)
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 carrier-grade NAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 protocol assignments
        || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15 benchmarking
        || o[0] >= 240) // reserved and broadcast
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Only global unicast, 2000::/3, minus the special ranges inside it.
    (s[0] & 0xE000) == 0x2000
        && !(s[0] == 0x2001 && s[1] == 0x0DB8) // documentation
        && !(s[0] == 0x2001 && s[1] < 0x0200) // 2001::/23 special purpose, including Teredo
        && s[0] != 0x2002 // 6to4, embeds an IPv4 address
}

/// Accept what a person might paste (a hostname, a URL, mixed case, a trailing dot) and return the
/// bare ASCII hostname. If a non-standard port (anything other than 443) is specified, it will be
/// appended to the hostname and separated with a colon `:`.
pub fn normalize_host(input: &str) -> Result<String, String> {
    let s = input.trim();
    if s.is_empty() || s.len() > 300 {
        return Err("enter a hostname, like example.com".into());
    }
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let url = url::Url::parse(&with_scheme).map_err(|_| "that does not look like a hostname".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("that does not look like a hostname".into());
    }
    match url.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if !d.contains('.') || d.len() > 253 {
                return Err("enter a full hostname, like example.com".into());
            }
            match url.port() {
                None | Some(443) => Ok(d),
                Some(p) => Ok(format!("{d}:{p}")),
            }
        }
        _ => Err("enter a hostname, not an IP address".into()),
    }
}

fn u8_block(out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.push(0);
    f(out);
    out[at] = (out.len() - at - 1) as u8;
}

fn u16_block(out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.extend_from_slice(&[0, 0]);
    f(out);
    let n = (out.len() - at - 2) as u16;
    out[at..at + 2].copy_from_slice(&n.to_be_bytes());
}

fn extension(out: &mut Vec<u8>, typ: u16, f: impl FnOnce(&mut Vec<u8>)) {
    out.extend_from_slice(&typ.to_be_bytes());
    u16_block(out, f);
}

fn put_u16s(out: &mut Vec<u8>, values: &[u16]) {
    for v in values {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Build the ClientHello record. Key shares are freshly generated and valid, so servers that
/// validate shares before answering behave as they would for a real client.
pub fn client_hello(sni: &str) -> Vec<u8> {
    let mut rng = UnwrapErr(SysRng);
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut x25519_hybrid = [0u8; 32];
    let mut x25519 = [0u8; 32];
    rng.fill_bytes(&mut random);
    rng.fill_bytes(&mut session_id);
    // Any 32 bytes are a valid X25519 public key.
    rng.fill_bytes(&mut x25519_hybrid);
    rng.fill_bytes(&mut x25519);
    let (_, mlkem) = MlKem768::generate_keypair();
    let mlkem = mlkem.to_bytes();
    #[allow(deprecated)]
    let p384 = p384::SecretKey::random(&mut rng).public_key().to_sec1_bytes();

    let mut body = Vec::with_capacity(2048);
    put_u16s(&mut body, &[TLS12]); // legacy_version
    body.extend_from_slice(&random);
    u8_block(&mut body, |b| b.extend_from_slice(&session_id));
    u16_block(&mut body, |b| {
        put_u16s(
            b,
            &[
                0x1301, 0x1302, 0x1303, // TLS 1.3
                0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, // ECDHE AEAD
                0xC009, 0xC013, 0xC00A, 0xC014, // ECDHE CBC
                0x009C, 0x009D, 0x002F, 0x0035, // static RSA, so such servers answer and score "fail"
            ],
        )
    });
    body.extend_from_slice(&[1, 0]); // compression: null
    u16_block(&mut body, |b| {
        extension(b, 0, |e| {
            u16_block(e, |l| {
                l.push(0); // host_name
                u16_block(l, |n| n.extend_from_slice(sni.as_bytes()));
            })
        });
        extension(b, 23, |_| {}); // extended_master_secret
        extension(b, 0xFF01, |e| e.push(0)); // renegotiation_info
        extension(b, 10, |e| {
            u16_block(e, |l| {
                put_u16s(l, &SHARE_GROUPS);
                put_u16s(l, &LISTED_ONLY_GROUPS);
            })
        });
        extension(b, 11, |e| e.extend_from_slice(&[1, 0])); // ec_point_formats: uncompressed
        extension(b, 16, |e| {
            u16_block(e, |l| {
                u8_block(l, |p| p.extend_from_slice(b"h2"));
                u8_block(l, |p| p.extend_from_slice(b"http/1.1"));
            })
        });
        extension(b, 13, |e| {
            u16_block(e, |l| {
                put_u16s(l, &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0603, 0x0201])
            })
        });
        extension(b, 43, |e| u8_block(e, |l| put_u16s(l, &[TLS13, TLS12])));
        extension(b, 45, |e| e.extend_from_slice(&[1, 1])); // psk_dhe_ke
        extension(b, 51, |e| {
            u16_block(e, |l| {
                put_u16s(l, &[X25519MLKEM768]);
                u16_block(l, |k| {
                    k.extend_from_slice(&mlkem);
                    k.extend_from_slice(&x25519_hybrid);
                });
                put_u16s(l, &[SECP384R1]);
                u16_block(l, |k| k.extend_from_slice(&p384));
                put_u16s(l, &[X25519]);
                u16_block(l, |k| k.extend_from_slice(&x25519));
            })
        });
    });

    let mut record = Vec::with_capacity(body.len() + 9);
    record.extend_from_slice(&[22, 3, 1]);
    record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    record.push(1); // ClientHello
    record.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    record.extend_from_slice(&body);
    record
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProbeError> {
        if self.0.len() < n {
            return Err(ProbeError::Protocol("truncated ServerHello".into()));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, ProbeError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ProbeError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
}

/// The groups a ClientHello carries key shares for, in order. `record` is the first TLS record
/// of a connection. None if it is not a complete, single-record ClientHello with a key_share
/// extension (a TLS 1.2-only client sends none).
pub fn client_key_share_groups(record: &[u8]) -> Option<Vec<u16>> {
    let parse = || -> Result<Option<Vec<u16>>, ProbeError> {
        let mut c = Cursor(record);
        let header = c.take(5)?;
        let mut c = Cursor(c.take(u16::from_be_bytes([header[3], header[4]]) as usize)?);
        if header[0] != 22 || c.u8()? != 1 {
            return Ok(None);
        }
        let len = c.take(3)?;
        let mut c = Cursor(c.take(u32::from_be_bytes([0, len[0], len[1], len[2]]) as usize)?);
        c.take(2 + 32)?; // legacy_version, random
        let n = c.u8()? as usize;
        c.take(n)?; // session id
        let n = c.u16()? as usize;
        c.take(n)?; // cipher suites
        let n = c.u8()? as usize;
        c.take(n)?; // compression methods
        let n = c.u16()? as usize;
        let mut exts = Cursor(c.take(n)?);
        while !exts.0.is_empty() {
            let typ = exts.u16()?;
            let n = exts.u16()? as usize;
            let mut data = Cursor(exts.take(n)?);
            if typ == 51 {
                let n = data.u16()? as usize;
                let mut shares = Cursor(data.take(n)?);
                let mut groups = Vec::new();
                while !shares.0.is_empty() {
                    groups.push(shares.u16()?);
                    let n = shares.u16()? as usize;
                    shares.take(n)?;
                }
                return Ok(Some(groups));
            }
        }
        Ok(None)
    };
    parse().ok().flatten()
}

fn is_ecdhe_suite(cipher: u16) -> bool {
    cipher >> 8 == 0xC0 || cipher == 0xCCA8 || cipher == 0xCCA9
}

/// Parse a ServerHello body. Returns what it says and whether the group is still to come in a
/// ServerKeyExchange (TLS 1.2 ECDHE).
fn parse_server_hello(body: &[u8]) -> Result<(Observed, bool), ProbeError> {
    let mut c = Cursor(body);
    let legacy_version = c.u16()?;
    let random = c.take(32)?;
    let sid_len = c.u8()? as usize;
    c.take(sid_len)?;
    let cipher = c.u16()?;
    c.u8()?; // compression
    let mut version = legacy_version;
    let mut group = None;
    if !c.0.is_empty() {
        let ext_len = c.u16()? as usize;
        let mut exts = Cursor(c.take(ext_len)?);
        while !exts.0.is_empty() {
            let typ = exts.u16()?;
            let len = exts.u16()? as usize;
            let mut data = Cursor(exts.take(len)?);
            match typ {
                43 => version = data.u16()?,
                51 => group = Some(data.u16()?),
                _ => {}
            }
        }
    }
    let hrr = random == HRR_RANDOM;
    if version >= TLS13 {
        if group.is_none() {
            return Err(ProbeError::Protocol("TLS 1.3 ServerHello without a key share".into()));
        }
        return Ok((Observed { version, cipher, group, hrr }, false));
    }
    Ok((Observed { version, cipher, group: None, hrr: false }, is_ecdhe_suite(cipher)))
}

/// Read the server's first flight until the selected group is known.
pub async fn read_server_flight<R: AsyncRead + Unpin>(r: &mut R) -> Result<Observed, ProbeError> {
    let closed = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => ProbeError::Protocol("the server closed the connection".into()),
        _ => ProbeError::Protocol(e.to_string()),
    };
    let mut handshake = Vec::new();
    let mut pos = 0;
    let mut hello: Option<Observed> = None;
    loop {
        let mut header = [0u8; 5];
        r.read_exact(&mut header).await.map_err(closed)?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[1] != 3 || len > 16384 + 2048 {
            return Err(ProbeError::Protocol("the server did not answer with TLS".into()));
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.map_err(closed)?;
        match header[0] {
            20 => continue,
            21 => return Err(ProbeError::Alert(body.get(1).copied().unwrap_or(0))),
            22 => handshake.extend_from_slice(&body),
            other => return Err(ProbeError::Protocol(format!("unexpected record type {other}"))),
        }
        if handshake.len() > MAX_HANDSHAKE_BYTES {
            return Err(ProbeError::Protocol("server flight too large".into()));
        }
        while handshake.len() - pos >= 4 {
            let typ = handshake[pos];
            let len = u32::from_be_bytes([0, handshake[pos + 1], handshake[pos + 2], handshake[pos + 3]]) as usize;
            if handshake.len() - pos - 4 < len {
                break;
            }
            let msg = &handshake[pos + 4..pos + 4 + len];
            pos += 4 + len;
            match (&mut hello, typ) {
                (None, 2) => {
                    let (observed, more) = parse_server_hello(msg)?;
                    if !more {
                        return Ok(observed);
                    }
                    hello = Some(observed);
                }
                (None, other) => {
                    return Err(ProbeError::Protocol(format!("expected ServerHello, got message {other}")));
                }
                // ServerKeyExchange for ECDHE: curve_type (3 = named_curve), then the group.
                (Some(o), 12) => {
                    if msg.len() >= 3 && msg[0] == 3 {
                        o.group = Some(u16::from_be_bytes([msg[1], msg[2]]));
                        return Ok(o.clone());
                    }
                    return Err(ProbeError::Protocol("unrecognised ServerKeyExchange".into()));
                }
                (Some(_), 14) => return Err(ProbeError::Protocol("ECDHE suite without a ServerKeyExchange".into())),
                (Some(_), _) => {}
            }
        }
    }
}

/// Probe a specific address, sending `sni`.
pub async fn probe_addr(addr: SocketAddr, sni: &str) -> Result<Observed, ProbeError> {
    let mut stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(ProbeError::Connect(addr.port(), e.kind().to_string())),
        Err(_) => return Err(ProbeError::Connect(addr.port(), "timed out".into())),
    };
    let hello = client_hello(sni);
    let exchange = async {
        stream.write_all(&hello).await.map_err(|e| ProbeError::Protocol(e.to_string()))?;
        read_server_flight(&mut stream).await
    };
    timeout(HANDSHAKE_TIMEOUT, exchange).await.unwrap_or(Err(ProbeError::Timeout))
}

async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, ProbeError> {
    let addrs: Vec<SocketAddr> = match timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(a)) => a.collect(),
        Ok(Err(_)) => return Err(ProbeError::Dns("no such host".into())),
        Err(_) => return Err(ProbeError::Dns("timed out".into())),
    };
    if addrs.is_empty() {
        return Err(ProbeError::Dns("no addresses".into()));
    }
    // Connect to the address we vetted, never re-resolve: that would allow DNS rebinding.
    let mut public: Vec<SocketAddr> = addrs.into_iter().filter(|a| is_public(a.ip())).collect();
    if public.is_empty() {
        return Err(ProbeError::Blocked);
    }
    public.sort_by_key(|a| a.is_ipv6());
    Ok(public)
}

/// Probe `host` (already normalized, port 443 by default): one probe, and one retry if it fails.
pub async fn probe_host(host: &str) -> Result<Observed, ProbeError> {
    let (host, port) = host.split_once(':').map(|(h, p)| (h, p.parse().expect("normalized"))).unwrap_or((host, 443));
    let addrs = resolve(host, port).await?;
    let first = probe_addr(addrs[0], host).await;
    if first.is_ok() {
        return first;
    }
    // Retry on the other address family if there is one, since hosts without working IPv6 (or
    // IPv4) are common; otherwise on the same address.
    let retry_addr = addrs.iter().find(|a| a.is_ipv6() != addrs[0].is_ipv6()).unwrap_or(&addrs[0]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    match probe_addr(*retry_addr, host).await {
        Ok(o) => Ok(o),
        // Report the first failure: it is for the preferred address.
        Err(_) => first,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![typ, 3, 3];
        r.extend_from_slice(&(body.len() as u16).to_be_bytes());
        r.extend_from_slice(body);
        r
    }

    fn message(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![typ];
        m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        m.extend_from_slice(body);
        m
    }

    fn server_hello(random: [u8; 32], cipher: u16, exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend_from_slice(&random);
        b.push(0);
        b.extend_from_slice(&cipher.to_be_bytes());
        b.push(0);
        u16_block(&mut b, |e| {
            for (typ, data) in exts {
                extension(e, *typ, |d| d.extend_from_slice(data));
            }
        });
        message(2, &b)
    }

    async fn read(bytes: Vec<u8>) -> Result<Observed, ProbeError> {
        read_server_flight(&mut bytes.as_slice()).await
    }

    #[test]
    fn client_hello_is_well_formed() {
        let ch = client_hello("example.com");
        assert_eq!(&ch[..3], &[22, 3, 1]);
        assert_eq!(u16::from_be_bytes([ch[3], ch[4]]) as usize, ch.len() - 5);
        assert_eq!(ch[5], 1);
        assert_eq!(u32::from_be_bytes([0, ch[6], ch[7], ch[8]]) as usize, ch.len() - 9);
        // Walk to the key_share extension and check the three shares and their sizes.
        let mut c = Cursor(&ch[9..]);
        c.take(2 + 32).unwrap();
        let n = c.u8().unwrap() as usize;
        c.take(n).unwrap();
        let n = c.u16().unwrap() as usize;
        c.take(n).unwrap();
        c.take(2).unwrap();
        let n = c.u16().unwrap() as usize;
        let mut exts = Cursor(c.take(n).unwrap());
        assert!(c.0.is_empty());
        let mut shares = Vec::new();
        while !exts.0.is_empty() {
            let typ = exts.u16().unwrap();
            let n = exts.u16().unwrap() as usize;
            let mut data = Cursor(exts.take(n).unwrap());
            if typ == 51 {
                let n = data.u16().unwrap() as usize;
                let mut list = Cursor(data.take(n).unwrap());
                while !list.0.is_empty() {
                    let group = list.u16().unwrap();
                    let n = list.u16().unwrap() as usize;
                    let key = list.take(n).unwrap();
                    if group == SECP384R1 {
                        assert_eq!(key[0], 4, "uncompressed point");
                    }
                    shares.push((group, n));
                }
            }
        }
        assert_eq!(shares, [(X25519MLKEM768, 1184 + 32), (SECP384R1, 97), (X25519, 32)]);
    }

    #[test]
    fn client_key_shares_are_read_back() {
        let ch = client_hello("example.com");
        assert_eq!(client_key_share_groups(&ch), Some(vec![X25519MLKEM768, SECP384R1, X25519]));
        assert_eq!(client_key_share_groups(&ch[..ch.len() - 1]), None);
        assert_eq!(client_key_share_groups(&ch[..4]), None);
        assert_eq!(client_key_share_groups(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn tls13_hybrid_passes() {
        let sh = server_hello([7; 32], 0x1301, &[(43, &[3, 4]), (51, &[0x11, 0xEC, 0, 0])]);
        let o = read(record(22, &sh)).await.unwrap();
        assert_eq!((o.version, o.group, o.hrr), (TLS13, Some(X25519MLKEM768), false));
        assert_eq!(Report::from_probe(&Ok(o)).verdict, "pass");
    }

    #[tokio::test]
    async fn tls13_p384_is_moderate_and_x25519_fails() {
        let sh = server_hello([7; 32], 0x1301, &[(43, &[3, 4]), (51, &[0, 0x18, 0, 0])]);
        let r = Report::from_probe(&read(record(22, &sh)).await);
        assert_eq!((r.verdict.as_str(), r.warnings.len()), ("moderate", 0));
        let sh = server_hello([7; 32], 0x1301, &[(43, &[3, 4]), (51, &[0, 0x1D, 0, 0])]);
        assert_eq!(Report::from_probe(&read(record(22, &sh)).await).verdict, "fail");
    }

    #[tokio::test]
    async fn hello_retry_request_to_p256_fails() {
        let sh = server_hello(HRR_RANDOM, 0x1301, &[(43, &[3, 4]), (51, &[0, 0x17])]);
        let o = read(record(22, &sh)).await.unwrap();
        assert_eq!((o.group, o.hrr), (Some(SECP256R1), true));
        assert_eq!(Report::from_probe(&Ok(o)).verdict, "fail");
    }

    #[tokio::test]
    async fn tls12_reads_group_from_server_key_exchange_split_across_records() {
        let mut flight = server_hello([7; 32], 0xC02F, &[(0xFF01, &[0])]);
        flight.extend(message(11, &[0u8; 3000])); // Certificate
        flight.extend(message(12, &[3, 0, 0x18, 97, 4, 1, 2, 3]));
        flight.extend(message(14, &[]));
        let mut wire = Vec::new();
        for chunk in flight.chunks(700) {
            wire.extend(record(22, chunk));
        }
        let o = read(wire).await.unwrap();
        assert_eq!((o.version, o.group), (TLS12, Some(SECP384R1)));
        let r = Report::from_probe(&Ok(o));
        assert_eq!((r.verdict.as_str(), r.group_id, r.warnings.len()), ("moderate", Some(SECP384R1), 1));
        assert!(r.warnings[0].starts_with("P-384 was negotiated over TLS 1.2"));
    }

    #[tokio::test]
    async fn tls12_static_rsa_fails_with_warning() {
        let sh = server_hello([7; 32], 0x009C, &[]);
        let r = Report::from_probe(&read(record(22, &sh)).await);
        assert_eq!((r.verdict.as_str(), r.group_id, r.warnings.len()), ("fail", None, 1));
    }

    #[tokio::test]
    async fn alerts_and_garbage_are_errors() {
        assert_eq!(read(record(21, &[2, 40])).await, Err(ProbeError::Alert(40)));
        assert!(matches!(read(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()).await, Err(ProbeError::Protocol(_))));
        assert!(matches!(read(Vec::new()).await, Err(ProbeError::Protocol(_))));
        assert_eq!(Report::from_probe(&Err(ProbeError::Alert(40))).verdict, "error");
    }

    #[test]
    fn only_public_addresses_are_allowed() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
            "2002:7f00:1::",
            "64:ff9b::7f00:1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn hosts_are_normalized() {
        assert_eq!(normalize_host(" Example.COM. ").unwrap(), "example.com");
        assert_eq!(normalize_host("https://www.example.com:8443/path?q=1").unwrap(), "www.example.com:8443");
        assert_eq!(normalize_host("bücher.example").unwrap(), "xn--bcher-kva.example");
        for bad in ["", "localhost", "127.0.0.1", "[::1]", "2130706433", "ftp://example.com", "a b.com"] {
            assert!(normalize_host(bad).is_err(), "{bad}");
        }
    }
}
