//! The link a staff member's browser opens, and the rules for it.
//!
//! `pemma-remote://view?v=1&server=<host>&session=<sessionId>&key=<viewerKey>`
//!
//! Strict by design: the link carries a key that opens a remote session, so anything unexpected is
//! refused with a plain sentence rather than guessed at. The key is never logged, never written to
//! disk, and not shown by `Debug`.

use std::fmt;

/// The server a shipped viewer connects to, exactly. Not "any host under a Pemma domain": a name under
/// a domain is only as good as everything that can serve one, and a viewer connects to its server at
/// once.
pub const SERVER: &str = "remotesupport.pemma.com";
/// Pemma's development holder. Accepted only by a build made with the `dev-server` feature, which
/// no shipped build has.
pub const DEV_SERVER: &str = "pipe.pemma.ai";

const MAX_LINK_LEN: usize = 512;
const SESSION_PREFIX: &str = "rs_";
const KEY_CHARS: usize = 43;

/// A key: 32 bytes as 43 base64url characters (the link's key, and the credential a stream's
/// upgrade returns). Kept as the text the server wants in `Authorization: Bearer`; no `Display`, and
/// `Debug` says nothing. This copy is overwritten when it is dropped; copies the standard library,
/// the HTTP and TLS libraries and the operating system make of what is sent are not under this
/// crate's control.
pub struct ViewerKey(Vec<u8>);

impl ViewerKey {
    /// The key as the `Bearer` value. The only way to read it.
    pub fn bearer(&self) -> &str {
        // Only ever built from ASCII (checked in `parse_key`).
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    #[doc(hidden)]
    pub fn from_checked(text: &str) -> Result<Self, LinkError> {
        parse_key(text)
    }
}

impl fmt::Debug for ViewerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ViewerKey(..)")
    }
}

impl Drop for ViewerKey {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // Volatile, so the overwrite is not optimised away.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

/// Where the viewer connects: always TLS on 443, except in a development build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

#[derive(Debug)]
pub struct ViewerLink {
    pub target: Target,
    pub session: String,
    pub key: ViewerKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// Not a `pemma-remote://view` link at all.
    NotOurLink,
    /// Longer than any real link.
    TooLong,
    WrongVersion,
    /// A field is missing, repeated, or one this version does not know.
    BadFields,
    BadServer,
    BadSession,
    BadKey,
}

impl LinkError {
    /// What the staff member is told.
    pub fn sentence(&self) -> &'static str {
        match self {
            LinkError::NotOurLink => "This is not a Pemma Remote link.",
            LinkError::TooLong | LinkError::BadFields | LinkError::BadSession | LinkError::BadKey => {
                "This Remote link is not valid. Start Remote in again from Pemma."
            }
            LinkError::WrongVersion => {
                "This Remote link is from a newer version of Pemma. Update Pemma Support and start Remote in again."
            }
            LinkError::BadServer => {
                "This Remote link points somewhere other than Pemma, so it was not opened."
            }
        }
    }
}

/// Parses a link. `Err` is the reason it is refused.
pub fn parse_link(link: &str) -> Result<ViewerLink, LinkError> {
    if link.len() > MAX_LINK_LEN {
        return Err(LinkError::TooLong);
    }
    // Scheme names are case-insensitive; nothing else in the link is.
    let rest = strip_prefix_ignore_ascii_case(link, "pemma-remote://").ok_or(LinkError::NotOurLink)?;
    // The "host" of the link is the word `view`, with at most one trailing slash (some systems add
    // one). No userinfo, port, path or fragment.
    let (head, query) = rest.split_once('?').ok_or(LinkError::NotOurLink)?;
    if head != "view" && head != "view/" {
        return Err(LinkError::NotOurLink);
    }
    if query.contains('#') {
        return Err(LinkError::BadFields);
    }
    let (mut v, mut server, mut session, mut key) = (None, None, None, None);
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').ok_or(LinkError::BadFields)?;
        let slot = match name {
            "v" => &mut v,
            "server" => &mut server,
            "session" => &mut session,
            "key" => &mut key,
            _ => return Err(LinkError::BadFields),
        };
        if slot.replace(value).is_some() {
            return Err(LinkError::BadFields);
        }
    }
    if v.ok_or(LinkError::BadFields)? != "1" {
        return Err(LinkError::WrongVersion);
    }
    let target = parse_server(server.ok_or(LinkError::BadFields)?)?;
    let session = parse_session(session.ok_or(LinkError::BadFields)?)?;
    let key = parse_key(key.ok_or(LinkError::BadFields)?)?;
    Ok(ViewerLink { target, session, key })
}

fn strip_prefix_ignore_ascii_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        text.get(prefix.len()..)
    } else {
        None
    }
}

/// `rs_` and 1 to 64 of `A-Za-z0-9_-`.
pub fn parse_session(text: &str) -> Result<String, LinkError> {
    let id = text.strip_prefix(SESSION_PREFIX).ok_or(LinkError::BadSession)?;
    if id.is_empty() || id.len() > 64 || !id.bytes().all(is_url_safe) {
        return Err(LinkError::BadSession);
    }
    Ok(text.to_owned())
}

fn is_url_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// 43 characters of base64url that decode to 32 bytes, the last character carrying no stray bits.
fn parse_key(text: &str) -> Result<ViewerKey, LinkError> {
    let bytes = text.as_bytes();
    if bytes.len() != KEY_CHARS || !bytes.iter().all(|b| is_url_safe(*b)) {
        return Err(LinkError::BadKey);
    }
    // 43 characters are 258 bits for 256: the last one's low 4 bits must be zero, or the text is
    // not the canonical form of any 32 bytes.
    let last = bytes[KEY_CHARS - 1];
    let value = match last {
        b'A'..=b'Z' => last - b'A',
        b'a'..=b'z' => last - b'a' + 26,
        b'0'..=b'9' => last - b'0' + 52,
        b'-' => 62,
        _ => 63,
    };
    if value & 0x0F != 0 {
        return Err(LinkError::BadKey);
    }
    Ok(ViewerKey(bytes.to_vec()))
}

/// Whether `host` is the server (or, in a `dev-server` build, the development holder), exactly
/// (compared in lowercase, which the caller does).
pub fn host_is_pemmas(host: &str) -> bool {
    host == SERVER || (cfg!(feature = "dev-server") && host == DEV_SERVER)
}

fn parse_server(text: &str) -> Result<Target, LinkError> {
    if text.is_empty() {
        return Err(LinkError::BadFields);
    }
    // Host names are case-insensitive; compare the lowercase form.
    let host = text.to_ascii_lowercase();
    if host_is_pemmas(&host) {
        return Ok(Target { host, port: 443, tls: true });
    }
    parse_dev_server(&host)
}

#[cfg(feature = "dev")]
fn parse_dev_server(host: &str) -> Result<Target, LinkError> {
    // Test builds only: `localhost` or `localhost:<port>`, over plain WebSocket.
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, port.parse::<u16>().map_err(|_| LinkError::BadServer)?),
        None => (host, 80),
    };
    if name == "localhost" && port != 0 {
        Ok(Target { host: name.to_owned(), port, tls: false })
    } else {
        Err(LinkError::BadServer)
    }
}

#[cfg(not(feature = "dev"))]
fn parse_dev_server(_host: &str) -> Result<Target, LinkError> {
    Err(LinkError::BadServer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 43 chars, canonical
    fn link(server: &str, session: &str, key: &str) -> String {
        format!("pemma-remote://view?v=1&server={}&session={}&key={}", server, session, key)
    }

    #[test]
    fn a_good_link_is_parsed() {
        let l = parse_link(&link(SERVER, "rs_abc-DEF_123", KEY)).unwrap();
        assert_eq!(l.target, Target { host: SERVER.into(), port: 443, tls: true });
        assert_eq!(l.session, "rs_abc-DEF_123");
        assert_eq!(l.key.bearer(), KEY);
        // The scheme's case and one trailing slash are tolerated.
        assert!(parse_link(&link(SERVER, "rs_a", KEY).replace("pemma-remote", "PEMMA-Remote")).is_ok());
        assert!(parse_link(&link(SERVER, "rs_a", KEY).replace("view?", "view/?")).is_ok());
    }

    #[test]
    fn every_way_a_link_can_be_wrong_is_refused() {
        let good = |s: &str| link(SERVER, s, KEY);
        let cases: Vec<(String, LinkError)> = vec![
            ("https://remotesupport.pemma.com/".into(), LinkError::NotOurLink),
            ("pemma-remote://other?v=1".into(), LinkError::NotOurLink),
            ("pemma-remote://view".into(), LinkError::NotOurLink),
            ("pemma-remote://view/x?v=1".into(), LinkError::NotOurLink),
            ("pemma-remote://user@view?v=1".into(), LinkError::NotOurLink),
            (format!("{}#x", link(SERVER, "rs_a", KEY)), LinkError::BadFields),
            (link(SERVER, "rs_a", KEY).replace("v=1", "v=2"), LinkError::WrongVersion),
            (link(SERVER, "rs_a", KEY).replace("v=1&", ""), LinkError::BadFields),
            (format!("{}&v=1", link(SERVER, "rs_a", KEY)), LinkError::BadFields),
            (format!("{}&extra=1", link(SERVER, "rs_a", KEY)), LinkError::BadFields),
            (format!("{}&", link(SERVER, "rs_a", KEY)), LinkError::BadFields),
            ("pemma-remote://view?v=1&server&session=rs_a".into(), LinkError::BadFields),
            (good("a"), LinkError::BadSession),
            (good("rs_"), LinkError::BadSession),
            (good("rs_a%20b"), LinkError::BadSession),
            (good("rs_a b"), LinkError::BadSession),
            (good(&format!("rs_{}", "a".repeat(65))), LinkError::BadSession),
            (link(SERVER, "rs_a", &KEY[..42]), LinkError::BadKey),
            (link(SERVER, "rs_a", &format!("{}A", KEY)), LinkError::BadKey),
            (link(SERVER, "rs_a", &KEY.replace("AAAA", "AA+A")), LinkError::BadKey),
            (link(SERVER, "rs_a", &KEY.replace("AAAA", "AA=A")), LinkError::BadKey),
            // Not canonical: the last character carries bits that are not in 32 bytes.
            (link(SERVER, "rs_a", &format!("{}B", &KEY[..42])), LinkError::BadKey),
            (format!("pemma-remote://view?{}", "x".repeat(600)), LinkError::TooLong),
        ];
        for (text, expected) in cases {
            match parse_link(&text) {
                Err(e) => assert_eq!(e, expected, "{}", text.chars().take(80).collect::<String>()),
                Ok(_) => panic!("accepted {}", text.chars().take(80).collect::<String>()),
            }
        }
    }

    #[test]
    fn the_server_is_pinned_exactly() {
        for ok in ["remotesupport.pemma.com", "REMOTESUPPORT.PEMMA.COM"] {
            assert!(parse_link(&link(ok, "rs_a", KEY)).is_ok(), "{}", ok);
        }
        // The development holder is accepted by a build made for it, and by no other.
        for dev in ["pipe.pemma.ai", "Pipe.Pemma.AI"] {
            assert_eq!(parse_link(&link(dev, "rs_a", KEY)).is_ok(), cfg!(feature = "dev-server"), "{}", dev);
        }
        for bad in [
            // Other names under Pemma's domains: a subdomain someone else can serve is not Pemma.
            "remote.pemma.ai",
            "a.pemma.com",
            "x.y.pemma.ai",
            "pipe.pemma.com",
            "pipe.pemma.ai.",
            "pipe.pemma.ai:443",
            "remotesupport.pemma.ai",
            "www.pemma.com",
            "evil.remotesupport.pemma.com",
            "evil.pipe.pemma.ai",
            "pipe2.pemma.ai",
            // The bare domains.
            "pemma.com",
            "pemma.ai",
            // Near misses.
            "evilpemma.com",
            "xpipe.pemma.ai",
            "pemma.com.evil.com",
            "remotesupport.pemma.com.evil.com",
            "pipe.pemma.ai.evil.com",
            "remotesupport.pemma.com:443",
            "remotesupport.pemma.com:8443",
            "pipe.pemma.ai:443",
            "remotesupport.pemma.com.",
            "remotesupport-pemma.com",
            "remotesupport.pemma.co",
            "remotesupport.pemma.org",
            ".pemma.com",
            "a..pemma.com",
            "-a.pemma.com",
            "a_b.pemma.com",
            "remotesupport.p\u{435}mma.com",
            "localhost",
            "localhost:8080",
            "127.0.0.1",
            "[::1]",
            "1.2.3.4",
            "user@remotesupport.pemma.com",
            "remotesupport.pemma.com/",
            "remotesupport.pemma.com%2e",
            "",
        ] {
            // A development build takes `localhost`, on purpose (and tests it below).
            if cfg!(feature = "dev") && bad.starts_with("localhost") {
                continue;
            }
            assert_eq!(
                parse_link(&link(bad, "rs_a", KEY)).err(),
                Some(if bad.is_empty() { LinkError::BadFields } else { LinkError::BadServer }),
                "{}",
                bad
            );
        }
    }

    #[cfg(not(feature = "dev"))]
    #[test]
    fn a_shipped_build_has_no_way_to_add_a_host() {
        assert_eq!(parse_link(&link("localhost:9", "rs_a", KEY)).err(), Some(LinkError::BadServer));
    }

    #[cfg(feature = "dev")]
    #[test]
    fn a_development_build_allows_localhost_only() {
        let l = parse_link(&link("localhost:9443", "rs_a", KEY)).unwrap();
        assert_eq!(l.target, Target { host: "localhost".into(), port: 9443, tls: false });
        for bad in ["localhost:0", "localhost:x", "example.com:80", "127.0.0.1:80"] {
            assert_eq!(parse_link(&link(bad, "rs_a", KEY)).err(), Some(LinkError::BadServer), "{}", bad);
        }
    }

    #[test]
    fn the_key_does_not_show_in_debug_output() {
        let l = parse_link(&link(SERVER, "rs_a", KEY)).unwrap();
        let shown = format!("{:?}", l);
        assert!(!shown.contains(KEY) && !shown.contains("AAAA"), "{}", shown);
    }

    #[test]
    fn every_refusal_has_a_plain_sentence() {
        for e in [
            LinkError::NotOurLink,
            LinkError::TooLong,
            LinkError::WrongVersion,
            LinkError::BadFields,
            LinkError::BadServer,
            LinkError::BadSession,
            LinkError::BadKey,
        ] {
            let s = e.sentence();
            assert!(s.ends_with('.') && s.len() > 20, "{:?}", e);
            assert!(!s.contains("rs_") && !s.contains("key="), "{:?}", e);
        }
    }
}
