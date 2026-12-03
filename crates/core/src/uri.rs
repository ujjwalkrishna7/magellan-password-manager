//! Matching a stored login URI against the page the user is visiting.
//!
//! Security policy (enforced here, not just in the extension):
//! * Only http/https pages are ever matched.
//! * Plain `http://` pages are matched only for loopback hosts (no credentials over cleartext).
//! * Default mode is exact **Host**; wider matching is opt-in per item.

use crate::model::{LoginUri, UriMatch};
use url::{Host, Url};

fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// Parse a page URL, accepting only fill-eligible pages.
pub fn parse_page(page: &str) -> Option<Url> {
    let u = Url::parse(page.trim()).ok()?;
    match u.scheme() {
        "https" => {}
        "http" => {
            if !u.host().map(|h| is_loopback(&h)).unwrap_or(false) {
                return None;
            }
        }
        _ => return None,
    }
    u.host_str()?;
    Some(u)
}

fn parse_stored(stored: &str) -> Option<Url> {
    let s = stored.trim();
    if s.is_empty() {
        return None;
    }
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let u = Url::parse(&with_scheme).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.host_str()?;
    Some(u)
}

fn registrable_domain(u: &Url) -> Option<String> {
    match u.host()? {
        Host::Domain(d) => {
            let d = d.to_ascii_lowercase();
            // Falls back to the full host for single-label names / unknown suffixes.
            Some(psl::domain_str(&d).map(|s| s.to_string()).unwrap_or(d))
        }
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

fn strip_fragment(u: &Url) -> String {
    let mut c = u.clone();
    c.set_fragment(None);
    c.to_string()
}

/// Does `stored` authorise filling on `page`?
pub fn matches(stored: &LoginUri, page: &str) -> bool {
    let Some(page) = parse_page(page) else { return false };
    let Some(st) = parse_stored(&stored.uri) else { return false };
    match stored.mode {
        UriMatch::Never => false,
        UriMatch::Host => page.host_str().map(|h| h.to_ascii_lowercase()) == st.host_str().map(|h| h.to_ascii_lowercase()) && page.port() == st.port(),
        UriMatch::Domain => registrable_domain(&page) == registrable_domain(&st),
        UriMatch::StartsWith => strip_fragment(&page).starts_with(&strip_fragment(&st)),
        UriMatch::Exact => strip_fragment(&page) == strip_fragment(&st),
    }
}

pub fn any_match(uris: &[LoginUri], page: &str) -> bool {
    uris.iter().any(|u| matches(u, page))
}

/// A stored website as a URL that is safe to open in a browser tab: `http(s)` only, scheme-less
/// entries get `https://`, and user-info (`user:pw@`) is stripped so it cannot spoof the host.
pub fn launch_url(stored: &str) -> Option<String> {
    let mut u = parse_stored(stored)?;
    let _ = u.set_username("");
    let _ = u.set_password(None);
    Some(u.to_string())
}

/// Human-friendly host for display (`https://www.example.com/x` -> `www.example.com`).
pub fn display_host(url: &str) -> String {
    parse_stored(url).and_then(|u| u.host_str().map(|s| s.to_string())).unwrap_or_else(|| url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lu(uri: &str, mode: UriMatch) -> LoginUri {
        LoginUri { uri: uri.into(), mode }
    }

    #[test]
    fn host_mode_is_strict() {
        let u = lu("https://example.com/login", UriMatch::Host);
        assert!(matches(&u, "https://example.com/other/page?x=1#frag"));
        assert!(matches(&u, "https://EXAMPLE.com"));
        assert!(!matches(&u, "https://sub.example.com"));
        assert!(!matches(&u, "https://example.com.evil.com"));
        assert!(!matches(&u, "https://evilexample.com"));
        assert!(!matches(&u, "https://example.com:8443"));
        assert!(!matches(&u, "https://example.org"));
    }

    #[test]
    fn host_mode_handles_userinfo_tricks() {
        let u = lu("https://example.com", UriMatch::Host);
        assert!(!matches(&u, "https://example.com@evil.com/"));
        assert!(!matches(&u, "https://example.com:pw@evil.com/"));
        assert!(matches(&u, "https://user:pw@example.com/"));
    }

    #[test]
    fn domain_mode_uses_public_suffix_list() {
        let u = lu("https://login.example.co.uk", UriMatch::Domain);
        assert!(matches(&u, "https://www.example.co.uk"));
        assert!(matches(&u, "https://example.co.uk/x"));
        assert!(!matches(&u, "https://other.co.uk"));
        assert!(!matches(&u, "https://example.com"));
        // Private suffixes such as github.io must not be treated as one site.
        let gh = lu("https://alice.github.io", UriMatch::Domain);
        assert!(!matches(&gh, "https://mallory.github.io"));
        assert!(matches(&gh, "https://alice.github.io/page"));
    }

    #[test]
    fn domain_mode_ip_and_single_label() {
        let ip = lu("https://192.168.1.1", UriMatch::Domain);
        assert!(matches(&ip, "https://192.168.1.1/admin"));
        assert!(!matches(&ip, "https://192.168.1.2"));
        let lh = lu("localhost", UriMatch::Domain);
        assert!(matches(&lh, "http://localhost:3000"));
    }

    #[test]
    fn starts_with_and_exact() {
        let sw = lu("https://example.com/app", UriMatch::StartsWith);
        assert!(matches(&sw, "https://example.com/app/login"));
        assert!(!matches(&sw, "https://example.com/other"));
        let ex = lu("https://example.com/login", UriMatch::Exact);
        assert!(matches(&ex, "https://example.com/login#top"));
        assert!(!matches(&ex, "https://example.com/login?x=1"));
    }

    #[test]
    fn never_mode_never_matches() {
        assert!(!matches(&lu("https://example.com", UriMatch::Never), "https://example.com"));
    }

    #[test]
    fn cleartext_pages_blocked_except_loopback() {
        let u = lu("example.com", UriMatch::Host);
        assert!(!matches(&u, "http://example.com"));
        let stored_http = lu("http://example.com", UriMatch::Host);
        assert!(!matches(&stored_http, "http://example.com"));
        assert!(matches(&stored_http, "https://example.com")); // upgrade is fine
        assert!(matches(&lu("http://localhost:3000", UriMatch::Host), "http://localhost:3000/login"));
        assert!(matches(&lu("http://127.0.0.1:8080", UriMatch::Host), "http://127.0.0.1:8080/"));
    }

    #[test]
    fn non_web_schemes_and_garbage_never_match() {
        let u = lu("https://example.com", UriMatch::Host);
        for page in ["file:///etc/passwd", "javascript:alert(1)", "data:text/html,hi", "chrome://settings", "ftp://example.com", "", "not a url", "https://"] {
            assert!(!matches(&u, page), "{page:?}");
        }
        assert!(!matches(&lu("", UriMatch::Host), "https://example.com"));
        assert!(!matches(&lu("androidapp://com.foo", UriMatch::Host), "https://example.com"));
    }

    #[test]
    fn scheme_less_stored_uri_is_accepted() {
        assert!(matches(&lu("example.com/login", UriMatch::Host), "https://example.com"));
    }

    #[test]
    fn idn_hosts_compare_via_punycode() {
        let u = lu("https://bücher.example", UriMatch::Host);
        assert!(matches(&u, "https://xn--bcher-kva.example"));
        assert!(!matches(&u, "https://bucher.example"));
    }

    #[test]
    fn any_match_over_multiple_uris() {
        let uris = vec![lu("https://a.com", UriMatch::Host), lu("https://b.com", UriMatch::Host)];
        assert!(any_match(&uris, "https://b.com"));
        assert!(!any_match(&uris, "https://c.com"));
        assert!(!any_match(&[], "https://c.com"));
    }

    #[test]
    fn launch_url_is_web_only_and_strips_userinfo() {
        assert_eq!(launch_url("example.com/login").as_deref(), Some("https://example.com/login"));
        assert_eq!(launch_url("https://user:pw@example.com/").as_deref(), Some("https://example.com/"));
        assert_eq!(launch_url("http://localhost:3000").as_deref(), Some("http://localhost:3000/"));
        for bad in ["javascript:alert(1)", "file:///c:/x", "data:text/html,x", "", "androidapp://com.x"] {
            assert_eq!(launch_url(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn display_host_works() {
        assert_eq!(display_host("https://www.example.com/x"), "www.example.com");
        assert_eq!(display_host("example.com"), "example.com");
        assert_eq!(display_host("???"), "???");
    }
}
