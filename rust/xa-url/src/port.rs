//! The Rust port of `xanalyzer/url_info.py`.
//!
//! Same requests, same link extraction, same crawl rules as the source. The source keeps
//! `links`, `subdomains` and `resolved_ip_list` as class attributes, so two URLs in one
//! process shared state; here every call owns its lists.

#![forbid(unsafe_code)]

use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::net::ToSocketAddrs;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::bytes::Regex;
use reqwest::blocking::Client;
use serde_json::{Value, json};
use url::Url;

const IGNORE_TAILS: [&str; 17] = [
    ".jpg", ".png", ".gif", ".ico", ".svg", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
    "pptx", ".apk", ".wav", ".zip", ".rar", ".7z",
];

/// Largest page body kept for link extraction.
const PAGE_BODY_LIMIT: u64 = 8 << 20;
/// Largest `robots.txt` kept.
const ROBOTS_LIMIT: u64 = 512 << 10;
/// Largest number of IPv4 addresses reported.
const MAX_IPS: usize = 16;
/// Largest number of links kept in the result.
const MAX_LINKS: usize = 10_000;
/// Largest number of subdomains kept in the result.
const MAX_SUBDOMAINS: usize = 1_000;
/// Largest number of crawl events kept in the result.
const MAX_EVENTS: usize = 10_000;
/// Total wall clock for one deep crawl.
const CRAWL_DEADLINE: Duration = Duration::from_secs(300);
/// Total wall clock for reading one response body.
const BODY_DEADLINE: Duration = Duration::from_secs(30);

/// Resource limits for a deep crawl.
#[derive(Clone, Copy, Debug)]
pub struct CrawlLimits {
    /// Pages fetched before the crawl stops.
    pub max_pages: usize,
    /// Link hops followed from the start URL.
    pub max_depth: usize,
    /// Distinct URLs ever queued, which also bounds the dedup set.
    pub max_queue: usize,
    /// Total bytes downloaded across the crawl.
    pub max_total_bytes: u64,
}

impl Default for CrawlLimits {
    fn default() -> Self {
        CrawlLimits {
            max_pages: 100,
            max_depth: 3,
            max_queue: 1_000,
            max_total_bytes: 64 << 20,
        }
    }
}

fn hostname_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:(?P<domain>(?:[-a-zA-Z0-9]+\.)+[a-zA-Z]+)|(?P<ipv4>(?:\d{1,3}\.){3}\d{1,3}))$",
        )
        .expect("valid pattern")
    })
}

fn basic_domain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[-a-zA-Z0-9]+\.[a-zA-Z]+$").expect("valid pattern"))
}

fn link_re_double() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:href|src|action)\s?=\s?"(.*?)""#).expect("valid pattern"))
}

fn link_re_single() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:href|src|action)\s?=\s?'(.*?)'").expect("valid pattern"))
}

fn subdomain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"https?://((?:[-a-zA-Z0-9]+\.){2,}[a-zA-Z]+)").expect("valid pattern")
    })
}

fn client() -> &'static Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        Client::builder()
            // reqwest has no connect timeout by default, and a black-holed address
            // would otherwise sit on the OS TCP timeout.
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .expect("TLS backend is available")
    })
}

/// Reads at most `limit` bytes from `body` (plus one, to tell truncation apart from an
/// exact fit) and gives up once `deadline` passes. Generic over `Read` so the tests can
/// drive it without a network.
fn read_capped<R: Read>(body: R, limit: u64, deadline: Instant) -> Result<(Vec<u8>, bool), String> {
    let mut capped = body.take(limit.saturating_add(1));
    let mut out = Vec::new();
    let mut chunk = [0u8; 32 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err("timeout while reading the response body".to_string());
        }
        match capped.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(e.to_string()),
        }
    }
    let truncated = out.len() as u64 > limit;
    if truncated {
        out.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    }
    Ok((out, truncated))
}

fn hostname_type(hostname: &str) -> &'static str {
    match hostname_re().captures(hostname.as_bytes()) {
        Some(caps) if caps.name("domain").is_some() => "domain",
        Some(caps) if caps.name("ipv4").is_some() => "ipv4",
        _ => "other",
    }
}

fn resolved_ips(hostname: &str) -> Option<Vec<String>> {
    let addrs = (hostname, 0u16).to_socket_addrs().ok()?;
    let mut ips: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for addr in addrs.filter(|addr| addr.is_ipv4()) {
        if ips.len() >= MAX_IPS {
            break;
        }
        let ip = addr.ip().to_string();
        if seen.insert(ip.clone()) {
            ips.push(ip);
        }
    }
    Some(ips)
}

fn path_limit(path: &str) -> String {
    let is_page = path.ends_with(".html") || path.ends_with(".php");
    let is_ignored = IGNORE_TAILS.iter().any(|tail| path.ends_with(tail));
    if (is_page || is_ignored) && path.contains('/') {
        return match path.rfind('/') {
            Some(i) => format!("{}/", &path[..i]),
            None => path.to_string(),
        };
    }
    path.to_string()
}

fn text_links(body: &[u8]) -> Vec<String> {
    let mut links: Vec<String> = link_re_double()
        .captures_iter(body)
        .filter_map(|c| String::from_utf8(c[1].to_vec()).ok())
        .collect();
    links.extend(
        link_re_single()
            .captures_iter(body)
            .filter_map(|c| String::from_utf8(c[1].to_vec()).ok()),
    );
    links
}

fn push_event(events: &mut Vec<(String, String)>, name: &str, text: String) {
    if events.len() < MAX_EVENTS {
        events.push((name.to_string(), text));
    }
}

fn crawl(
    client: &Client,
    main_url: &str,
    path: &str,
    hostname: &str,
    kind: &str,
    basic_domain: Option<&str>,
    limits: &CrawlLimits,
) -> (Vec<String>, Vec<String>, Vec<(String, String)>) {
    let limit = path_limit(path);
    let mut links = vec![main_url.to_string()];
    let mut seen_links: HashSet<String> = links.iter().cloned().collect();
    let mut subdomains: Vec<String> = Vec::new();
    let mut seen_subdomains: HashSet<String> = HashSet::new();
    let mut events: Vec<(String, String)> = Vec::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    // Everything ever queued: bounds the dedup set, so a site with an endless supply
    // of URLs cannot grow it without limit.
    let mut queued: HashSet<String> = HashSet::new();
    queue.push_back((main_url.to_string(), 0));
    queued.insert(main_url.to_string());

    let deadline = Instant::now() + CRAWL_DEADLINE;
    let mut fetched = 0usize;
    let mut downloaded = 0u64;

    while let Some((link, depth)) = queue.pop_front() {
        if fetched >= limits.max_pages {
            push_event(
                &mut events,
                "error",
                format!("page limit ({}) reached, stopping", limits.max_pages),
            );
            break;
        }
        if Instant::now() >= deadline {
            push_event(
                &mut events,
                "error",
                format!(
                    "crawl deadline ({}s) reached, stopping",
                    CRAWL_DEADLINE.as_secs()
                ),
            );
            break;
        }
        fetched += 1;
        push_event(&mut events, "request", link.clone());
        let response = match client
            .get(&link)
            .header(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; WOW64; rv:54.0) Gecko/20100101 Firefox/54.0",
            )
            .header("Referer", "http://www.google.com")
            .send()
        {
            Ok(response) => response,
            Err(e) => {
                push_event(&mut events, "error", format!("{e}"));
                continue;
            }
        };
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        if !content_type.contains("text/") {
            continue;
        }
        let final_url = response.url().clone();
        let remaining = limits.max_total_bytes.saturating_sub(downloaded);
        if remaining == 0 {
            push_event(
                &mut events,
                "error",
                format!(
                    "download limit ({} bytes) reached, stopping",
                    limits.max_total_bytes
                ),
            );
            break;
        }
        let body_limit = PAGE_BODY_LIMIT.min(remaining);
        let (body, truncated) =
            match read_capped(response, body_limit, Instant::now() + BODY_DEADLINE) {
                Ok(body) => body,
                Err(e) => {
                    push_event(&mut events, "error", e);
                    continue;
                }
            };
        downloaded += body.len() as u64;
        if truncated {
            push_event(
                &mut events,
                "error",
                format!("body of {link} truncated at {body_limit} bytes"),
            );
        }

        if kind == "domain" {
            for caps in subdomain_re().captures_iter(&body) {
                if subdomains.len() >= MAX_SUBDOMAINS {
                    break;
                }
                if let Ok(candidate) = String::from_utf8(caps[1].to_vec())
                    && basic_domain.is_some_and(|domain| candidate.ends_with(domain))
                    && seen_subdomains.insert(candidate.clone())
                {
                    subdomains.push(candidate);
                }
            }
        }

        for half in text_links(&body) {
            let Ok(joined) = final_url.join(&half) else {
                continue;
            };
            let joined = joined.as_str().trim_end_matches('/').to_string();
            if !joined.starts_with("javascript:")
                && links.len() < MAX_LINKS
                && seen_links.insert(joined.clone())
            {
                links.push(joined.clone());
            }
            let parsed = match Url::parse(&joined) {
                Ok(parsed) => parsed,
                Err(_) => continue,
            };
            let same_host = parsed.host_str() == Some(hostname);
            let ignored = IGNORE_TAILS.iter().any(|tail| joined.ends_with(tail));
            if same_host
                && parsed.path().starts_with(&limit)
                && !ignored
                && depth < limits.max_depth
                && queued.len() < limits.max_queue
                && queued.insert(joined.clone())
            {
                queue.push_back((joined, depth + 1));
            }
        }
    }
    (links, subdomains, events)
}

/// Entry point used by the Python bindings; the CLI passes its own limits through
/// [`url_scan_with`] and therefore does not reference this one.
#[allow(dead_code)]
pub fn url_scan(url: String, deep: bool) -> Result<serde_json::Value, String> {
    url_scan_with(url, deep, &CrawlLimits::default())
}

pub fn url_scan_with(
    url: String,
    deep: bool,
    limits: &CrawlLimits,
) -> Result<serde_json::Value, String> {
    let parsed = Url::parse(&url).map_err(|e| format!("ValueError: {e}"))?;
    let hostname = parsed.host_str().unwrap_or("").to_string();
    let main_url = format!("{}://{}", parsed.scheme(), hostname);
    let kind = hostname_type(&hostname);

    let mut resolved = Value::Null;
    let mut basic_domain: Option<String> = None;
    if kind == "domain" {
        if let Some(ips) = resolved_ips(&hostname) {
            resolved = json!(ips);
        }
        basic_domain = basic_domain_re()
            .find(hostname.as_bytes())
            .and_then(|m| String::from_utf8(m.as_bytes().to_vec()).ok());
    }

    let client = client();

    let response = client
        .get(&url)
        .send()
        .map_err(|e| format!("ConnectionError: {e}"))?;
    let status_code = response.status().as_u16();

    let mut robots: Option<Vec<u8>> = None;
    if status_code != 0 {
        let robots_url = format!("{main_url}/robots.txt");
        if let Ok(response) = client.get(&robots_url).send()
            && response.status().as_u16() == 200
            && let Ok((body, _truncated)) =
                read_capped(response, ROBOTS_LIMIT, Instant::now() + BODY_DEADLINE)
        {
            robots = Some(body);
        }
    }

    let mut links: Vec<String> = Vec::new();
    let mut subdomains: Vec<String> = Vec::new();
    let mut events: Vec<(String, String)> = Vec::new();
    if deep {
        (links, subdomains, events) = crawl(
            client,
            &main_url,
            parsed.path(),
            &hostname,
            kind,
            basic_domain.as_deref(),
            limits,
        );
    }

    Ok(json!({
        "hostname_type": kind,
        "resolved_ip_list": resolved,
        "status_code": status_code,
        "robots_info": robots.map(|b| json!({ "$bytes": b })).unwrap_or(Value::Null),
        "links": links,
        "subdomain_list": subdomains,
        "events": events,
    }))
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, repeat};
    use std::time::{Duration, Instant};

    use super::{CrawlLimits, read_capped};

    #[test]
    fn read_capped_stops_at_the_limit() {
        let (body, truncated) =
            read_capped(repeat(b'A'), 8, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(body, vec![b'A'; 8]);
        assert!(truncated);
    }

    #[test]
    fn read_capped_keeps_short_bodies_whole() {
        let (body, truncated) = read_capped(
            Cursor::new(b"hello".to_vec()),
            8,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(body, b"hello".to_vec());
        assert!(!truncated);
    }

    #[test]
    fn read_capped_gives_up_after_the_deadline() {
        let past = Instant::now() - Duration::from_secs(1);
        let err = read_capped(repeat(b'A'), 8, past).unwrap_err();
        assert!(err.contains("timeout"), "unexpected error: {err}");
    }

    #[test]
    fn default_crawl_limits_are_bounded() {
        let limits = CrawlLimits::default();
        assert!(limits.max_pages > 0);
        assert!(limits.max_depth > 0);
        assert!(limits.max_queue > 0);
        assert_eq!(limits.max_total_bytes, 64 << 20);
    }
}
