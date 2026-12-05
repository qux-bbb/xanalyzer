//! The Rust port of `xanalyzer/url_info.py`.
//!
//! Same requests, same link extraction, same crawl rules as the source. The source keeps
//! `links`, `subdomains` and `resolved_ip_list` as class attributes, so two URLs in one
//! process shared state; here every call owns its lists.

#![forbid(unsafe_code)]

use std::net::ToSocketAddrs;
use std::sync::OnceLock;

use regex::bytes::Regex;
use reqwest::blocking::Client;
use serde_json::{Value, json};
use url::Url;

const IGNORE_TAILS: [&str; 17] = [
    ".jpg", ".png", ".gif", ".ico", ".svg", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
    "pptx", ".apk", ".wav", ".zip", ".rar", ".7z",
];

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
    CLIENT.get_or_init(Client::new)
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
    let ips: Vec<String> = addrs
        .filter(|addr| addr.is_ipv4())
        .map(|addr| addr.ip().to_string())
        .collect();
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

fn crawl(
    client: &Client,
    main_url: &str,
    path: &str,
    hostname: &str,
    kind: &str,
    basic_domain: Option<&str>,
) -> (Vec<String>, Vec<String>, Vec<(String, String)>) {
    let limit = path_limit(path);
    let mut links = vec![main_url.to_string()];
    let mut subdomains: Vec<String> = Vec::new();
    let mut events: Vec<(String, String)> = Vec::new();
    let mut to_request = vec![main_url.to_string()];

    let mut index = 0;
    while index < to_request.len() {
        let link = to_request[index].clone();
        index += 1;
        events.push(("request".to_string(), link.clone()));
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
                events.push(("error".to_string(), format!("{e}")));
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
        let body = match response.bytes() {
            Ok(body) => body,
            Err(e) => {
                events.push(("error".to_string(), format!("{e}")));
                continue;
            }
        };

        if kind == "domain" {
            for caps in subdomain_re().captures_iter(&body) {
                if let Ok(candidate) = String::from_utf8(caps[1].to_vec())
                    && basic_domain.is_some_and(|domain| candidate.ends_with(domain))
                    && !subdomains.contains(&candidate)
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
            if !joined.starts_with("javascript:") && !links.contains(&joined) {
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
                && !to_request.contains(&joined)
            {
                to_request.push(joined);
            }
        }
    }
    (links, subdomains, events)
}

pub fn url_scan(url: String, deep: bool) -> Result<serde_json::Value, String> {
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
            && let Ok(body) = response.bytes()
        {
            robots = Some(body.to_vec());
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
