"""URL 分析，纯函数：输入 url 与是否深度扫描，输出解析与抓取结果。

对应 UrlAnalyzer：域名/IP 判定、状态码与 robots.txt、站内链接与子域收集。
原实现把 links / subdomains / resolved_ip_list 写成类属性（跨实例共享），这里
改为每次调用的局部状态——第二个 URL 不会带上第一个的结果。
"""
import re
import socket

import requests

_HOSTNAME_RE = re.compile(
    r"^(?:(?P<domain>(?:[-a-zA-Z0-9]+\.)+[a-zA-Z]+)|(?P<ipv4>(?:\d{1,3}\.){3}\d{1,3}))$"
)
_BASIC_DOMAIN_RE = re.compile(r"[-a-zA-Z0-9]+\.[a-zA-Z]+$")
_LINK_RE_DOUBLE = re.compile(rb'(?:href|src|action)\s?=\s?"(.*?)"')
_LINK_RE_SINGLE = re.compile(rb"(?:href|src|action)\s?=\s?'(.*?)'")
_SUBDOMAIN_RE = re.compile(rb"https?://((?:[-a-zA-Z0-9]+\.){2,}[a-zA-Z]+)")

_IGNORE_TAILS = (
    ".jpg",
    ".png",
    ".gif",
    ".ico",
    ".svg",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    "pptx",
    ".apk",
    ".wav",
    ".zip",
    ".rar",
    ".7z",
)

_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; WOW64; rv:54.0) Gecko/20100101 Firefox/54.0",
    "Referer": "http://www.google.com",
}


def _hostname_type(hostname):
    match = _HOSTNAME_RE.match(hostname)
    if not match:
        return "other"
    return match.lastgroup


def _resolved_ips(domain):
    try:
        _, _, ip_list = socket.gethostbyname_ex(domain)
    except Exception:
        ip_list = None
    return ip_list


def _basic_info(url, main_url):
    info = {}
    res = requests.get(url)
    info["status_code"] = res.status_code
    if res.status_code:
        robots_res = requests.get(f"{main_url}/robots.txt")
        if robots_res.status_code == 200:
            info["robots_info"] = robots_res.content
    return info


def _path_limit(parsed_path):
    if (parsed_path.endswith((".html", ".php")) or parsed_path.endswith(_IGNORE_TAILS)) and "/" in parsed_path:
        return parsed_path.rsplit("/", maxsplit=1)[0] + "/"
    return parsed_path


def _crawl(main_url, parsed, hostname, hostname_type, basic_domain):
    path_limit = _path_limit(parsed.path)

    links = [main_url]
    subdomains = []
    events = []
    links_to_req = [main_url]

    index = 0
    while index < len(links_to_req):
        link = links_to_req[index]
        index += 1
        events.append(["request", link])
        try:
            res = requests.get(link, headers=_HEADERS)
        except Exception as e:
            events.append(["error", f"{e.__class__.__name__} {link}"])
            continue

        # 只处理文本形式的响应
        if "text/" not in res.headers.get("Content-Type", ""):
            continue

        half_links = _LINK_RE_DOUBLE.findall(res.content)
        half_links.extend(_LINK_RE_SINGLE.findall(res.content))
        if hostname_type == "domain":
            for possible_subdomain in _SUBDOMAIN_RE.findall(res.content):
                possible_subdomain = possible_subdomain.decode()
                if possible_subdomain.endswith(basic_domain) and possible_subdomain not in subdomains:
                    subdomains.append(possible_subdomain)

        for half_link in half_links:
            half_link = half_link.decode()
            joined_link = requests.compat.urljoin(res.url, half_link)
            joined_link_rstrip = joined_link.rstrip("/")
            if not joined_link_rstrip.startswith("javascript:") and joined_link_rstrip not in links:
                links.append(joined_link_rstrip)
            parsed_joined = requests.compat.urlparse(joined_link_rstrip)
            if (
                hostname == parsed_joined.hostname
                and parsed_joined.path.startswith(path_limit)
                and not joined_link_rstrip.endswith(_IGNORE_TAILS)
                and joined_link_rstrip not in links_to_req
            ):
                links_to_req.append(joined_link_rstrip)

    return links, subdomains, events


def url_scan(url, deep):
    """返回解析与抓取结果；语义与 UrlAnalyzer.run 一致"""
    parsed = requests.compat.urlparse(url)
    hostname = parsed.hostname
    main_url = f"{parsed.scheme}://{hostname}"
    hostname_type = _hostname_type(hostname)

    resolved_ip_list = None
    basic_domain = None
    if hostname_type == "domain":
        resolved_ip_list = _resolved_ips(hostname)
        match = _BASIC_DOMAIN_RE.search(hostname)
        basic_domain = match.group() if match else None

    info = _basic_info(url, main_url)
    result = {
        "hostname_type": hostname_type,
        "resolved_ip_list": resolved_ip_list,
        "status_code": info.get("status_code", 0),
        "robots_info": info.get("robots_info"),
        "links": [],
        "subdomain_list": [],
        "events": [],
    }

    if deep:
        links, subdomains, events = _crawl(
            main_url, parsed, hostname, hostname_type, basic_domain
        )
        result["links"] = links
        result["subdomain_list"] = subdomains
        result["events"] = events

    return result
