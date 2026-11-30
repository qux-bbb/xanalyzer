"""Compare url_info.url_scan with UrlAnalyzer against the local mock site.

    python tools/url_equiv.py
"""
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from mock_site import PORT, serve
from xanalyzer.config import Config
from xanalyzer.url import UrlAnalyzer
from xanalyzer.url_info import url_scan

BASE = "http://127.0.0.1"

CASES = [
    (f"{BASE}/", False),
    (f"{BASE}/", True),
    (f"{BASE}/a.html", True),
    (f"{BASE}/sub/b.html", True),
    (f"{BASE}/missing.html", True),
]


def original(url, deep):
    UrlAnalyzer.links = []
    UrlAnalyzer.subdomain_list = []
    UrlAnalyzer.resolved_ip_list = []
    analyzer = UrlAnalyzer(url, deep)
    analyzer.run()
    return {
        "hostname_type": analyzer.hostname_type,
        "resolved_ip_list": analyzer.resolved_ip_list,
        "status_code": analyzer.status_code if hasattr(analyzer, "status_code") else None,
        "links": analyzer.links,
        "subdomain_list": analyzer.subdomain_list,
    }


def main():
    Config.init(False)
    httpd = serve()
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        bad = 0
        for url, deep in CASES:
            got = url_scan(url, deep)
            # 原实现把状态码只写在日志里，这里单独取一次
            import requests

            expected = original(url, deep)
            expected["status_code"] = requests.get(url).status_code
            for key in ("hostname_type", "resolved_ip_list", "status_code", "links", "subdomain_list"):
                want = expected[key]
                # 原实现用类属性 [] 表示“不适用”，这里用 None
                if key == "resolved_ip_list" and want == [] and got[key] is None:
                    continue
                if got[key] != want:
                    bad += 1
                    print(f"MISMATCH {url} deep={deep} {key}\n  py  ={want}\n  new ={got[key]}")
        print(f"checked {len(CASES)} cases, {bad} mismatches")
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    main()
