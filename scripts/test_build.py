#!/usr/bin/env python3
"""build.py 最小单元测试：python3 -m unittest scripts.test_build 或直接运行本文件。"""

import base64
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import build


class TestParseDlc(unittest.TestCase):
    def test_kinds_and_attrs(self):
        entries, includes = build.parse_dlc_file(
            "# 注释\n"
            "example.com @cn\n"
            "full:exact.example.com\n"
            "keyword:ads\n"
            "regexp:^a[0-9]+\\.example\\.com$\n"
            "domain:suffix.example.com # 行尾注释\n"
            "include:other @cn @-ads\n")
        self.assertEqual([e.kind for e in entries],
                         ["domain", "full", "keyword", "regexp", "domain"])
        self.assertEqual(entries[0].attrs, frozenset({"cn"}))
        self.assertEqual(includes, [("other", frozenset({"cn"}), frozenset({"ads"}))])

    def test_resolve_include_filter_and_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / "base").write_text(
                "a.com @cn\nb.com @ads\nc.com\na.com @ads\n")
            (data / "top").write_text("include:base @-ads\nd.com\n")
            resolver = build.DlcResolver(data)
            base = resolver.resolve("base")
            self.assertEqual(sorted(e.attrs for e in base if e.value == "a.com"),
                             [frozenset({"cn"}), frozenset({"ads"})])
            top = sorted(e.value for e in resolver.resolve("top"))
            self.assertEqual(top, ["a.com", "c.com", "d.com"])

    def test_include_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / "x").write_text("include:y\n")
            (data / "y").write_text("include:x\n")
            with self.assertRaises(ValueError):
                build.DlcResolver(data).resolve("x")


class TestDerivedSources(unittest.TestCase):
    def test_dnsmasq(self):
        text = "server=/example.cn/114.114.114.114\n# 注释\nserver=/a.b.com/114.114.114.114\n"
        self.assertEqual(build.parse_dnsmasq_china(text), ["example.cn", "a.b.com"])

    def test_gfwlist(self):
        raw = ("! comment\n||blocked.com\n|https://also-blocked.net/path\n"
                "@@||whitelist.com^\n/regexp.*/\n.plain.org\n")
        encoded = base64.b64encode(raw.encode()).decode()
        result = build.parse_gfwlist(encoded)
        for domain in ("also-blocked.net", "blocked.com", "plain.org",
                       "google.com", "blogspot.com", "twimg.edgesuite.net"):
            self.assertIn(domain, result)
        self.assertNotIn("whitelist.com", result)

    def test_polish(self):
        entries = [build.Entry("domain", "example.com", frozenset()),
                   build.Entry("domain", "sub.example.com", frozenset()),
                   build.Entry("full", "exact.example.com", frozenset()),
                   build.Entry("domain", "other.org", frozenset()),
                   build.Entry("keyword", "ads", frozenset())]
        self.assertEqual([e.value for e in build.polish(entries)],
                         ["example.com", "other.org", "ads"])


class TestRender(unittest.TestCase):
    def test_classical_and_domain_text(self):
        entries = [build.Entry("domain", "example.com", frozenset()),
                   build.Entry("full", "exact.example.com", frozenset()),
                   build.Entry("keyword", "ads", frozenset()),
                   build.Entry("regexp", "^a\\.com$", frozenset())]
        self.assertEqual(build.render_classical(entries), [
            "DOMAIN-SUFFIX,example.com",
            "DOMAIN,exact.example.com",
            "DOMAIN-KEYWORD,ads",
            "DOMAIN-REGEX,^a\\.com$",
        ])
        lines, dropped = build.render_domain_text(entries)
        self.assertEqual(lines, ["+.example.com", "exact.example.com"])
        self.assertEqual(dropped, 2)

    def test_geoip(self):
        cidrs = build.parse_cidr_text("10.0.0.0/8\n2001:db8::/32\n192.168.0.1\n")
        self.assertEqual(cidrs, ["10.0.0.0/8", "192.168.0.1/32", "2001:db8::/32"])
        self.assertEqual(build.render_geoip_classical(cidrs), [
            "IP-CIDR,10.0.0.0/8", "IP-CIDR,192.168.0.1/32", "IP-CIDR6,2001:db8::/32"])

    def test_fuse(self):
        prev = {"geosite": {"cn": 100000, "small": 50}, "geoip": {}}
        stats = {"geosite": {"cn": 60000, "small": 0}, "geoip": {}}
        bad = build.check_fuse(stats, prev)
        self.assertEqual(bad, [("geosite", "cn", 100000, 60000)])


if __name__ == "__main__":
    unittest.main()
