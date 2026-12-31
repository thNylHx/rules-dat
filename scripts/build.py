#!/usr/bin/env python3
"""从源头构建 geosite/geoip 全量分类，输出 MetaCubeX 兼容布局。

数据源（--fetch 时以 https 浅克隆到 --src-root，本地可预先克隆后复用）：
  domain-list-community  v2fly/domain-list-community（geosite 全分类）
  dnsmasq-china-list     felixonmars/dnsmasq-china-list（accelerated 合并进 cn）
  gfwlist                gfwlist/gfwlist（gfw 分类，并入 geolocation-!cn）
  geoip                  Loyalsoldier/geoip 的 release 分支 text/*.txt（国家+服务分类）

输出（--out 下）：
  meta/geo/geosite/classical/<分类>.list   classical 文本（DOMAIN/DOMAIN-SUFFIX/...）
  meta/geo/geosite/<分类>.list             domain 文本（+.后缀 / 精确域名）
  meta/geo/geosite/<分类>.mrs              mihomo 二进制（给了 --mihomo 才编译）
  meta/geo/geoip/classical/<分类>.list     IP-CIDR/IP-CIDR6
  meta/geo/geoip/<分类>.list               纯 CIDR 文本
  meta/geo/geoip/<分类>.mrs                mihomo 二进制（ipcidr）
  sing/geo/geosite/<分类>.json|.srs        sing-box 规则集源 / 二进制（给了 --sing-box 才编译）
  sing/geo/geoip/<分类>.json|.srs
  meta/stats.json、sing/stats.json         每分类条数（熔断比对用）

只用 Python 标准库。regexp 在 classical 里写 DOMAIN-REGEX（mihomo 写法，
与 MetaCubeX classical 一致；Surge 不支持该类型，消费端需自行剔除）。
keyword/regexp 进不了 domain 文本与 .mrs（mrs 只支持 domain/ipcidr），
会在 stats 里记 dropped_keyword_regexp 条数，不静默丢弃。
"""

import argparse
import base64
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

SOURCES = {
    "domain-list-community": ("https://github.com/v2fly/domain-list-community.git", None),
    "dnsmasq-china-list": ("https://github.com/felixonmars/dnsmasq-china-list.git", None),
    "gfwlist": ("https://github.com/gfwlist/gfwlist.git", None),
    # geoip 只取 release 分支的 text 目录，稀疏检出避免拉 mmdb/dat 大文件
    "geoip": ("https://github.com/Loyalsoldier/geoip.git", "release"),
}

# 骤降熔断：旧条数 >= FUSE_MIN 且新条数低于旧的 FUSE_RATIO 时中止整轮
FUSE_MIN = 100
FUSE_RATIO = 0.7


# ---------- domain-list-community 解析 ----------

class Entry:
    __slots__ = ("kind", "value", "attrs")

    def __init__(self, kind, value, attrs):
        self.kind = kind      # domain | full | keyword | regexp
        self.value = value
        self.attrs = attrs    # frozenset[str]，不带 @

    def key(self):
        return (self.kind, self.value)


def parse_dlc_file(text):
    """解析单个 DLC data 文件，返回 (entries, includes)。

    includes: [(分类名, 必须带的属性集合, 必须不带的属性集合)]
    行内 # 后为注释；include 的属性是筛选条件，不是标记。
    """
    entries, includes = [], []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        head, attr_tokens = parts[0], parts[1:]
        attrs = frozenset(t[1:] for t in attr_tokens if t.startswith("@"))
        if head.startswith("include:"):
            must = frozenset(a for a in attrs if not a.startswith("-"))
            must_not = frozenset(a[1:] for a in attrs if a.startswith("-"))
            includes.append((head[len("include:"):], must, must_not))
            continue
        kind, value = "domain", head
        for prefix in ("full:", "keyword:", "regexp:", "domain:"):
            if head.startswith(prefix):
                kind = prefix[:-1]
                value = head[len(prefix):]
                break
        if value:
            entries.append(Entry(kind, value.lower() if kind in ("domain", "full") else value, attrs))
    return entries, includes


class DlcResolver:
    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.cache = {}
        self.parsed = {}

    def categories(self):
        return sorted(p.name for p in self.data_dir.iterdir() if p.is_file())

    def _parse(self, name):
        if name not in self.parsed:
            path = self.data_dir / name
            if not path.is_file():
                raise FileNotFoundError(f"DLC 分类不存在: {name}")
            self.parsed[name] = parse_dlc_file(path.read_text(encoding="utf-8"))
        return self.parsed[name]

    def resolve(self, name, _stack=()):
        """展开 include，返回去重后的 Entry 列表（同 kind+value 合并属性）。"""
        if name in self.cache:
            return self.cache[name]
        if name in _stack:
            raise ValueError(f"include 循环: {' -> '.join(_stack + (name,))}")
        entries, includes = self._parse(name)
        merged = {}

        def add(entry):
            # 同域名不同属性是不同规则（如 a.com @cn 与 a.com @ads），
            # 合并属性会让 include 的 @-ads 筛选误杀 @cn 那条，故按属性集去重
            merged.setdefault((entry.kind, entry.value, entry.attrs), entry)

        for entry in entries:
            add(entry)
        for inc_name, must, must_not in includes:
            for entry in self.resolve(inc_name, _stack + (name,)):
                if must <= entry.attrs and not (must_not & entry.attrs):
                    add(entry)
        result = list(merged.values())
        self.cache[name] = result
        return result


# ---------- 派生分类的额外来源 ----------

def parse_dnsmasq_china(text):
    """accelerated-domains.china.conf: server=/域名/114.114.114.114 -> 域名列表。"""
    domains = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("server=/"):
            domain = line[len("server=/"):].split("/", 1)[0].strip().lower()
            if domain:
                domains.append(domain)
    return domains


_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def parse_gfwlist(text):
    """GFWList 是 base64 编码的 ABP 规则，提取被墙域名（后缀匹配）。

    处理 ||域名^、|http(s)://域名、.域名、裸域名；跳过 @@ 白名单、
    /正则/、元素隐藏规则和带路径无法归约到域名的条目。
    """
    try:
        decoded = base64.b64decode(text).decode("utf-8", "replace")
    except Exception:
        decoded = text
    domains = set()
    for raw in decoded.splitlines():
        line = raw.strip()
        if not line or line.startswith(("!", "[", "@@", "/", "#")) or "##" in line:
            continue
        if line.startswith("||"):
            host = re.split(r"[\^/:*]", line[2:], 1)[0]
        elif line.startswith("|"):
            host = re.sub(r"^\|https?://", "", line)
            host = re.split(r"[/:*]", host, 1)[0]
        elif line.startswith("."):
            host = re.split(r"[/:*^]", line[1:], 1)[0]
        else:
            host = re.split(r"[/:*^]", line, 1)[0]
        host = host.strip().lower().lstrip("*.")
        if _HOST_RE.match(host) and not re.fullmatch(r"[0-9.]+", host):
            domains.add(host)
    return sorted(domains)


# ---------- 渲染 ----------

_CLASSICAL_PREFIX = {
    "domain": "DOMAIN-SUFFIX",
    "full": "DOMAIN",
    "keyword": "DOMAIN-KEYWORD",
    "regexp": "DOMAIN-REGEX",
}


def render_classical(entries):
    # 排序对齐 MetaCubeX classical：DOMAIN-SUFFIX、DOMAIN、DOMAIN-KEYWORD、
    # DOMAIN-REGEX 分组，组内按值排序，无文件头
    order = {"domain": 0, "full": 1, "keyword": 2, "regexp": 3}
    uniq = {(e.kind, e.value) for e in entries}
    return [f"{_CLASSICAL_PREFIX[kind]},{value}"
            for kind, value in sorted(uniq, key=lambda kv: (order[kv[0]], kv[1]))]


def render_domain_text(entries):
    """mihomo domain 文本：后缀写 +.域名，精确写裸域名；keyword/regexp 无处安放，返回丢弃数。"""
    lines, dropped = set(), 0
    for e in entries:
        if e.kind == "domain":
            lines.add("+." + e.value)
        elif e.kind == "full":
            lines.add(e.value)
        else:
            dropped += 1
    return sorted(lines), dropped


def render_sing_json(entries=None, cidrs=None):
    rule = {}
    if entries:
        by_kind = {"domain": "domain_suffix", "full": "domain",
                   "keyword": "domain_keyword", "regexp": "domain_regex"}
        for e in entries:
            rule.setdefault(by_kind[e.kind], set()).add(e.value)
    if cidrs:
        rule["ip_cidr"] = set(cidrs)
    return {"version": 1,
            "rules": [{k: sorted(v) for k, v in sorted(rule.items())}] if rule else []}


def parse_cidr_text(text):
    cidrs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        net = ipaddress.ip_network(line, strict=False)
        cidrs.append(net)
    cidrs.sort(key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    return [str(n) for n in cidrs]


def render_geoip_classical(cidrs):
    lines = []
    for cidr in cidrs:
        kind = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
        lines.append(f"{kind},{cidr}")
    return lines


# ---------- 构建 ----------

def fetch_sources(src_root):
    src_root.mkdir(parents=True, exist_ok=True)
    for name, (url, branch) in SOURCES.items():
        dest = src_root / name
        if dest.exists():
            shutil.rmtree(dest)
        cmd = ["git", "clone", "--depth", "1"]
        if branch:
            cmd += ["--branch", branch, "--filter=blob:none", "--sparse"]
        cmd += [url, str(dest)]
        subprocess.run(cmd, check=True)
        if name == "geoip":
            subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", "text"],
                           check=True)


def build_geosite(src_root):
    """返回 {分类名: [Entry]}，含派生分类与 @cn 变体。"""
    resolver = DlcResolver(src_root / "domain-list-community" / "data")
    result = {}
    for name in resolver.categories():
        result[name] = list(resolver.resolve(name))

    # cn = DLC cn + dnsmasq-china accelerated（MetaCubeX 另有 cn-remove 补丁
    # 排除少量域名，本仓库不复制该补丁，差异见 README）
    china_conf = src_root / "dnsmasq-china-list" / "accelerated-domains.china.conf"
    cn = {e.key(): e for e in result["cn"]}
    for domain in parse_dnsmasq_china(china_conf.read_text(encoding="utf-8")):
        cn.setdefault(("domain", domain), Entry("domain", domain, frozenset()))
    result["cn"] = list(cn.values())

    # gfw 来自 GFWList；geolocation-!cn = DLC 同名 + gfw，
    # 排除带 @cn 属性与 .cn 后缀的条目（对齐 MetaCubeX 口径）
    gfw_domains = parse_gfwlist(
        (src_root / "gfwlist" / "gfwlist.txt").read_text(encoding="utf-8"))
    result["gfw"] = [Entry("domain", d, frozenset()) for d in gfw_domains]

    geo = {}
    for e in result["geolocation-!cn"]:
        if "cn" in e.attrs or e.value.endswith(".cn"):
            continue
        geo[e.key()] = e
    for domain in gfw_domains:
        if not domain.endswith(".cn"):
            geo.setdefault(("domain", domain), Entry("domain", domain, frozenset()))
    result["geolocation-!cn"] = list(geo.values())

    # @cn 变体：凡分类内有带 @cn 属性的条目就生成 <分类>@cn
    # （apple/microsoft/steam/google 等都在内）
    for name in list(result):
        cn_entries = [e for e in result[name] if "cn" in e.attrs]
        if cn_entries:
            result[f"{name}@cn"] = cn_entries
    return result


def build_geoip(src_root):
    """返回 {分类名: [cidr]}，读 Loyalsoldier/geoip release 分支 text/*.txt。"""
    text_dir = src_root / "geoip" / "text"
    result = {}
    if not text_dir.is_dir():
        print(f"警告: geoip text 目录不存在，跳过 geoip: {text_dir}", file=sys.stderr)
        return result
    for path in sorted(text_dir.glob("*.txt")):
        result[path.stem] = parse_cidr_text(path.read_text(encoding="utf-8"))
    return result


def write_lines(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def compile_mrs(mihomo, behavior, text_path, mrs_path):
    subprocess.run([str(mihomo), "convert-ruleset", behavior, "text",
                    str(text_path), str(mrs_path)], check=True,
                   stdout=subprocess.DEVNULL)


def compile_srs(sing_box, json_path, srs_path):
    subprocess.run([str(sing_box), "rule-set", "compile",
                    "--output", str(srs_path), str(json_path)], check=True,
                   stdout=subprocess.DEVNULL)


def check_fuse(stats, prev_stats):
    """与上一版条数比对，骤降分类返回列表；空列表表示通过。"""
    bad = []
    for section in ("geosite", "geoip"):
        for name, prev_count in prev_stats.get(section, {}).items():
            if prev_count < FUSE_MIN:
                continue
            new_count = stats.get(section, {}).get(name, 0)
            if new_count < prev_count * FUSE_RATIO:
                bad.append((section, name, prev_count, new_count))
    return bad


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src-root", default="src", help="上游克隆目录")
    parser.add_argument("--out", default="out", help="成品输出目录")
    parser.add_argument("--fetch", action="store_true", help="先以 https 浅克隆上游")
    parser.add_argument("--mihomo", help="mihomo 二进制路径，给了才编译 .mrs")
    parser.add_argument("--sing-box", help="sing-box 二进制路径，给了才编译 .srs")
    parser.add_argument("--prev-stats", help="上一版 stats.json，骤降熔断比对")
    parser.add_argument("--allow-drop", action="store_true", help="熔断触发仍继续")
    parser.add_argument("--only", help="只构建逗号分隔的分类（调试用）")
    args = parser.parse_args(argv)

    src_root, out = Path(args.src_root), Path(args.out)
    if args.fetch:
        fetch_sources(src_root)

    geosite = build_geosite(src_root)
    geoip = build_geoip(src_root)
    if args.only:
        keep = set(args.only.split(","))
        geosite = {k: v for k, v in geosite.items() if k in keep}
        geoip = {k: v for k, v in geoip.items() if k in keep}

    if out.exists():
        shutil.rmtree(out)
    stats = {"geosite": {}, "geoip": {}, "dropped_keyword_regexp": {}}

    for name, entries in sorted(geosite.items()):
        classical = render_classical(entries)
        domain_text, dropped = render_domain_text(entries)
        write_lines(out / "meta/geo/geosite/classical" / f"{name}.list", classical)
        write_lines(out / "meta/geo/geosite" / f"{name}.list", domain_text)
        if args.mihomo and domain_text:
            compile_mrs(args.mihomo, "domain",
                        out / "meta/geo/geosite" / f"{name}.list",
                        out / "meta/geo/geosite" / f"{name}.mrs")
        sing_json = out / "sing/geo/geosite" / f"{name}.json"
        sing_json.parent.mkdir(parents=True, exist_ok=True)
        sing_json.write_text(json.dumps(render_sing_json(entries=entries),
                                        ensure_ascii=False), encoding="utf-8")
        if args.sing_box:
            compile_srs(args.sing_box, sing_json,
                        out / "sing/geo/geosite" / f"{name}.srs")
        stats["geosite"][name] = len(classical)
        if dropped:
            stats["dropped_keyword_regexp"][name] = dropped

    for name, cidrs in sorted(geoip.items()):
        write_lines(out / "meta/geo/geoip/classical" / f"{name}.list",
                    render_geoip_classical(cidrs))
        write_lines(out / "meta/geo/geoip" / f"{name}.list", cidrs)
        if args.mihomo and cidrs:
            compile_mrs(args.mihomo, "ipcidr",
                        out / "meta/geo/geoip" / f"{name}.list",
                        out / "meta/geo/geoip" / f"{name}.mrs")
        sing_json = out / "sing/geo/geoip" / f"{name}.json"
        sing_json.parent.mkdir(parents=True, exist_ok=True)
        sing_json.write_text(json.dumps(render_sing_json(cidrs=cidrs),
                                        ensure_ascii=False), encoding="utf-8")
        if args.sing_box:
            compile_srs(args.sing_box, sing_json,
                        out / "sing/geo/geoip" / f"{name}.srs")
        stats["geoip"][name] = len(cidrs)

    for branch in ("meta", "sing"):
        (out / branch).mkdir(parents=True, exist_ok=True)
        (out / branch / "stats.json").write_text(
            json.dumps(stats, ensure_ascii=False, indent=1, sort_keys=True),
            encoding="utf-8")

    print(f"geosite 分类 {len(geosite)}，geoip 分类 {len(geoip)}，"
          f"cn {stats['geosite'].get('cn')} 条，"
          f"geolocation-!cn {stats['geosite'].get('geolocation-!cn')} 条")

    if args.prev_stats and Path(args.prev_stats).is_file():
        prev = json.loads(Path(args.prev_stats).read_text(encoding="utf-8"))
        bad = check_fuse(stats, prev)
        for section, name, prev_count, new_count in bad:
            print(f"::warning::熔断 {section}/{name}: {prev_count} -> {new_count}",
                  file=sys.stderr)
        if bad and not args.allow_drop:
            print("骤降熔断触发，中止（确认无误后加 --allow-drop 重跑）",
                  file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
