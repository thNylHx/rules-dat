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


_GFW_IGNORE_RE = re.compile(r"^!|^\[|^@@|(https?://)?[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+")
_GFW_HEAD_RE = re.compile(r"^(\|\|?)?(https?://)?")
_GFW_TAIL_RE = re.compile(r"/.*$|%2F.*$")
_GFW_DOMAIN_RE = re.compile(r"([a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)")
_GFW_WILDCARD_RE = re.compile(
    r"^(([a-zA-Z0-9]*\*[-a-zA-Z0-9]*)?(\.))?"
    r"([a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)(\*[a-zA-Z0-9]*)?")

# gfwlist2dnsmasq 固定补入的 Google 搜索域名与 Blogspot 域名
_GFW_EXTRA = ("google.com google.ad google.ae google.com.af google.com.ag google.com.ai google.al google.am google.co.ao google.com.ar google.as google.at google.com.au google.az google.ba google.com.bd google.be google.bf google.bg google.com.bh google.bi google.bj google.com.bn google.com.bo google.com.br google.bs google.bt google.co.bw google.by google.com.bz google.ca google.cd google.cf google.cg google.ch google.ci google.co.ck google.cl google.cm google.cn google.com.co google.co.cr google.com.cu google.cv google.com.cy google.cz google.de google.dj google.dk google.dm google.com.do google.dz google.com.ec google.ee google.com.eg google.es google.com.et google.fi google.com.fj google.fm google.fr google.ga google.ge google.gg google.com.gh google.com.gi google.gl google.gm google.gp google.gr google.com.gt google.gy google.com.hk google.hn google.hr google.ht google.hu google.co.id google.ie google.co.il google.im google.co.in google.iq google.is google.it google.je google.com.jm google.jo google.co.jp google.co.ke google.com.kh google.ki google.kg google.co.kr google.com.kw google.kz google.la google.com.lb google.li google.lk google.co.ls google.lt google.lu google.lv google.com.ly google.co.ma google.md google.me google.mg google.mk google.ml google.com.mm google.mn google.ms google.com.mt google.mu google.mv google.mw google.com.mx google.com.my google.co.mz google.com.na google.com.nf google.com.ng google.com.ni google.ne google.nl google.no google.com.np google.nr google.nu google.co.nz google.com.om google.com.pa google.com.pe google.com.pg google.com.ph google.com.pk google.pl google.pn google.com.pr google.ps google.pt google.com.py google.com.qa google.ro google.ru google.rw google.com.sa google.com.sb google.sc google.se google.com.sg google.sh google.si google.sk google.com.sl google.sn google.so google.sm google.sr google.st google.com.sv google.td google.tg google.co.th google.com.tj google.tk google.tl google.tm google.tn google.to google.com.tr google.tt google.com.tw google.co.tz google.com.ua google.co.ug google.co.uk google.com.uy google.co.uz google.com.vc google.co.ve google.vg google.co.vi google.com.vn google.vu google.ws google.rs google.co.za google.co.zm google.co.zw google.cat blogspot.ca blogspot.co.uk blogspot.com blogspot.com.ar blogspot.com.au blogspot.com.br blogspot.com.by blogspot.com.co blogspot.com.cy blogspot.com.ee blogspot.com.eg blogspot.com.es blogspot.com.mt blogspot.com.ng blogspot.com.tr blogspot.com.uy blogspot.de blogspot.gr blogspot.in blogspot.mx blogspot.ch blogspot.fr blogspot.ie blogspot.it blogspot.pt blogspot.ro blogspot.sg blogspot.be blogspot.no blogspot.se blogspot.jp blogspot.in blogspot.ae blogspot.al blogspot.am blogspot.ba blogspot.bg blogspot.ch blogspot.cl blogspot.cz blogspot.dk blogspot.fi blogspot.gr blogspot.hk blogspot.hr blogspot.hu blogspot.ie blogspot.is blogspot.kr blogspot.li blogspot.lt blogspot.lu blogspot.md blogspot.mk blogspot.my blogspot.nl blogspot.no blogspot.pe blogspot.qa blogspot.ro blogspot.ru blogspot.se blogspot.sg blogspot.si blogspot.sk blogspot.sn blogspot.tw blogspot.ug blogspot.cat twimg.edgesuite.net").split()


def parse_gfwlist(text):
    """GFWList 是 base64 编码的 ABP 规则，提取域名（后缀匹配）。

    口径对齐 cokebar/gfwlist2dnsmasq（MetaCubeX 用的就是它）：忽略注释、
    @@ 白名单与 IP 行，剥 ||/| 与协议头，截路径，通配符归约到域名，
    再补入其固定的 Google/Blogspot 域名表。
    """
    try:
        decoded = base64.b64decode(text).decode("utf-8", "replace")
    except Exception:
        decoded = text
    domains = set(_GFW_EXTRA)
    for raw in decoded.splitlines():
        if _GFW_IGNORE_RE.search(raw):
            continue
        line = _GFW_TAIL_RE.sub("", _GFW_HEAD_RE.sub("", raw))
        if not _GFW_DOMAIN_RE.search(line):
            continue
        line = _GFW_WILDCARD_RE.sub(r"\4", line).strip().lower()
        # 含 ^、: 等非法字符的行在 MetaCubeX 侧会被域名校验丢弃，这里同样丢弃
        if _GFW_DOMAIN_RE.fullmatch(line):
            domains.add(line)
    return sorted(domains)


def polish(entries):
    """去掉已被父域名后缀条目覆盖的子域名条目（对齐 MetaCubeX 的 Polish）。

    domain 条目覆盖其子域名的 domain/full 条目；带属性的父条目只覆盖
    属性相同或无属性的子条目。keyword/regexp 不参与。
    """
    parents = set()
    for e in entries:
        if e.kind == "domain":
            parents.add(e.value)
            if e.attrs:
                parents.add(e.value + ":" + ",".join(sorted(e.attrs)))
    result = []
    for e in entries:
        if e.kind in ("keyword", "regexp"):
            result.append(e)
            continue
        key = e.value
        if e.attrs:
            key = e.value + ":" + ",".join(sorted(e.attrs))
        if e.kind == "full":
            key = "." + key
        redundant = False
        while "." in key:
            key = key.split(".", 1)[1]
            if key in parents:
                redundant = True
                break
        if not redundant:
            result.append(e)
    return result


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
    """mihomo domain 文本：后缀写 +.域名，精确写裸域名；keyword/regexp 不进 domain 文本，返回丢弃数。"""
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

    # cn = DLC cn + dnsmasq-china accelerated，排除 cn-remove 的 top
    # 顶级后缀条目，再做子域名去重（对齐 MetaCubeX 口径）
    china_conf = src_root / "dnsmasq-china-list" / "accelerated-domains.china.conf"
    cn = {e.key(): e for e in result["cn"]}
    for domain in parse_dnsmasq_china(china_conf.read_text(encoding="utf-8")):
        cn.setdefault(("domain", domain), Entry("domain", domain, frozenset()))
    cn.pop(("domain", "top"), None)
    result["cn"] = polish(list(cn.values()))

    # gfw 来自 GFWList；geolocation-!cn = DLC 同名 + gfw，
    # 排除带 @cn 属性与 .cn 后缀的条目（对齐 MetaCubeX 口径）
    gfw_domains = parse_gfwlist(
        (src_root / "gfwlist" / "gfwlist.txt").read_text(encoding="utf-8"))
    result["gfw"] = polish(
        [Entry("domain", d, frozenset()) for d in gfw_domains])

    geo = {}
    for e in result["geolocation-!cn"]:
        if "cn" in e.attrs or e.value.endswith(".cn"):
            continue
        geo[e.key()] = e
    for domain in gfw_domains:
        if not domain.endswith(".cn"):
            geo.setdefault(("domain", domain), Entry("domain", domain, frozenset()))
    for domain in ("ipleak.net", "browserleaks.org"):
        geo.setdefault(("domain", domain), Entry("domain", domain, frozenset()))
    result["geolocation-!cn"] = polish(list(geo.values()))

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
