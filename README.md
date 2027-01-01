# rules-dat

geosite / geoip 规则数据仓库：全分类、多格式，每日自动构建。

## 分支与布局

`main` 分支只放构建脚本与本文档；成品在两个孤儿分支，每日构建后
force-push 覆盖，不留历史。

### meta 分支（mihomo / Surge / Loon / Shadowrocket / Quantumult X）

```
geo/geosite/classical/<分类>.list   classical 文本：DOMAIN / DOMAIN-SUFFIX /
                                    DOMAIN-KEYWORD / DOMAIN-REGEX
geo/geosite/<分类>.list             domain 文本：+.后缀 表示后缀匹配，裸域名表示精确
geo/geosite/<分类>.mrs              mihomo 二进制（behavior: domain）
geo/geoip/classical/<分类>.list     IP-CIDR / IP-CIDR6
geo/geoip/<分类>.list               纯 CIDR 文本（behavior: ipcidr）
geo/geoip/<分类>.mrs                mihomo 二进制（behavior: ipcidr）
stats.json                          每分类条数（熔断比对与自查用）
```

### sing 分支（sing-box）

```
geo/geosite/<分类>.srs   sing-box 二进制规则集（另附同名 .json 源文件）
geo/geoip/<分类>.srs
stats.json
```

分类覆盖 domain-list-community 的全部 geosite 分类（另含派生的 `gfw`，
以及凡带 `@cn` 属性条目的分类自动生成的 `<分类>@cn` 变体，如
`apple@cn`、`microsoft@cn`、`steam@cn`、`google@cn`），geoip 覆盖
Loyalsoldier/geoip 的全部国家/地区与服务分类（cn、private、google、
telegram、netflix 等）。

## 调用方式

mihomo rule-provider（以 cn 为例）：

```yaml
rule-providers:
  cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/thNylHx/rules-dat/meta/geo/geosite/cn.mrs"
    interval: 86400
```

Surge / Loon 等用 classical 文本：

```
RULE-SET,https://raw.githubusercontent.com/thNylHx/rules-dat/meta/geo/geosite/classical/cn.list,DIRECT
```

注意 classical 里的 `DOMAIN-REGEX` 是 mihomo 写法，Surge 不支持该类型，
Surge 消费端需自行剔除该类型行（条数很少，见 stats.json 的
`dropped_keyword_regexp` 字段；该字段同时是 domain 文本与 .mrs 里
放不下的 keyword/regexp 条数）。

sing-box：

```json
{
  "route": {
    "rule_set": [
      {
        "type": "remote",
        "tag": "geosite-cn",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/thNylHx/rules-dat/sing/geo/geosite/cn.srs"
      }
    ]
  }
}
```

## 数据来源与派生口径

| 数据 | 来源 |
| --- | --- |
| geosite 全分类 | [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) `data/` |
| cn 的国内域名补充 | [felixonmars/dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) `accelerated-domains.china.conf` |
| gfw 分类 | [gfwlist/gfwlist](https://github.com/gfwlist/gfwlist)（ABP 规则提取域名） |
| geoip 全分类 | [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) `release` 分支 `text/*.txt`（其底层为 MaxMind GeoLite2，CN 段换 china-operator-ip，并带服务分类） |

派生分类口径对齐 MetaCubeX：

- `cn` = DLC `cn` + dnsmasq-china accelerated，排除 `top` 顶级后缀
  条目，并去掉已被父域名覆盖的子域名条目。
- `gfw` 按 gfwlist2dnsmasq 口径从 GFWList 提取，含其固定补入的
  Google/Blogspot 域名表，同样做子域名去重。
- `geolocation-!cn` = DLC `geolocation-!cn` + `gfw` + `ipleak.net`、
  `browserleaks.org`，排除带 `@cn` 属性与 `.cn` 后缀的条目，并做
  子域名去重。
- `category-ads-all` 直接用 DLC 同名分类（其 include 组成见上游
  `data/category-ads-all`）。
- `gfw` 只提取能归约到域名的 ABP 规则，白名单（`@@`）与正则规则不收。

构建脚本 `scripts/build.py` 只用 Python 标准库；`.mrs` 由 mihomo 官方
二进制 `convert-ruleset` 编译，`.srs` 由 sing-box 官方二进制
`rule-set compile` 编译。每日北京时间 07:00 由 GitHub Actions 构建
（错开 MetaCubeX 06:30 那轮）。发布前与上一版 `stats.json` 比对条数，
单分类骤降超过 30%（且旧条数 ≥ 100）时熔断中止、不覆盖旧成品，
确认无误后可手动触发并勾选 allow_drop 发布。

## 同类仓库

构建方式与分类口径参考了以下同类项目，数据直接来自上表源头：

- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)：
  mihomo 官方规则数据，分支与目录布局与本仓库相同，另提供
  `geosite.dat` / `geoip.dat` / `country.mmdb` 等整库文件。
- [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)：
  geosite/geoip 增强版 dat，cn / geolocation-!cn / gfw 口径的主要参照。
- [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip)：
  本仓库 geoip 分类的来源。
- [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata)：
  mihomo / sing-box 双格式规则集，cn / proxy 的 @cn 口径处理可对照。
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)：
  geosite 分类的源头。

本仓库不提供整库文件，需要 `geosite.dat` / `country.mmdb` 的客户端
请用上面 MetaCubeX 或 Loyalsoldier 的发布。

## 许可证与署名

构建脚本与本文档以 MIT 许可证发布。成品数据版权归各上游所有，遵循其
各自许可证：domain-list-community 为 MIT，dnsmasq-china-list 为
MIT，GFWList 为 LGPL-2.1，Loyalsoldier/geoip 为 CC BY-SA 4.0
（其 MaxMind GeoLite2 底层数据署名：This product includes GeoLite2
data created by MaxMind, available from https://www.maxmind.com）。
转载或再分发成品时请保留上述署名。
