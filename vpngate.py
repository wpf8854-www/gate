#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测与优选入口流水线（模板仓库）。

流程:
  1. 多源合并抓取 VPN Gate 原始节点（官方 API + 活跃 GitHub 镜像合并，扩大候选池）
  2. 只保留带 TCP 入口的 SSTP 节点（VPN Gate 的 TCP 端口即 SSTP 端口）
  3. (host, port) + (ip, port) 双重去重 → 按 Ping/Score 预排序 → 按上限截断（保护 Worker 免费额度）
  4. 并发调用检测 Worker（仅对瞬态超时重试，遇 HTTP 429 自动熔断）
  5. 合并静态多端口三网优选域名与优选 API 端点，并发执行真 Cloudflare 探活（不消耗 Worker 额度）
  6. 住宅与低延迟出口分配多条不同主机的活跃优选入口轮换，生成 public/data.json + index.html + nodes.txt

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 1

# Cloudflare Workers 免费版每日请求额度（仅用于日志占比提示）
CF_FREE_DAILY_REQUESTS = 100_000

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP。
DEFAULT_VPNGATE_API = "http://www.vpngate.net/api/iphone/"
DEFAULT_VPNGATE_MIRROR = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)
DEFAULT_VPNGATE_EXTRA_MIRRORS = (
    "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
)
DEFAULT_OPTIMAL_API = ""

# 占位符检测：命中任意一个就认为用户还没配置
PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# 默认多端口三网优选域名池（原有 30 个 + bestcf 优选新增 55 个，去重后共 85 个）；
# 运行前由 Runner 直接做真 CF 探活过滤（零 Worker 额度）
DEFAULT_EDGE_HOSTS = [
    # 443 优选域名（20 个三网优化核心池）
    "mfa.gov.ua:443",
    "saas.sin.fan:443",
    "store.ubi.com:443",
    "openai.com:443",
    "cf.0sm.com:443",
    "www.shopify.com:443",
    "cf.877774.xyz:443",
    "cdns.doon.eu.org:443",
    "cdn.664667.xyz:443",
    "www.nexusmods.com:443",
    "cf.090227.xyz:443",
    "cloudflare.182682.xyz:443",
    "cf.licdn.top:443",
    "freeyx.cloudflare88.eu.org:443",
    "bestcf.onecf.eu.org:443",
    "icook.tw:443",
    "www.visa.com.sg:443",
    "www.csgo.com:443",
    "ip.sb:443",
    "www.cloudflare-cn.com:443",
    # 8443 优选域名（与 443 交替分配，降低单端口拥堵与封锁风险）
    "saas.sin.fan:8443",
    "cf.090227.xyz:8443",
    "cloudflare.182682.xyz:8443",
    "cf.877774.xyz:8443",
    "cf.0sm.com:8443",
    "openai.com:8443",
    "www.shopify.com:8443",
    "www.visa.com.sg:8443",
    "icook.tw:8443",
    "ip.sb:8443",
    # 电信优选多端口补充池（来自 bestcf-domains-20261215-095247.txt，已去重）
    "cdn.667891.xyz:2083",
    "vps.cheng2001.top:443",
    "cdn.204910.best:2096",
    "academy.7shifts.com:8443",
    "www.zendesk.com:2053",
    "www.wto.org:2083",
    "idc.urkeji.com:443",
    "uspto.gov:8443",
    "funko.com:2083",
    "cf.nyanya.moe:443",
    "auto.dolby.dpdns.org:2096",
    "prizepicks.com:2083",
    "spring.io:2053",
    "m.iyf.tv:2087",
    "api.gzcrtw.com:2083",
    "cdn.ctn32.us.kg:2083",
    "www.sloomb.com:2087",
    "staticdelivery.nexusmods.com:443",
    "wppaunz.com:2087",
    "www.udacity.com:2096",
    "www.gov.il:2053",
    "www.blibli.com:2096",
    "www.deepl.com:8443",
    "www.bis.gov:2096",
    "dnew.cc:2053",
    "www.jp.pima.gov:8443",
    "store.ubi.com:2087",
    "serviceshub.samsclub.com:8443",
    "saas.sin.fan:2083",
    "baota.us.kg:2096",
    "constitution.congress.gov:2087",
    "www.mastervolt.com:2053",
    "www.sage.com:8443",
    "stores.staples.com:2083",
    "dianomi.com:8443",
    "bbs.alipansou.com:2087",
    "saas.072159.xyz:8443",
    "www.vmware.com:443",
    "www.crazygames.fr:2053",
    "jellyfin.roddy.eu.cc:8443",
    "www.dentoncounty.gov:2083",
    "cf.3666888.xyz:2087",
    "ali.nonull.pp.ua:443",
    "op.chinwa.eu.cc:2053",
    "www.wuduanyun.com:2053",
    "api.uniapi.io:2083",
    "www.donaldjtrump.com:2087",
    "w3.org:443",
    "dango.co:2053",
    "jquery.com:2083",
    "newsroom.avalara.com:2083",
    "www.copilot.com:8443",
    "www.scayle.com:2087",
    "cdn.sketch.com:8443",
    "i.pixiv.re:2083",
]

NON_TLS_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}

# 明确属于永久性失败或限流的特征：命中则不再重试，避免白耗 Cloudflare Worker 额度
NON_RETRYABLE_ERROR_MARKERS = (
    "http 400",
    "http 401",
    "http 403",
    "http 404",
    "http 429",
    "too many requests",
    "quota",
    "refused",
    "econnrefused",
    "nxdomain",
    "enotfound",
    "no such host",
    "invalid",
    "unauthorized",
    "auth failed",
)

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _is_ip_literal(host: str) -> bool:
    if ":" in host:
        return True
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），
