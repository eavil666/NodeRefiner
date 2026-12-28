import argparse
import base64
import csv
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse

import requests
import urllib3
import yaml

# 仅在显式关闭 SSL 校验时禁用告警
DEFAULT_OUTPUT_DIR = "output"
DEFAULT_LOG_DIR = "logs"
MAX_CONTENT_BYTES = 10 * 1024 * 1024  # 单源最大响应体 10MB，防止误抓大文件撑爆内存

PROTOCOL_ALIASES: Dict[str, str] = {
    "wg": "wireguard",
    "hy2": "hysteria2",
    "shadowsocksr": "ssr",
}

CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def normalize_protocol(ptype: str) -> str:
    p = str(ptype or "").strip().lower()
    return PROTOCOL_ALIASES.get(p, p)


def safe_quote(value: Any, safe: str = "") -> str:
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", errors="replace")
    return quote(str(value), safe=safe)


def b64_encode_nopad(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("utf-8").rstrip("=")


def atomic_write_json(path: str, payload: Any) -> None:
    """使用同目录临时文件 + os.replace 原子写入 JSON，避免中断导致文件损坏"""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def setup_logger(log_dir: str) -> logging.Logger:
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, "url_processor.log")
    root_logger = logging.getLogger("ProxyFlow")
    if root_logger.handlers:
        return root_logger
    root_logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")

    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setFormatter(formatter)
    sh = logging.StreamHandler()
    sh.setFormatter(formatter)

    root_logger.addHandler(fh)
    root_logger.addHandler(sh)
    return root_logger


logger = setup_logger(DEFAULT_LOG_DIR)


@dataclass
class ProxyInfo:
    """代理信息数据类，统一协议归一化、去重指纹、分享链接与 Xray 出站配置"""

    name: str
    type: str
    server: str
    port: int
    cipher: str = ""
    password: str = ""
    uuid: str = ""
    network: str = ""
    tls: bool = False
    udp: bool = True
    alterId: int = 0
    sni: str = ""
    host: str = ""
    ip: str = ""  # 显式定义 WireGuard/节点 IP 字段，不再动态挂载
    path: str = ""
    security: str = ""
    protocol: str = ""
    obfs: str = ""
    obfs_host: str = ""
    obfs_path: str = ""
    remarks: str = ""
    group: str = ""
    scy: str = ""
    alpn: List[str] = field(default_factory=list)
    skip_cert_verify: bool = False
    source_url: str = ""
    source_urls: List[str] = field(default_factory=list)

    # WireGuard 专属属性
    private_key: str = ""
    public_key: str = ""
    preshared_key: str = ""
    reserved: str = ""
    mtu: int = 1420

    def __post_init__(self) -> None:
        self.type = normalize_protocol(self.type)
        self.name = CTRL_CHAR_RE.sub("", str(self.name)).strip()[:128]
        self.server = str(self.server).strip()
        if isinstance(self.alpn, str):
            self.alpn = [x.strip() for x in self.alpn.split(",") if x.strip()]
        elif isinstance(self.alpn, list):
            self.alpn = [str(x).strip() for x in self.alpn if str(x).strip()]
        else:
            self.alpn = []

        if self.source_url and self.source_url not in self.source_urls:
            self.source_urls.append(self.source_url)

    def get_fingerprint(self) -> str:
        """生成代理的唯一指纹，用于精准去重"""
        ptype = self.type
        if ptype == "wireguard":
            key_part = self.private_key or self.public_key
            data = f"wireguard|{self.server}|{self.port}|{key_part}"
        elif ptype in ("vmess", "vless"):
            data = f"{ptype}|{self.server}|{self.port}|{self.uuid}"
        elif ptype in ("hysteria2", "hysteria"):
            data = f"{ptype}|{self.server}|{self.port}|{self.password}"
        elif ptype in ("trojan", "socks5", "http"):
            data = f"{ptype}|{self.server}|{self.port}|{self.password}"
        elif ptype in ("tuic", "anytls"):
            auth = self.uuid or self.password
            data = f"{ptype}|{self.server}|{self.port}|{auth}"
        elif ptype == "ssr":
            data = (
                f"ssr|{self.server}|{self.port}|{self.cipher}|{self.password}|"
                f"{self.protocol}|{self.obfs}|{self.obfs_host}|{self.obfs_path}"
            )
        elif ptype in ("ss", "mieru"):
            data = f"{ptype}|{self.server}|{self.port}|{self.password}|{self.cipher}"
        else:
            data = f"{ptype}|{self.server}|{self.port}|{self.uuid}|{self.password}"

        return hashlib.md5(data.encode("utf-8")).hexdigest()

    def _build_query(self, params: Dict[str, Any]) -> str:
        return "&".join(f"{k}={safe_quote(v)}" for k, v in params.items() if v is not None and str(v) != "")

    def to_share_link(self) -> str:
        """将自身属性转换为标准客户端一键导入分享链接"""
        ptype = self.type
        name_encoded = safe_quote(self.name)

        if ptype in ("hysteria2", "hysteria"):
            params = {}
            if self.obfs_host:
                params["obfs"] = self.obfs_host
            if self.sni:
                params["sni"] = self.sni
            if self.skip_cert_verify:
                params["insecure"] = "1"
            query = self._build_query(params)
            scheme = "hysteria2" if ptype == "hysteria2" else "hysteria"
            return f"{scheme}://{safe_quote(self.password)}@{self.server}:{self.port}" + (f"?{query}" if query else "") + f"#{name_encoded}"

        if ptype == "ssr":
            method = self.cipher or "aes-128-cfb"
            proto = self.protocol or "origin"
            obfs = self.obfs or "plain"
            password_b64 = b64_encode_nopad(self.password)
            auth = f"{self.server}:{self.port}:{proto}:{method}:{obfs}:{password_b64}"
            params = {}
            if self.obfs_host:
                params["obfsparam"] = b64_encode_nopad(self.obfs_host)
            if self.obfs_path:
                params["protoparam"] = b64_encode_nopad(self.obfs_path)
            params["remarks"] = b64_encode_nopad(self.remarks or self.name)
            if self.group:
                params["group"] = b64_encode_nopad(self.group)
            query = self._build_query(params)
            encoded = b64_encode_nopad(auth)
            return f"ssr://{encoded}/?{query}"

        if ptype == "mieru":
            params = {
                "sni": self.sni,
                "network": self.network,
                "path": self.path,
                "host": self.obfs_host,
            }
            query = self._build_query(params)
            return f"mieru://{safe_quote(self.password)}@{self.server}:{self.port}" + (f"?{query}" if query else "") + f"#{name_encoded}"

        if ptype == "tuic":
            params = {
                "alpn": ",".join(self.alpn) if self.alpn else "h3",
                "sni": self.sni or self.server,
            }
            if self.uuid and self.password:
                auth = f"{safe_quote(self.uuid)}:{safe_quote(self.password)}"
            else:
                auth = safe_quote(self.uuid or self.password)
            query = self._build_query(params)
            return f"tuic://{auth}@{self.server}:{self.port}?{query}#{name_encoded}"

        if ptype == "anytls":
            params = {
                "sni": self.sni or self.server,
                "allow_insecure": "1" if self.skip_cert_verify else "0",
            }
            if self.uuid and self.password:
                auth = f"{safe_quote(self.uuid)}:{safe_quote(self.password)}"
            else:
                auth = safe_quote(self.uuid or self.password)
            query = self._build_query(params)
            return f"anytls://{auth}@{self.server}:{self.port}?{query}#{name_encoded}"

        if ptype == "wireguard":
            params = {
                "privateKey": self.private_key,
                "publicKey": self.public_key,
                "mtu": str(self.mtu),
                "ip": self.ip or self.host or "10.0.0.2",
            }
            if self.preshared_key:
                params["presharedKey"] = self.preshared_key
            if self.reserved:
                params["reserved"] = self.reserved
            query = self._build_query(params)
            return f"wireguard://{self.server}:{self.port}?{query}#{name_encoded}"

        if ptype == "vless":
            params = {
                "encryption": "none",
                "security": self.security or ("tls" if self.tls else "none"),
                "sni": self.sni,
                "type": self.network or "tcp",
                "path": self.path,
                "host": self.host,
            }
            if self.alpn:
                params["alpn"] = ",".join(self.alpn)
            query = self._build_query(params)
            return f"vless://{safe_quote(self.uuid)}@{self.server}:{self.port}?{query}#{name_encoded}"

        if ptype == "vmess":
            vmess_config = {
                "v": "2",
                "ps": self.name,
                "add": self.server,
                "port": str(self.port),
                "id": self.uuid,
                "aid": str(self.alterId),
                "net": self.network or "tcp",
                "type": "none",
                "host": self.host,
                "path": self.path,
                "tls": "tls" if self.tls else "",
                "sni": self.sni,
            }
            if self.alpn:
                vmess_config["alpn"] = ",".join(self.alpn)
            json_str = json.dumps(vmess_config, sort_keys=True, ensure_ascii=False)
            encoded = base64.b64encode(json_str.encode("utf-8")).decode("utf-8")
            return f"vmess://{encoded}"

        if ptype == "trojan":
            params: Dict[str, Any] = {}
            if self.sni:
                params["sni"] = self.sni
            if self.network == "ws":
                params["type"] = "ws"
                if self.path:
                    params["path"] = self.path
                if self.host:
                    params["host"] = self.host
            if self.skip_cert_verify:
                params["allowInsecure"] = "1"
            query = self._build_query(params)
            return f"trojan://{safe_quote(self.password)}@{self.server}:{self.port}" + (f"?{query}" if query else "") + f"#{name_encoded}"

        if ptype == "ss":
            auth_b64 = b64_encode_nopad(f"{self.cipher}:{self.password}")
            return f"ss://{auth_b64}@{self.server}:{self.port}#{name_encoded}"

        if ptype in ("socks5", "http"):
            auth = ""
            if self.uuid and self.password:
                auth = f"{safe_quote(self.uuid)}:{safe_quote(self.password)}@"
            return f"{ptype}://{auth}{self.server}:{self.port}#{name_encoded}"

        return f"unknown://{self.server}:{self.port}#{name_encoded}"

    def _build_stream_settings(self) -> Dict[str, Any]:
        """为 Xray Outbound 构建基础传输层与 TLS 配置"""
        network = (self.network or "tcp").lower()
        stream: Dict[str, Any] = {"network": network}

        security = (self.security or ("tls" if self.tls else "none")).lower()
        if security in ("tls", "reality"):
            stream["security"] = security
            tls_settings: Dict[str, Any] = {"allowInsecure": self.skip_cert_verify}
            if self.sni or self.host:
                tls_settings["serverName"] = self.sni or self.host
            if self.alpn:
                tls_settings["alpn"] = self.alpn
            stream["tlsSettings" if security == "tls" else "realitySettings"] = tls_settings

        if network == "ws":
            ws_settings: Dict[str, Any] = {}
            if self.path:
                ws_settings["path"] = self.path
            if self.host:
                ws_settings["headers"] = {"Host": self.host}
            stream["wsSettings"] = ws_settings
        elif network == "grpc" and self.path:
            stream["grpcSettings"] = {"serviceName": self.path}

        return stream

    def to_xray_outbound(self) -> Optional[Dict[str, Any]]:
        """生成对应 Xray Outbound 核心 JSON 配置块（含基础传输层/TLS）"""
        ptype = self.type
        if ptype == "wireguard":
            raw_ips = self.ip or self.host or "10.0.0.2"
            ips = [x.strip() for x in raw_ips.split(",") if x.strip()] or ["10.0.0.2"]
            peer: Dict[str, Any] = {
                "publicKey": self.public_key,
                "endpoint": f"{self.server}:{self.port}",
            }
            if self.preshared_key:
                peer["presharedKey"] = self.preshared_key
            return {
                "protocol": "wireguard",
                "settings": {
                    "secretKey": self.private_key,
                    "address": ips,
                    "peers": [peer],
                    "mtu": self.mtu,
                },
            }

        if ptype == "vless":
            return {
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": self.server,
                        "port": self.port,
                        "users": [{"id": self.uuid, "encryption": "none"}],
                    }]
                },
                "streamSettings": self._build_stream_settings(),
            }

        if ptype == "vmess":
            return {
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": self.server,
                        "port": self.port,
                        "users": [{
                            "id": self.uuid,
                            "alterId": self.alterId,
                            "security": self.scy or "auto",
                        }],
                    }]
                },
                "streamSettings": self._build_stream_settings(),
            }

        if ptype in ("hysteria2", "hysteria"):
            return {
                "protocol": ptype,
                "settings": {
                    "servers": [{
                        "address": self.server,
                        "port": self.port,
                        "password": self.password,
                    }]
                },
                "streamSettings": self._build_stream_settings(),
            }

        return None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DuplicateManager:
    """全局增量重复数据管理器（支持原子落盘与多来源统一维护）"""

    def __init__(self, data_file: str):
        self.data_file = data_file
        self.processed_proxies: Dict[str, Dict[str, Any]] = {}
        self.processed_urls: Set[str] = set()
        self.load_processed_data()

    def load_processed_data(self) -> None:
        if not os.path.exists(self.data_file):
            return
        try:
            with open(self.data_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.processed_proxies = data.get("proxies", {}) or {}
                self.processed_urls = set(data.get("urls", []) or [])
            logger.info("已读取去重库：载入 %d 条历史代理记录，%d 条历史 URL", len(self.processed_proxies), len(self.processed_urls))
        except Exception as e:
            logger.error("加载去重数据库失败 (%s): %s", self.data_file, e)

    def save_processed_data(self) -> None:
        payload = {
            "proxies": self.processed_proxies,
            "urls": sorted(self.processed_urls),
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            atomic_write_json(self.data_file, payload)
            logger.info("去重库已原子保存 ── 累计记录: %d 条", len(self.processed_proxies))
        except Exception as e:
            logger.error("持久化去重库失败 (%s): %s", self.data_file, e)

    def is_url_processed(self, url: str) -> bool:
        return url in self.processed_urls

    def is_proxy_duplicate(self, fingerprint: str) -> bool:
        return fingerprint in self.processed_proxies

    def add_processed_url(self, url: str) -> None:
        self.processed_urls.add(url)

    def add_processed_proxy(self, proxy_info: ProxyInfo, fingerprint: str) -> None:
        self.processed_proxies[fingerprint] = proxy_info.to_dict()

    def update_proxy_source(self, fingerprint: str, new_source_url: str) -> bool:
        """若发现同一节点的新来源 URL，则更新记录并返回 True"""
        proxy_data = self.processed_proxies.get(fingerprint)
        if not proxy_data:
            return False

        sources = proxy_data.get("source_urls")
        if isinstance(sources, str):
            sources = [sources]
        elif not isinstance(sources, list):
            sources = []

        old_single = proxy_data.get("source_url")
        if old_single and old_single not in sources:
            sources.append(old_single)

        if new_source_url not in sources:
            sources.append(new_source_url)
            proxy_data["source_urls"] = sources
            return True
        return False


class YAMLConfigProcessor:
    """YAML 配置文件处理器（线程本地 Session 复用 + 直接 GET + 单次解析 + 原子写入）"""

    def __init__(
        self,
        output_dir: str = DEFAULT_OUTPUT_DIR,
        timeout: int = 20,
        retry_count: int = 2,
        verify_ssl: bool = False,
        follow_redirects: bool = True,
        skip_processed_urls: bool = True,
        max_workers: int = 15,
        max_content_bytes: int = MAX_CONTENT_BYTES,
    ):
        self.output_dir = output_dir
        self.timeout = timeout
        self.retry_count = retry_count
        self.verify_ssl = verify_ssl
        self.follow_redirects = follow_redirects
        self.skip_processed_urls = skip_processed_urls
        self.max_workers = max_workers
        self.max_content_bytes = max_content_bytes
        self._thread_local = threading.local()

        os.makedirs(self.output_dir, exist_ok=True)
        self.dup_manager = DuplicateManager(os.path.join(self.output_dir, "processed_proxies.json"))

        if not self.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _get_thread_session(self) -> requests.Session:
        """为每个工作线程复用独立 Session 与连接池"""
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers.update({
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
                ),
                "Accept": "text/yaml,text/plain,application/x-yaml,*/*;q=0.8",
                "Connection": "keep-alive",
            })
            adapter = requests.adapters.HTTPAdapter(pool_connections=4, pool_maxsize=4, max_retries=0)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            session.verify = self.verify_ssl
            self._thread_local.session = session
        return session

    @staticmethod
    def normalize_url(url: str) -> str:
        url = (url or "").strip()
        if not url:
            return ""
        lower_url = url.lower()
        if lower_url.startswith(("http://", "https://", "ftp://", "ws://", "wss://")):
            return url
        if ";" in url:
            parts = url.split("/", 1)
            parts[0] = parts[0].replace(";", ":", 1)
            url = parts[0] + ("/" + parts[1] if len(parts) > 1 else "")
        return url

    @staticmethod
    def looks_like_yaml(content: str) -> bool:
        """轻量特征预检，避免对纯 HTML/垃圾页面反复执行 yaml.safe_load"""
        if not content or not content.strip():
            return False
        sample = content[:8192].lower()
        indicators = (
            "proxies:", "mixed-port:", "port:", "mode:", "rules:",
            "type: vmess", "type: vless", "type: ss", "type: ssr",
            "type: shadowsocksr", "type: trojan", "type: wireguard",
            "type: wg", "type: hysteria2", "type: hy2", "type: hysteria",
            "type: mieru", "type: tuic", "type: anytls",
        )
        return any(ind in sample for ind in indicators)

    @staticmethod
    def clean_yaml_content(content: str) -> str:
        if content.startswith("\ufeff"):
            content = content[1:]
        return CTRL_CHAR_RE.sub("", content)

    @staticmethod
    def clean_content(content: str) -> str:
        if not content:
            return content
        lines = content.splitlines()
        cleaned_lines: List[str] = []
        in_yaml = False
        for line in lines:
            stripped = line.strip()
            low = line.lower()
            if (stripped.startswith("<") and stripped.endswith(">")) or "<script" in low or "<style" in low:
                continue
            if any(marker in line for marker in ("proxies:", "mixed-port:", "port:", "mode:")):
                in_yaml = True
            if in_yaml:
                cleaned_lines.append(line)
            if "---" in line and in_yaml:
                break
        if not cleaned_lines:
            for line in lines:
                stripped = line.strip()
                if ":" in stripped and not stripped.startswith(("<", "{", "[")) and len(stripped.split(":")) >= 2:
                    cleaned_lines.append(line)
        return "\n".join(cleaned_lines)

    def _read_response_text(self, response: requests.Response) -> Optional[str]:
        """流式读取并限制最大字节数，避免超大响应撑爆内存"""
        chunks: List[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=16384):
            if not chunk:
                continue
            total += len(chunk)
            if total > self.max_content_bytes:
                return None
            chunks.append(chunk)
        raw = b"".join(chunks)
        encoding = response.encoding or response.apparent_encoding or "utf-8"
        try:
            return raw.decode(encoding, errors="replace")
        except LookupError:
            return raw.decode("utf-8", errors="replace")

    def fetch_single_url_worker(self, url: str, index_str: str) -> Tuple[str, Optional[str], str]:
        """并发工作单元：去掉易被拦截的 HEAD 预检，直接 GET + 限制体积 + 指数退避"""
        if self.skip_processed_urls and self.dup_manager.is_url_processed(url):
            return url, None, "SKIP"

        normalized_url = self.normalize_url(url)
        has_scheme = bool(urlparse(normalized_url).scheme)
        candidate_urls = [normalized_url] if has_scheme else [f"https://{normalized_url}", f"http://{normalized_url}"]

        session = self._get_thread_session()
        backoff_delay = 1.5
        last_status = "FAILED_TIMEOUT_OR_NETWORK"

        for attempt in range(self.retry_count + 1):
            for candidate_url in candidate_urls:
                try:
                    current_timeout = self.timeout if attempt > 0 else min(self.timeout, 10)
                    logger.info("[%s][尝试 %d/%d] 抓取: %s", index_str, attempt + 1, self.retry_count + 1, candidate_url)

                    with session.get(
                        candidate_url,
                        timeout=current_timeout,
                        allow_redirects=self.follow_redirects,
                        stream=True,
                    ) as response:
                        if response.status_code in (404, 410):
                            return url, None, f"HTTP_{response.status_code}"
                        if response.status_code != 200:
                            last_status = f"HTTP_{response.status_code}"
                            continue

                        content = self._read_response_text(response)
                        if content is None:
                            return url, None, "CONTENT_TOO_LARGE"

                        if self.looks_like_yaml(content):
                            return url, content, "SUCCESS"

                        cleaned = self.clean_content(content)
                        if self.looks_like_yaml(cleaned):
                            return url, cleaned, "SUCCESS"

                        return url, None, "INVALID_YAML_FORMAT"

                except requests.exceptions.SSLError as e:
                    last_status = f"SSL_ERROR_{type(e).__name__}"
                    if session.verify:
                        session.verify = False
                        continue
                except requests.exceptions.Timeout:
                    last_status = "TIMEOUT"
                    continue
                except requests.exceptions.RequestException as e:
                    last_status = f"REQ_ERROR_{type(e).__name__}"
                    continue

            if attempt < self.retry_count:
                time.sleep(backoff_delay * (1.2 ** attempt))

        return url, None, last_status

    def validate_and_clean_proxy_dict(self, proxy: Any) -> Tuple[bool, Optional[Dict[str, Any]]]:
        if not isinstance(proxy, dict):
            return False, None

        ptype = normalize_protocol(proxy.get("type", ""))
        server_addr = str(proxy.get("server") or proxy.get("ip") or "").strip()
        name_val = CTRL_CHAR_RE.sub("", str(proxy.get("name", ""))).strip()

        if not ptype or not server_addr or not name_val:
            return False, None

        try:
            port_val = int(proxy.get("port", 0))
            if not (1 <= port_val <= 65535):
                return False, None
            proxy["port"] = port_val
        except (TypeError, ValueError):
            return False, None

        proxy["type"] = ptype
        proxy["server"] = server_addr
        proxy["name"] = name_val

        # 清理空 obfs
        if "obfs" in proxy:
            obfs_val = proxy["obfs"]
            if obfs_val and str(obfs_val).lower() != "none":
                obfs_pass = proxy.get("obfs-password", proxy.get("obfs_password", ""))
                if not obfs_pass and isinstance(proxy.get("plugin-opts"), dict):
                    obfs_pass = proxy["plugin-opts"].get("password", "")
                if not str(obfs_pass).strip():
                    proxy.pop("obfs", None)
                    proxy.pop("obfs-password", None)
                    proxy.pop("obfs_password", None)

        if ptype in ("tuic", "anytls"):
            if not str(proxy.get("uuid", "")).strip() and not str(proxy.get("password", "")).strip():
                return False, None
        elif ptype in ("hysteria2", "trojan"):
            if not str(proxy.get("password", "")).strip():
                return False, None
        elif ptype in ("vless", "vmess"):
            if not str(proxy.get("uuid", "")).strip():
                return False, None

        if ptype == "wireguard":
            private_key = str(proxy.get("private-key", proxy.get("private_key", ""))).strip()
            if not private_key or private_key.lower() == "none":
                return False, None
            proxy["private-key"] = private_key

            ip_field = proxy.get("ip", "10.0.0.2")
            if isinstance(ip_field, list):
                ip_val = str(ip_field[0]).strip() if ip_field else "10.0.0.2"
            else:
                ip_val = str(ip_field).strip()
            proxy["ip"] = ip_val if ip_val and ip_val.lower() != "none" else "10.0.0.2"
        elif ptype == "vmess":
            try:
                proxy["alterId"] = int(proxy.get("alterId", 0))
            except (TypeError, ValueError):
                proxy["alterId"] = 0

        if proxy.get("alpn"):
            raw_alpn = proxy["alpn"]
            if isinstance(raw_alpn, list):
                processed_alpn = [str(item).strip() for item in raw_alpn if item]
            elif isinstance(raw_alpn, str):
                processed_alpn = [item.strip() for item in raw_alpn.split(",") if item.strip()]
            else:
                processed_alpn = []
            if processed_alpn:
                proxy["alpn"] = processed_alpn
            else:
                proxy.pop("alpn", None)

        for key in ("sni", "host", "path"):
            if key in proxy and (proxy[key] == "" or proxy[key] is None):
                proxy.pop(key, None)

        return True, proxy

    def extract_all_proxies(self, config_content: str, source_url: str) -> List[ProxyInfo]:
        all_proxies: List[ProxyInfo] = []
        config_data: Any = None
        try:
            config_data = yaml.safe_load(config_content)
        except yaml.YAMLError as e:
            logger.debug("YAML 直接解析失败，尝试清洗后重试 (%s): %s", source_url, e)
            cleaned = self.clean_yaml_content(config_content)
            try:
                config_data = yaml.safe_load(cleaned)
            except yaml.YAMLError as e2:
                logger.warning("YAML 清洗后仍解析失败 (%s): %s", source_url, e2)
                return all_proxies

        if not isinstance(config_data, dict) or not isinstance(config_data.get("proxies"), list):
            return all_proxies

        for idx, proxy in enumerate(config_data["proxies"]):
            try:
                is_valid, cleaned_proxy = self.validate_and_clean_proxy_dict(proxy)
                if not is_valid or not cleaned_proxy:
                    continue

                ip_field = cleaned_proxy.get("ip", "")
                if isinstance(ip_field, list):
                    ip_str = ",".join(str(x).strip() for x in ip_field if str(x).strip())
                else:
                    ip_str = str(ip_field).strip() if ip_field else ""

                reserved_field = cleaned_proxy.get("reserved", "")
                if isinstance(reserved_field, list):
                    reserved_str = ",".join(map(str, reserved_field))
                else:
                    reserved_str = str(reserved_field)

                raw_host = str(cleaned_proxy.get("host", "")).strip()
                raw_mtu = cleaned_proxy.get("mtu", 1420)
                try:
                    mtu_val = int(raw_mtu)
                except (TypeError, ValueError):
                    mtu_val = 1420

                proxy_info = ProxyInfo(
                    name=cleaned_proxy["name"],
                    type=cleaned_proxy["type"],
                    server=cleaned_proxy["server"],
                    port=cleaned_proxy["port"],
                    cipher=str(cleaned_proxy.get("cipher", "")),
                    password=str(cleaned_proxy.get("password", "")),
                    uuid=str(cleaned_proxy.get("uuid", "")),
                    network=str(cleaned_proxy.get("network", "")),
                    tls=bool(cleaned_proxy.get("tls", False)),
                    udp=bool(cleaned_proxy.get("udp", True)),
                    alterId=int(cleaned_proxy.get("alterId", 0)),
                    sni=str(cleaned_proxy.get("sni", "")),
                    host=raw_host,
                    ip=ip_str,
                    path=str(cleaned_proxy.get("path", "")),
                    security=str(cleaned_proxy.get("security", "")),
                    protocol=str(cleaned_proxy.get("protocol", "")),
                    obfs=str(cleaned_proxy.get("obfs", "")),
                    obfs_host=str(cleaned_proxy.get("obfs-host", cleaned_proxy.get("obfs_host", raw_host))),
                    obfs_path=str(cleaned_proxy.get("obfs-path", cleaned_proxy.get("obfs_path", ""))),
                    remarks=str(cleaned_proxy.get("remarks", "")),
                    group=str(cleaned_proxy.get("group", "")),
                    scy=str(cleaned_proxy.get("scy", "")),
                    alpn=cleaned_proxy.get("alpn", []),
                    skip_cert_verify=bool(cleaned_proxy.get("skip-cert-verify", False)),
                    source_url=source_url,
                    private_key=str(cleaned_proxy.get("private-key", "")),
                    public_key=str(cleaned_proxy.get("public-key", "")),
                    preshared_key=str(cleaned_proxy.get("preshared-key", "")),
                    reserved=reserved_str,
                    mtu=mtu_val,
                )
                all_proxies.append(proxy_info)
            except Exception as e:
                logger.debug("节点 #%d 解析异常 (%s): %s", idx, source_url, e)

        return all_proxies

    def read_url_list(self, file_path: str) -> List[str]:
        """读取并去重 URL 列表"""
        urls: List[str] = []
        seen: Set[str] = set()
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                for line in f:
                    raw = line.strip()
                    if not raw or raw.startswith("#"):
                        continue
                    norm = self.normalize_url(raw)
                    if norm and norm not in seen:
                        seen.add(norm)
                        urls.append(raw)
            logger.info("已导入订阅源配置文件，去重后待处理 URL 共: %d 条", len(urls))
        except OSError as e:
            logger.error("读取 URL 配置文件失败 (%s): %s", file_path, e)
        return urls

    def _batch_save_proxies_to_disk(
        self,
        valid_results: List[Tuple[str, List[ProxyInfo]]],
        output_csv: str,
        output_json: str,
        output_links: str,
    ) -> Tuple[int, int]:
        """主线程串行落盘：CSV/links 追加 + JSON 原子重写，返回 (新增节点数, 重复节点数)"""
        existing_json_data: List[Dict[str, Any]] = []
        existing_index: Dict[str, Dict[str, Any]] = {}
        if os.path.exists(output_json):
            try:
                with open(output_json, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        existing_json_data = loaded
                        for item in existing_json_data:
                            fp = item.get("fingerprint")
                            if fp:
                                existing_index[fp] = item
            except Exception as e:
                logger.warning("读取现有 JSON 汇总失败，将重建索引 (%s): %s", output_json, e)

        csv_exists = os.path.exists(output_csv) and os.path.getsize(output_csv) > 0
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        new_total = 0
        dup_total = 0
        json_dirty = False

        with open(output_csv, "a", encoding="utf-8-sig", newline="") as f_csv,              open(output_links, "a", encoding="utf-8") as f_links:
            writer = csv.writer(f_csv, quoting=csv.QUOTE_MINIMAL, doublequote=True)
            if not csv_exists:
                writer.writerow([
                    "来源URL", "名称", "类型", "服务器", "端口", "加密方式",
                    "密码", "UUID", "网络协议", "TLS", "UDP", "提取时间", "分享链接",
                ])

            for url, proxies in valid_results:
                new_for_url: List[Tuple[str, ProxyInfo]] = []
                for p in proxies:
                    fp = p.get_fingerprint()
                    if self.dup_manager.is_proxy_duplicate(fp):
                        dup_total += 1
                        if self.dup_manager.update_proxy_source(fp, url):
                            if fp in existing_index:
                                existing_index[fp]["source_urls"] = self.dup_manager.processed_proxies[fp]["source_urls"]
                                json_dirty = True
                    else:
                        new_for_url.append((fp, p))
                        self.dup_manager.add_processed_proxy(p, fp)

                for fp, p in new_for_url:
                    share_link = p.to_share_link()
                    writer.writerow([
                        url, p.name, p.type, p.server, str(p.port), p.cipher,
                        p.password, p.uuid, p.network, str(p.tls), str(p.udp),
                        now_str, share_link,
                    ])
                    f_links.write(f"{share_link}\n")

                    proxy_data = p.to_dict()
                    proxy_data["fingerprint"] = fp
                    proxy_data["timestamp"] = now_str
                    proxy_data["share_link"] = share_link
                    proxy_data["xray_config"] = p.to_xray_outbound()
                    existing_json_data.append(proxy_data)
                    existing_index[fp] = proxy_data
                    json_dirty = True
                    new_total += 1

                self.dup_manager.add_processed_url(url)
                if new_for_url:
                    logger.info("持久化完成 ── 源 %s 新增节点 %d 个", url, len(new_for_url))

        if json_dirty:
            try:
                atomic_write_json(output_json, existing_json_data)
            except Exception as e:
                logger.error("原子更新 JSON 汇总文件失败 (%s): %s", output_json, e)

        return new_total, dup_total

    @staticmethod
    def save_failed_url(url: str, reason: str, failed_file: str) -> None:
        try:
            with open(failed_file, "a", encoding="utf-8") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} | {url} | {reason}\n")
        except OSError as e:
            logger.error("写入失败日志出错 (%s): %s", failed_file, e)

    def process_urls(
        self,
        input_file: str,
        output_csv: str,
        output_json: str,
        output_links: str,
        failed_log: str,
    ) -> int:
        start_time = time.time()
        logger.info("并发采集流水线启动... 线程池: %d | SSL校验: %s | 跳过已处理URL: %s",
                    self.max_workers, self.verify_ssl, self.skip_processed_urls)

        urls = self.read_url_list(input_file)
        if not urls:
            logger.warning("未读取到任何待处理 URL，流程结束")
            return 1

        total_urls = len(urls)
        fetched_contents: Dict[str, str] = {}
        failed_tracker: List[Tuple[str, str]] = []
        skipped_count = 0

        fetch_start = time.time()
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_url = {
                executor.submit(self.fetch_single_url_worker, url, f"{i}/{total_urls}"): url
                for i, url in enumerate(urls, 1)
            }
            for future in as_completed(future_to_url):
                url = future_to_url[future]
                try:
                    url, content, status = future.result()
                    if status == "SUCCESS" and content:
                        fetched_contents[url] = content
                    elif status == "SKIP":
                        skipped_count += 1
                    else:
                        failed_tracker.append((url, status))
                except Exception as e:
                    failed_tracker.append((url, f"THREAD_EXCEPTION_{type(e).__name__}: {e}"))

        fetch_elapsed = time.time() - fetch_start
        logger.info("并发抓取完成，耗时 %.2f 秒，成功拉取 %d 个源，跳过 %d 个源",
                    fetch_elapsed, len(fetched_contents), skipped_count)

        valid_batch_results: List[Tuple[str, List[ProxyInfo]]] = []
        for url, content in fetched_contents.items():
            proxies = self.extract_all_proxies(content, url)
            if not proxies:
                failed_tracker.append((url, "PARSED_BUT_ZERO_PROXIES_FOUND"))
                continue
            valid_batch_results.append((url, proxies))

        for url, reason in failed_tracker:
            self.save_failed_url(url, reason, failed_log)

        new_count, dup_count = 0, 0
        if valid_batch_results:
            new_count, dup_count = self._batch_save_proxies_to_disk(
                valid_batch_results, output_csv, output_json, output_links
            )

        self.dup_manager.save_processed_data()
        total_elapsed = time.time() - start_time
        logger.info(
            "流水线收官 (耗时 %.2fs) ── 总源: %d | 有效源: %d | 跳过: %d | 失败: %d | 新增节点: %d | 重复节点: %d",
            total_elapsed, total_urls, len(valid_batch_results), skipped_count, len(failed_tracker), new_count, dup_count,
        )

        # 若全部源均失败且无跳过（即有效运行但 0 成功），返回非 0 退出码供 CI 感知
        if not valid_batch_results and skipped_count == 0 and failed_tracker:
            return 2
        return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ProxyFlow-CI 并发订阅节点采集与去重流水线")
    parser.add_argument("-i", "--input", default=os.getenv("PROXYFLOW_INPUT", "urls.txt"), help="订阅源 URL 列表文件")
    parser.add_argument("-o", "--output-dir", default=os.getenv("PROXYFLOW_OUTPUT_DIR", DEFAULT_OUTPUT_DIR), help="输出目录")
    parser.add_argument("--timeout", type=int, default=int(os.getenv("PROXYFLOW_TIMEOUT", "20")), help="单次请求超时秒数")
    parser.add_argument("--retries", type=int, default=int(os.getenv("PROXYFLOW_RETRIES", "2")), help="失败重试次数")
    parser.add_argument("--workers", type=int, default=int(os.getenv("PROXYFLOW_WORKERS", "15")), help="并发线程数")
    parser.add_argument("--verify-ssl", action="store_true", default=os.getenv("PROXYFLOW_VERIFY_SSL", "0") == "1", help="启用 SSL 证书校验")
    parser.add_argument("--no-skip-processed", action="store_true", default=os.getenv("PROXYFLOW_NO_SKIP", "0") == "1", help="不跳过历史已处理 URL")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    os.makedirs(args.output_dir, exist_ok=True)
    os.makedirs(DEFAULT_LOG_DIR, exist_ok=True)

    if not os.path.exists(args.input):
        with open(args.input, "w", encoding="utf-8") as f:
            f.write("# 在此填入订阅源链接，每行一个\n")
        print(f"首次初始化完成！已在路径创建 {args.input}。")
        return 0

    processor = YAMLConfigProcessor(
        output_dir=args.output_dir,
        timeout=args.timeout,
        retry_count=args.retries,
        verify_ssl=args.verify_ssl,
        follow_redirects=True,
        skip_processed_urls=not args.no_skip_processed,
        max_workers=args.workers,
    )

    return processor.process_urls(
        input_file=args.input,
        output_csv=os.path.join(args.output_dir, "all_proxies.csv"),
        output_json=os.path.join(args.output_dir, "all_proxies.json"),
        output_links=os.path.join(args.output_dir, "all_links.txt"),
        failed_log=os.path.join(args.output_dir, "failed_urls.txt"),
    )


if __name__ == "__main__":
    sys.exit(main())
