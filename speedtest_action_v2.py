import argparse
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests
import yaml

# ⚙️ 默认配置
DEFAULT_OUTPUT_DIR = "output"
DEFAULT_LOG_DIR = "logs"
DEFAULT_MIHOMO_PATH = "./mihomo"
DEFAULT_CONTROLLER_PORT = 9090
DEFAULT_MAX_WORKERS = 60
DEFAULT_TIMEOUT_MS = 2500
DEFAULT_HTTP_TIMEOUT = 4
DEFAULT_BATCH_SIZE = 300
DEFAULT_TEST_URL = "http://www.gstatic.com/generate_204"
DEFAULT_STARTUP_WAIT_SEC = 15

PROTOCOL_ALIASES: Dict[str, str] = {
    "wg": "wireguard",
    "hy2": "hysteria2",
    "shadowsocks": "ss",
    "shadowsocksr": "ssr",
}

SUPPORTED_TYPES = {
    "ss", "snell", "vmess", "vless", "trojan", "hysteria",
    "hysteria2", "tuic", "wireguard", "ssr", "socks5", "http",
}

VALID_SSR_OBFS = {
    "plain", "http_simple", "http_post", "random_head",
    "tls1.2_ticket_auth", "tls1.2_ticket_fastauth",
}

NON_NODE_TYPES = {
    "Selector", "URLTest", "Fallback", "LoadBalance", "Direct", "Reject",
}

META_FIELDS = {
    "fingerprint", "timestamp", "share_link", "xray_config",
    "source_urls", "source_url",
}

_thread_local = threading.local()


def setup_logger(log_dir: str) -> logging.Logger:
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, "speedtest_action.log")
    root_logger = logging.getLogger("SpeedTest")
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


def atomic_write_json(path: str, payload: Any) -> None:
    """使用同目录临时文件 + os.replace 原子写入 JSON"""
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


def get_thread_session() -> requests.Session:
    """为每个工作线程复用独立 Session 与连接池"""
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=4, pool_maxsize=4, max_retries=0)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        _thread_local.session = session
    return session


def is_port_open(port: int, host: str = "127.0.0.1") -> bool:
    """检查指定端口是否已监听，自动释放 Socket"""
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False


def normalize_proxy_record(
    raw: Dict[str, Any],
    idx: int,
    seen_names: Dict[str, int],
) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """清洗并校验单个节点，返回 (mihomo_proxy_dict, explicit_meta_dict)"""
    if not isinstance(raw, dict):
        return None

    raw_name = str(raw.get("name", "")).strip()
    if not raw_name or raw_name == "None":
        return None

    raw_type = str(raw.get("type", "")).strip().lower()
    ptype = PROTOCOL_ALIASES.get(raw_type, raw_type)
    if ptype not in SUPPORTED_TYPES:
        return None

    server = str(raw.get("server", "")).strip()
    if not server or server == "None":
        return None

    try:
        port = int(raw.get("port", 0))
        if not (1 <= port <= 65535):
            return None
    except (TypeError, ValueError):
        return None

    clean_proxy = {k: v for k, v in raw.items() if k not in META_FIELDS}
    clean_proxy["type"] = ptype
    clean_proxy["server"] = server
    clean_proxy["port"] = port

    # 统一字段名
    key_renames = {
        "skip_cert_verify": "skip-cert-verify",
        "private_key": "private-key",
        "public_key": "public-key",
        "preshared_key": "preshared-key",
        "obfs_password": "obfs-password",
    }
    for old_k, new_k in key_renames.items():
        if old_k in clean_proxy:
            clean_proxy[new_k] = clean_proxy.pop(old_k)

    # 协议级校验
    if ptype == "ssr":
        ssr_obfs = str(clean_proxy.get("obfs", "")).strip().lower()
        if not ssr_obfs or ssr_obfs == "none" or ssr_obfs not in VALID_SSR_OBFS:
            return None
        clean_proxy["obfs"] = ssr_obfs
        if not str(clean_proxy.get("protocol", "")).strip():
            clean_proxy["protocol"] = "origin"
    elif ptype == "tuic":
        uuid_val = str(clean_proxy.get("uuid") or clean_proxy.get("password") or clean_proxy.get("token") or "").strip()
        if not uuid_val or uuid_val == "None":
            return None
        clean_proxy["uuid"] = uuid_val
        clean_proxy.pop("transport", None)
        clean_proxy.pop("username", None)
    elif ptype in ("hysteria", "hysteria2"):
        pwd = str(clean_proxy.get("password", "")).strip()
        if not pwd or pwd == "None":
            return None
    elif ptype in ("vmess", "vless"):
        uid = str(clean_proxy.get("uuid", "")).strip()
        if not uid or uid == "None":
            return None
    elif ptype == "wireguard":
        ip_val = str(clean_proxy.get("ip", "")).strip()
        if not ip_val or ip_val == "None":
            host_val = str(clean_proxy.get("host", "")).strip()
            clean_proxy["ip"] = host_val if host_val and host_val != "None" else "10.0.0.2"
        clean_proxy.pop("host", None)
        if not str(clean_proxy.get("private-key", "")).strip():
            return None

    # 清理无效 obfs
    if "obfs" in clean_proxy and ptype != "ssr":
        obfs_type = str(clean_proxy["obfs"]).strip().lower()
        if obfs_type and obfs_type != "none":
            has_password = bool(str(clean_proxy.get("obfs-password", "")).strip())
            if not has_password and isinstance(clean_proxy.get("plugin-opts"), dict):
                has_password = bool(str(clean_proxy["plugin-opts"].get("password", "")).strip())
            if not has_password:
                clean_proxy.pop("obfs", None)
                clean_proxy.pop("obfs-password", None)

    # 归一化 alpn
    raw_alpn = clean_proxy.get("alpn")
    if raw_alpn:
        if isinstance(raw_alpn, list):
            final_alpn = [str(x).strip() for x in raw_alpn if str(x).strip()]
        elif isinstance(raw_alpn, str):
            final_alpn = [x.strip() for x in raw_alpn.split(",") if x.strip()]
        else:
            final_alpn = []
        if final_alpn:
            clean_proxy["alpn"] = final_alpn
        else:
            clean_proxy.pop("alpn", None)
    else:
        clean_proxy.pop("alpn", None)

    # 生成全局唯一测速名称，避免同名覆盖和 _dup 反查串线
    if raw_name not in seen_names:
        seen_names[raw_name] = 1
        temp_name = raw_name
    else:
        count = seen_names[raw_name]
        temp_name = f"{raw_name}__{count}"
        seen_names[raw_name] += 1

    clean_proxy["name"] = temp_name
    meta = {
        "temp_name": temp_name,
        "original_name": raw_name,
        "type": ptype,
        "server": server,
        "port": port,
        "fingerprint": str(raw.get("fingerprint", "")),
        "share_link": str(raw.get("share_link", "")),
        "index": idx,
    }
    return clean_proxy, meta


def load_and_prepare_nodes(input_json: str) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """读取 all_proxies.json，返回 (清洗后的节点列表, temp_name -> meta 显式映射)"""
    if not os.path.exists(input_json):
        logger.error("找不到去重库文件: %s，请先运行前置抓取步骤", input_json)
        return [], {}

    try:
        with open(input_json, "r", encoding="utf-8") as jf:
            raw_list = json.load(jf)
    except Exception as e:
        logger.error("解析 %s 失败: %s", input_json, e)
        return [], {}

    if not isinstance(raw_list, list):
        logger.error("%s 顶层结构不是列表，无法加载", input_json)
        return [], {}

    prepared: List[Dict[str, Any]] = []
    meta_map: Dict[str, Dict[str, Any]] = {}
    seen_names: Dict[str, int] = {}

    for idx, item in enumerate(raw_list):
        result = normalize_proxy_record(item, idx, seen_names)
        if result is None:
            continue
        clean_proxy, meta = result
        prepared.append(clean_proxy)
        meta_map[meta["temp_name"]] = meta

    logger.info("节点预处理完成：原始 %d 条，过滤后合规可测节点 %d 条", len(raw_list), len(prepared))
    return prepared, meta_map


def write_batch_config(
    proxies: List[Dict[str, Any]],
    config_path: str,
    controller_port: int,
) -> None:
    """为单个测速批次生成临时 Mihomo 配置"""
    config = {
        "port": 7890,
        "socks-port": 7891,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "external-controller": f"127.0.0.1:{controller_port}",
        "secret": "",
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "SPEEDTEST_GROUP",
                "type": "select",
                "proxies": [p["name"] for p in proxies],
            }
        ],
    }
    with open(config_path, "w", encoding="utf-8") as wf:
        yaml.safe_dump(config, wf, allow_unicode=True, sort_keys=False)


def test_single_proxy(
    name: str,
    api_url: str,
    test_url: str,
    timeout_ms: int,
    http_timeout: float,
) -> Tuple[str, int]:
    """并发工作单元：复用线程级 Session 请求 Mihomo delay 接口"""
    encoded_name = quote(name, safe="")
    encoded_url = quote(test_url, safe="")
    endpoint = f"{api_url}/proxies/{encoded_name}/delay?url={encoded_url}&timeout={timeout_ms}"
    session = get_thread_session()
    try:
        res = session.get(endpoint, timeout=http_timeout)
        if res.status_code == 200:
            delay = int(res.json().get("delay", -1))
            if delay > 0:
                return name, delay
    except (requests.RequestException, ValueError, TypeError) as e:
        logger.debug("节点测速失败 (%s): %s", name, e)
    return name, -1


def stop_process_safely(process: Optional[subprocess.Popen]) -> None:
    if not process or process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        logger.warning("Mihomo 进程未在 5s 内退出，执行强制 kill")
        process.kill()
        process.wait(timeout=3)
    except OSError as e:
        logger.warning("停止 Mihomo 进程时出错: %s", e)


def test_single_batch(
    batch_idx: int,
    total_batches: int,
    batch_proxies: List[Dict[str, Any]],
    args: argparse.Namespace,
    dummy_dir: str,
) -> Tuple[Dict[str, int], bool]:
    """启动独立 Mihomo 实例测速单个批次，返回 (延迟结果字典, 内核是否正常启动)"""
    config_path = os.path.join(args.output_dir, f"temp_mihomo_batch_{batch_idx}.yaml")
    kernel_log = os.path.join(args.log_dir, f"mihomo_kernel_batch_{batch_idx}.log")
    api_url = f"http://127.0.0.1:{args.controller_port}"

    write_batch_config(batch_proxies, config_path, args.controller_port)

    process: Optional[subprocess.Popen] = None
    log_fh = None
    valid_delays: Dict[str, int] = {}
    kernel_ok = False

    try:
        log_fh = open(kernel_log, "w", encoding="utf-8")
        process = subprocess.Popen(
            [args.mihomo_path, "-f", config_path, "-d", dummy_dir],
            stdout=log_fh,
            stderr=log_fh,
        )

        for i in range(args.startup_wait):
            if process.poll() is not None:
                logger.error("[批次 %d/%d] Mihomo 内核提前退出 (code=%s)", batch_idx, total_batches, process.returncode)
                break
            if is_port_open(args.controller_port):
                kernel_ok = True
                logger.info("[批次 %d/%d] Mihomo API 已在第 %ds 就绪（本批 %d 个节点）",
                            batch_idx, total_batches, i + 1, len(batch_proxies))
                break
            time.sleep(1)

        if not kernel_ok:
            if log_fh:
                log_fh.flush()
            if os.path.exists(kernel_log):
                with open(kernel_log, "r", encoding="utf-8", errors="replace") as lf:
                    logger.error("[批次 %d/%d] 内核日志尾部:\n%s", batch_idx, total_batches, lf.read()[-2000:])
            return valid_delays, False

        session = get_thread_session()
        try:
            proxies_res = session.get(f"{api_url}/proxies", timeout=5).json()
        except (requests.RequestException, ValueError) as e:
            logger.error("[批次 %d/%d] 无法拉取内核节点清单: %s", batch_idx, total_batches, e)
            return valid_delays, False

        proxies_dict = proxies_res.get("proxies", {})
        node_names = [
            name for name, info in proxies_dict.items()
            if isinstance(info, dict) and info.get("type") not in NON_NODE_TYPES
        ]
        total_nodes = len(node_names)
        if total_nodes == 0:
            logger.warning("[批次 %d/%d] 内核中无可用待测节点", batch_idx, total_batches)
            return valid_delays, True

        start_t = time.time()
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {
                executor.submit(
                    test_single_proxy,
                    name,
                    api_url,
                    args.test_url,
                    args.timeout_ms,
                    args.http_timeout,
                ): name
                for name in node_names
            }
            done = 0
            for future in as_completed(futures):
                name, delay = future.result()
                done += 1
                if delay > 0:
                    valid_delays[name] = delay
                if done % 50 == 0 or done == total_nodes:
                    logger.info("[批次 %d/%d] 进度: %d/%d | 当前可用: %d",
                                batch_idx, total_batches, done, total_nodes, len(valid_delays))

        logger.info("[批次 %d/%d] 测速完成，耗时 %.2fs，可用 %d/%d",
                    batch_idx, total_batches, time.time() - start_t, len(valid_delays), total_nodes)
        return valid_delays, True

    finally:
        stop_process_safely(process)
        if log_fh:
            try:
                log_fh.flush()
                log_fh.close()
            except OSError:
                pass
        if os.path.exists(config_path):
            try:
                os.remove(config_path)
            except OSError:
                pass
        # 仅在内核正常时清理日志，异常时保留供 CI 排障
        if kernel_ok and not args.keep_kernel_logs and os.path.exists(kernel_log):
            try:
                os.remove(kernel_log)
            except OSError:
                pass


def save_results(
    all_delays: Dict[str, int],
    meta_map: Dict[str, Dict[str, Any]],
    output_dir: str,
) -> Tuple[int, str, str]:
    """按延迟升序导出 valid_links.txt 和 valid_proxies.json"""
    results: List[Dict[str, Any]] = []
    for temp_name, delay in sorted(all_delays.items(), key=lambda x: x[1]):
        meta = meta_map.get(temp_name)
        if not meta:
            continue
        results.append({
            "name": meta["original_name"],
            "temp_name": temp_name,
            "type": meta["type"],
            "server": meta["server"],
            "port": meta["port"],
            "delay_ms": delay,
            "fingerprint": meta["fingerprint"],
            "share_link": meta["share_link"],
        })

    links_file = os.path.join(output_dir, "valid_links.txt")
    json_file = os.path.join(output_dir, "valid_proxies.json")

    with open(links_file, "w", encoding="utf-8") as wf:
        wf.write("# 通过自动化测速初筛的高可用代理列表（按延迟升序）\n")
        wf.write(f"# 更新时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        for item in results:
            if item["share_link"]:
                wf.write(f"{item['share_link']}\n")

    atomic_write_json(json_file, results)
    return len(results), links_file, json_file


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Mihomo 分批并发测速脚本（CI 增强版）")
    parser.add_argument("-i", "--input", default=os.getenv("SPEEDTEST_INPUT", ""), help="输入 JSON 路径（默认 <output-dir>/all_proxies.json）")
    parser.add_argument("-o", "--output-dir", default=os.getenv("SPEEDTEST_OUTPUT_DIR", DEFAULT_OUTPUT_DIR), help="输出目录")
    parser.add_argument("--log-dir", default=os.getenv("SPEEDTEST_LOG_DIR", DEFAULT_LOG_DIR), help="日志目录")
    parser.add_argument("--mihomo-path", default=os.getenv("MIHOMO_PATH", DEFAULT_MIHOMO_PATH), help="Mihomo 可执行文件路径")
    parser.add_argument("--port", dest="controller_port", type=int, default=int(os.getenv("CONTROLLER_PORT", str(DEFAULT_CONTROLLER_PORT))), help="Mihomo API 控制端口")
    parser.add_argument("--workers", type=int, default=int(os.getenv("SPEEDTEST_WORKERS", str(DEFAULT_MAX_WORKERS))), help="单批并发测速线程数")
    parser.add_argument("--batch-size", type=int, default=int(os.getenv("SPEEDTEST_BATCH_SIZE", str(DEFAULT_BATCH_SIZE))), help="每批加载测速的节点数量（0 表示不分批）")
    parser.add_argument("--timeout-ms", type=int, default=int(os.getenv("SPEEDTEST_TIMEOUT_MS", str(DEFAULT_TIMEOUT_MS))), help="内核单节点测速超时（毫秒）")
    parser.add_argument("--http-timeout", type=float, default=float(os.getenv("SPEEDTEST_HTTP_TIMEOUT", str(DEFAULT_HTTP_TIMEOUT))), help="Python 请求 API 的超时（秒）")
    parser.add_argument("--test-url", default=os.getenv("SPEEDTEST_URL", DEFAULT_TEST_URL), help="测速目标 URL")
    parser.add_argument("--startup-wait", type=int, default=int(os.getenv("SPEEDTEST_STARTUP_WAIT", str(DEFAULT_STARTUP_WAIT_SEC))), help="等待 Mihomo 启动的最大秒数")
    parser.add_argument("--keep-kernel-logs", action="store_true", help="即使批次正常也保留 Mihomo 内核日志")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    os.makedirs(args.output_dir, exist_ok=True)
    os.makedirs(args.log_dir, exist_ok=True)

    input_json = args.input or os.path.join(args.output_dir, "all_proxies.json")
    if not os.path.exists(args.mihomo_path):
        logger.error("找不到 Mihomo 可执行文件: %s", args.mihomo_path)
        return 2

    prepared_nodes, meta_map = load_and_prepare_nodes(input_json)
    if not prepared_nodes:
        logger.warning("无合规待测节点，退出测速")
        return 1

    batch_size = args.batch_size if args.batch_size > 0 else len(prepared_nodes)
    batches = [prepared_nodes[i:i + batch_size] for i in range(0, len(prepared_nodes), batch_size)]
    total_batches = len(batches)
    logger.info("开始分批测速：总节点 %d | 批次大小 %d | 共 %d 批 | 并发 %d",
                len(prepared_nodes), batch_size, total_batches, args.workers)

    dummy_dir = tempfile.mkdtemp(prefix="clash_dummy_")
    mmdb_path = os.path.join(dummy_dir, "Country.mmdb")
    with open(mmdb_path, "wb") as f:
        f.write(b"")

    all_delays: Dict[str, int] = {}
    failed_batches = 0
    total_start = time.time()

    try:
        for idx, batch in enumerate(batches, 1):
            batch_delays, ok = test_single_batch(idx, total_batches, batch, args, dummy_dir)
            if not ok:
                failed_batches += 1
            all_delays.update(batch_delays)
    finally:
        shutil.rmtree(dummy_dir, ignore_errors=True)

    valid_count, links_file, json_file = save_results(all_delays, meta_map, args.output_dir)
    logger.info(
        "测速流程完成 (耗时 %.2fs) ── 总节点: %d | 失败批次数: %d/%d | 可用节点: %d | 输出: %s, %s",
        time.time() - total_start, len(prepared_nodes), failed_batches, total_batches, valid_count, links_file, json_file,
    )

    if failed_batches == total_batches:
        return 2
    if valid_count == 0:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
