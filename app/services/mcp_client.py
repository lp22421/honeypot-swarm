"""
最小 MCP 客户端（JSON-RPC 2.0）。

支持三种传输：
  · http  —— Streamable HTTP（POST JSON-RPC，兼容 SSE 响应）
  · sse   —— 旧版 HTTP+SSE（GET 建立事件流，POST 发送消息）
  · stdio —— 启动子进程，按行读写 JSON-RPC

只依赖标准库；每个 McpConnection 对应一次会话，支持 list_tools / call_tool。
"""
from __future__ import annotations

import json
import os
import queue
import shlex
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PROTOCOL = "2024-11-05"


class McpError(RuntimeError):
    pass


def _field(server, name: str, default=""):
    if isinstance(server, dict):
        return server.get(name, default)
    return getattr(server, name, default)


def _options(server) -> dict:
    raw = _field(server, "options", "") or "{}"
    if isinstance(raw, dict):
        return raw
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _rpc(method: str, params: dict | None = None, msg_id: int | None = None,
         notification: bool = False) -> dict:
    msg: dict = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    if not notification:
        msg["id"] = msg_id
    return msg


def _sse_json_messages(text: str):
    """解析 SSE 文本中的 JSON 消息。"""
    event = None
    data: list[str] = []
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for line in lines + [""]:
        if line == "":
            if data:
                raw = "\n".join(data)
                data = []
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    msg = None
                if isinstance(msg, list):
                    for item in msg:
                        if isinstance(item, dict):
                            yield item
                elif isinstance(msg, dict):
                    yield msg
            event = None
        elif line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data.append(line[5:].lstrip())


def _raise_rpc_error(msg: dict) -> None:
    err = msg.get("error")
    if isinstance(err, dict):
        raise McpError(f"MCP 错误 {err.get('code')}: {err.get('message')}")
    raise McpError("MCP 返回错误")


class McpConnection:
    def __init__(self, server, timeout: float | None = None) -> None:
        self.transport = str(_field(server, "transport", "http") or "http").lower()
        self.endpoint = str(_field(server, "endpoint", "") or "").strip()
        self.options = _options(server)
        self.server_id = _field(server, "id", None)
        self.server_name = str(_field(server, "name", "") or "")
        self.timeout = float(timeout or self.options.get("timeout") or 20)
        self.session_id = ""
        self.protocol_version = DEFAULT_PROTOCOL
        self._next_id = 0
        self._proc: subprocess.Popen | None = None
        self._stdio_queue: queue.Queue = queue.Queue()
        self._stdio_reader: threading.Thread | None = None
        self._sse_queue: queue.Queue = queue.Queue()
        self._sse_event = threading.Event()
        self._sse_endpoint: str | None = None
        self._sse_error = ""
        self._sse_stop = threading.Event()
        self._sse_thread: threading.Thread | None = None
        self._sse_resp = None
        self._opened = False

    # ------------------------------------------------------------------
    def open(self) -> None:
        if not self.endpoint:
            raise McpError("MCP 端点 URL / 启动命令为空")
        if self.transport == "http":
            self._open_http()
        elif self.transport == "sse":
            self._open_sse()
        elif self.transport == "stdio":
            self._open_stdio()
        else:
            raise McpError(f"不支持的 MCP 传输方式：{self.transport}")
        self._opened = True

    def close(self) -> None:
        if self.transport == "stdio" and self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2)
            except Exception:  # noqa: BLE001
                try:
                    self._proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            self._proc = None
        if self.transport == "sse":
            self._sse_stop.set()
            try:
                if self._sse_resp is not None:
                    self._sse_resp.close()
            except Exception:  # noqa: BLE001
                pass
        self._opened = False

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    # ------------------------------------------------------------------
    def _next(self) -> int:
        self._next_id += 1
        return self._next_id

    def _initialize_params(self) -> dict:
        return {
            "protocolVersion": DEFAULT_PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "honeypot-multi-agent", "version": "1.0"},
        }

    def _finish_initialize(self, result: dict) -> None:
        if isinstance(result, dict):
            version = result.get("protocolVersion")
            if isinstance(version, str) and version:
                self.protocol_version = version

    def _send_initialized(self) -> None:
        payload = _rpc("notifications/initialized", notification=True)
        if self.transport == "http":
            self._http_post(payload, notify=True)
        elif self.transport == "sse":
            self._sse_post(payload)
        elif self.transport == "stdio":
            self._stdio_send(payload)

    def _open_http(self) -> None:
        params = self._initialize_params()
        result = self._http_request("initialize", params, msg_id=self._next())
        self._finish_initialize(result)
        self._send_initialized()

    def _http_request(self, method: str, params: dict | None = None, *,
                      msg_id: int | None = None) -> dict:
        payload = _rpc(method, params, msg_id=msg_id)
        return self._http_post(payload, expected_id=msg_id) or {}

    def _http_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        custom = self.options.get("headers")
        if isinstance(custom, dict):
            headers.update({str(k): str(v) for k, v in custom.items()})
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
            headers["MCP-Protocol-Version"] = self.protocol_version
        return headers

    def _http_post(self, payload: dict, expected_id: int | None = None,
                   notify: bool = False) -> dict | None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint, data=body, headers=self._http_headers(), method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                session = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
                if session:
                    self.session_id = session
                text = resp.read().decode("utf-8", "replace")
                ctype = (resp.headers.get("Content-Type") or "").lower()
                status = getattr(resp, "status", 200)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise McpError(f"HTTP {exc.code}: {detail}") from exc
        except Exception as exc:  # noqa: BLE001
            raise McpError(f"连接 MCP 失败：{type(exc).__name__}: {exc}") from exc
        if notify:
            return None
        if status in (202, 204) and not text.strip():
            return None
        return self._parse_http_response(text, ctype, expected_id)

    def _parse_http_response(self, text: str, ctype: str, expected_id: int | None) -> dict:
        looks_sse = ("text/event-stream" in ctype) or text.lstrip().startswith(
            ("event:", "data:", "id:"))
        if looks_sse:
            messages = list(_sse_json_messages(text))
        else:
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise McpError(f"MCP 响应不是 JSON：{text[:200]}") from exc
            messages = data if isinstance(data, list) else [data]
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            if expected_id is not None and msg.get("id") != expected_id:
                continue
            if "error" in msg:
                _raise_rpc_error(msg)
            return msg.get("result") or {}
        raise McpError("MCP 未返回对应响应")

    # ------------------------------------------------------------------
    def _open_sse(self) -> None:
        self._sse_thread = threading.Thread(target=self._sse_reader, daemon=True)
        self._sse_thread.start()
        if not self._sse_event.wait(self.timeout):
            raise McpError("SSE 连接超时（未收到 endpoint 事件）")
        if self._sse_error:
            raise McpError(self._sse_error)
        if not self._sse_endpoint:
            raise McpError("SSE 服务器未返回消息端点")
        params = self._initialize_params()
        msg_id = self._next()
        self._sse_post(_rpc("initialize", params, msg_id=msg_id))
        result = self._sse_wait(msg_id)
        self._finish_initialize(result)
        self._send_initialized()

    def _sse_reader(self) -> None:
        headers = {"Accept": "text/event-stream"}
        custom = self.options.get("headers")
        if isinstance(custom, dict):
            headers.update({str(k): str(v) for k, v in custom.items()})
        req = urllib.request.Request(self.endpoint, headers=headers, method="GET")
        try:
            self._sse_resp = urllib.request.urlopen(req, timeout=self.timeout)  # noqa: S310
            event = None
            data: list[str] = []
            for raw_line in self._sse_resp:
                if self._sse_stop.is_set():
                    break
                line = raw_line.decode("utf-8", "replace").rstrip("\r\n")
                if line == "":
                    if data:
                        raw = "\n".join(data)
                        data = []
                        if event == "endpoint":
                            self._sse_endpoint = urllib.parse.urljoin(self.endpoint, raw.strip())
                            self._sse_event.set()
                        else:
                            self._sse_queue.put(raw)
                    event = None
                elif line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data.append(line[5:].lstrip())
        except Exception as exc:  # noqa: BLE001
            if not self._sse_stop.is_set():
                self._sse_error = f"SSE 连接失败：{type(exc).__name__}: {exc}"
                self._sse_event.set()

    def _sse_post(self, payload: dict) -> None:
        if not self._sse_endpoint:
            raise McpError("SSE 消息端点尚未就绪")
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        custom = self.options.get("headers")
        if isinstance(custom, dict):
            headers.update({str(k): str(v) for k, v in custom.items()})
        req = urllib.request.Request(
            self._sse_endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise McpError(f"SSE POST HTTP {exc.code}: {detail}") from exc
        except Exception as exc:  # noqa: BLE001
            raise McpError(f"SSE POST 失败：{type(exc).__name__}: {exc}") from exc

    def _sse_wait(self, expected_id: int) -> dict:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if self._sse_error:
                raise McpError(self._sse_error)
            try:
                text = self._sse_queue.get(timeout=max(0.05, deadline - time.monotonic()))
            except queue.Empty:
                break
            try:
                msg = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, list):
                messages = msg
            else:
                messages = [msg]
            for item in messages:
                if not isinstance(item, dict) or item.get("id") != expected_id:
                    continue
                if "error" in item:
                    _raise_rpc_error(item)
                return item.get("result") or {}
        raise McpError("SSE 等待响应超时")

    # ------------------------------------------------------------------
    def _open_stdio(self) -> None:
        try:
            args = shlex.split(self.endpoint, posix=(os.name != "nt"))
        except ValueError as exc:
            raise McpError(f"stdio 启动命令解析失败：{exc}") from exc
        if not args:
            raise McpError("stdio 启动命令为空")
        env = os.environ.copy()
        custom_env = self.options.get("env")
        if isinstance(custom_env, dict):
            env.update({str(k): str(v) for k, v in custom_env.items()})
        cwd = self.options.get("cwd") or None
        try:
            self._proc = subprocess.Popen(
                args,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                bufsize=1,
                env=env,
                cwd=cwd,
            )
        except Exception as exc:  # noqa: BLE001
            raise McpError(f"启动 stdio MCP 失败：{type(exc).__name__}: {exc}") from exc
        self._stdio_reader = threading.Thread(target=self._stdio_read, daemon=True)
        self._stdio_reader.start()
        msg_id = self._next()
        self._stdio_send(_rpc("initialize", self._initialize_params(), msg_id=msg_id))
        result = self._stdio_wait(msg_id)
        self._finish_initialize(result)
        self._send_initialized()

    def _stdio_read(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                if line:
                    self._stdio_queue.put(line)
        except Exception:  # noqa: BLE001
            pass

    def _stdio_send(self, payload: dict) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise McpError("stdio MCP 进程未启动")
        try:
            self._proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            self._proc.stdin.flush()
        except Exception as exc:  # noqa: BLE001
            raise McpError(f"写入 stdio MCP 失败：{exc}") from exc

    def _stdio_wait(self, expected_id: int) -> dict:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                line = self._stdio_queue.get(timeout=max(0.05, deadline - time.monotonic()))
            except queue.Empty:
                break
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue
            if "method" in msg and msg.get("id") is not None:
                # 服务器向客户端发起的采样/根目录请求：本客户端不支持，直接拒绝
                try:
                    self._stdio_send({
                        "jsonrpc": "2.0", "id": msg["id"],
                        "error": {"code": -32601, "message": "not supported"},
                    })
                except Exception:  # noqa: BLE001
                    pass
                continue
            if msg.get("id") != expected_id:
                continue
            if "error" in msg:
                _raise_rpc_error(msg)
            return msg.get("result") or {}
        raise McpError("stdio MCP 等待响应超时")

    # ------------------------------------------------------------------
    def request(self, method: str, params: dict | None = None) -> dict:
        msg_id = self._next()
        payload = _rpc(method, params, msg_id=msg_id)
        if self.transport == "http":
            return self._http_post(payload, expected_id=msg_id) or {}
        if self.transport == "sse":
            self._sse_post(payload)
            return self._sse_wait(msg_id)
        if self.transport == "stdio":
            self._stdio_send(payload)
            return self._stdio_wait(msg_id)
        raise McpError(f"不支持的 MCP 传输方式：{self.transport}")

    def list_tools(self) -> list[dict]:
        tools: list[dict] = []
        cursor = None
        for _ in range(20):
            params = {"cursor": cursor} if cursor else {}
            result = self.request("tools/list", params)
            page = result.get("tools") if isinstance(result, dict) else None
            if isinstance(page, list):
                tools.extend([t for t in page if isinstance(t, dict)])
            cursor = result.get("nextCursor") if isinstance(result, dict) else None
            if not cursor:
                break
        return tools

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        result = self.request("tools/call", {
            "name": name,
            "arguments": arguments if isinstance(arguments, dict) else {},
        })
        return result if isinstance(result, dict) else {"content": result}
