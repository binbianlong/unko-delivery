#!/usr/bin/env python3
"""どんな通信にも 💩 を返すだけの簡易ハニーポット。

- 標準ライブラリのみで動作
- すべての接続を JSON Lines 形式で記録する
- 脆弱性は一切再現しない（返すのは 💩 だけ。受け取ったデータは記録するだけで解釈・実行しない）

記録するレコード (type):
    request  HTTP リクエスト（全ヘッダー、ボディ先頭 MAX_BODY バイトを含む）
    raw      HTTP 以外の通信（TLS, SSH, RDP など）。先頭 MAX_RAW バイトを hex で記録
    empty    何も送らずに切断 / タイムアウトした接続（ポートスキャン）
    dropped  同時接続数の上限を超えたため即切断した接続
    log_full ログサイズの上限に達した（以降は記録しない）
    start / stop  サーバーの起動・停止

攻撃的なクライアントへの備え:
    - 1接続の寿命に上限（--max-conn-seconds）。1バイトずつ送って居座る slowloris 対策
    - 同時接続数に上限（--max-conns）
    - ログ全体のサイズに上限（--max-log-bytes）。ディスクを埋められない
    - ログは ASCII のみで出力（制御文字はすべてエスケープ）。tail してもターミナルを乗っ取られない

使い方:
    python3 unko_server.py --port 8080 --log ./access.jsonl
    python3 unko_server.py --port 80 --port 8080 --log ./access.jsonl  # 複数ポート
"""

from __future__ import annotations

import argparse
import json
import re
import signal
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UNKO = "💩".encode("utf-8")  # 4 bytes

# ログが膨らみすぎないための上限
MAX_FIELD_LEN = 2048  # パス・ヘッダー値 1つあたり（文字）
MAX_BODY = 8192  # リクエストボディ（バイト）
MAX_RAW = 256  # HTTP 以外の通信の先頭（バイト）
MAX_HEADERS_TOTAL = 16384  # 1リクエストで記録するヘッダーの合計（文字）
DRAIN_TIMEOUT = 0.5  # 切断前に読み残しを捨てるときの無通信タイムアウト（秒）
DRAIN_TOTAL = 2.0  # 切断前に読み残しを捨てる時間の合計上限（秒）
DRAIN_LIMIT = 65536  # 切断前に読み捨てる最大量（バイト）

# 先頭が「大文字の単語 + 空白」なら HTTP とみなす（GET / POST / CONNECT / PRI など）
HTTP_LIKE = re.compile(rb"^[A-Z]{1,16}( |\r|\n|$)")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def clip(value: str | None) -> str | None:
    if value is None:
        return None
    return value if len(value) <= MAX_FIELD_LEN else value[:MAX_FIELD_LEN] + "…"


class JsonlLogger:
    """スレッドセーフに JSON Lines を追記するロガー。

    - ensure_ascii=True: 攻撃者が送ってきた制御文字（ESC や C1 制御文字 U+0080-U+009F）を
      すべて \\uXXXX にエスケープし、ログを cat / tail した端末が操作されないようにする
    - max_bytes: これを超えたら log_full を1行書いて以降は捨てる（stop は常に書く）
    """

    def __init__(self, path: str | None, max_bytes: int | None = None):
        self._lock = threading.Lock()
        self._fp = open(path, "a", encoding="utf-8") if path else sys.stdout
        self._max = max_bytes
        self._written = self._fp.tell() if path else 0
        self._full = False
        self.dropped = 0

    def write(self, record: dict, force: bool = False) -> None:
        line = json.dumps(record, ensure_ascii=True) + "\n"
        with self._lock:
            if not force and self._max is not None:
                if self._full:
                    self.dropped += 1
                    return
                if self._written + len(line) > self._max:
                    self._full = True
                    self.dropped += 1
                    line = json.dumps({"type": "log_full", "ts": now_iso()}) + "\n"
            self._fp.write(line)
            self._fp.flush()
            self._written += len(line)


class ConnectionReaper:
    """接続ごとの寿命を監視し、期限を過ぎたソケットを強制的に閉じる。

    socket のタイムアウトは「無通信の時間」にしか効かないため、
    1バイトずつ送り続けるクライアントはタイムアウトにならずスレッドを握り続けられる。
    """

    def __init__(self, interval: float = 0.25):
        self._lock = threading.Lock()
        self._deadlines: dict = {}
        threading.Thread(target=self._run, args=(interval,), daemon=True).start()

    def register(self, handler, seconds: float) -> None:
        with self._lock:
            self._deadlines[handler] = time.monotonic() + seconds

    def unregister(self, handler) -> None:
        with self._lock:
            self._deadlines.pop(handler, None)

    def _run(self, interval: float) -> None:
        while True:
            time.sleep(interval)
            now = time.monotonic()
            with self._lock:
                expired = [h for h, d in self._deadlines.items() if d <= now]
                for h in expired:
                    del self._deadlines[h]
            for h in expired:
                h.killed = True
                try:
                    h.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


class UnkoHTTPServer(ThreadingHTTPServer):
    """同時接続数に上限を設けたサーバー。上限を超えた接続は記録だけして即切断する。"""

    daemon_threads = True

    def __init__(self, addr, handler, max_conns: int):
        super().__init__(addr, handler)
        self._slots = threading.BoundedSemaphore(max_conns)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.RequestHandlerClass.logger.write({
                "type": "dropped", "ts": now_iso(), "ip": client_address[0],
                "src_port": client_address[1], "dst_port": self.server_address[1],
                "unko": 0, "bytes": 0,
            })
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def handle_error(self, request, client_address):
        # 想定外の例外でもトレースバックを垂れ流さず、1行だけ記録する
        exc = sys.exc_info()[1]
        self.RequestHandlerClass.logger.write({
            "type": "error", "ts": now_iso(), "ip": client_address[0],
            "dst_port": self.server_address[1], "error": exc.__class__.__name__,
        })

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class UnkoHandler(BaseHTTPRequestHandler):
    server_version = "UnkoServer/1.0"

    def version_string(self):
        # 既定では Python のバージョンが Server ヘッダーに出るので隠す
        return self.server_version
    # 遅いクライアントにスレッドを握られ続けないようにする（--timeout で変更可）
    timeout = 10

    # 1接続の寿命の上限（秒）。--max-conn-seconds で変更可
    max_conn_seconds = 30

    logger: JsonlLogger  # main() で設定
    reaper: ConnectionReaper  # main() で設定
    killed = False

    def setup(self):
        super().setup()
        self.reaper.register(self, self.max_conn_seconds)

    # ------------------------------------------------------------------
    # 接続単位の処理: HTTP 以外・空の接続もここで拾う
    # ------------------------------------------------------------------
    def handle(self):
        try:
            head = self.connection.recv(MAX_RAW, socket.MSG_PEEK)
        except TimeoutError:
            self._record_conn("empty", reason="timeout")
            return
        except OSError as e:
            self._record_conn("empty", reason=e.__class__.__name__)
            return

        if not head:
            self._record_conn("empty", reason="closed")
            return

        if not HTTP_LIKE.match(head):
            # HTTP 以外の通信にも 💩 を返す
            delivered = True
            try:
                self.connection.recv(len(head))  # peek した分を消費
                self.connection.sendall(UNKO)
            except OSError:
                delivered = False
            self._record_conn(
                "raw",
                raw_hex=head.hex(),
                raw_len=len(head),
                unko=1 if delivered else 0,
                bytes=len(UNKO) if delivered else 0,
            )
            return

        self._records = 0
        super().handle()
        if self._records == 0:
            # HTTP っぽく始まったが、リクエスト行を最後まで送ってこなかった
            self._record_conn("raw", raw_hex=head.hex(), raw_len=len(head), reason="incomplete_http")

    def finish(self):
        try:
            super().finish()
        except OSError:
            pass
        # 読み残しがあるまま close すると RST になり、💩 が相手に届かないことがある。
        # 送信側を閉じてから、残りを少しだけ読み捨てる（量・時間とも上限あり）。
        try:
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(DRAIN_TIMEOUT)
            drained = 0
            stop_at = time.monotonic() + DRAIN_TOTAL
            while drained < DRAIN_LIMIT and time.monotonic() < stop_at:
                b = self.connection.recv(4096)
                if not b:
                    break
                drained += len(b)
        except OSError:
            pass
        finally:
            self.reaper.unregister(self)

    def _base(self, type_: str) -> dict:
        record = {
            "type": type_,
            "ts": now_iso(),
            "ip": self.client_address[0],
            "src_port": self.client_address[1],
            "dst_port": self.server.server_address[1],
        }
        if self.killed:
            record["killed"] = True  # 寿命の上限で強制切断した
        return record

    def _record_conn(self, type_: str, **fields) -> None:
        record = self._base(type_)
        record.update({"unko": 0, "bytes": 0})
        record.update(fields)
        self.logger.write(record)

    # ------------------------------------------------------------------
    # HTTP リクエスト
    # ------------------------------------------------------------------
    def _read_body(self) -> dict:
        """ボディを先頭 MAX_BODY バイトだけ読む。解釈はしない。"""
        headers = self.headers
        if headers is None:
            return {}
        info: dict = {}
        try:
            if "chunked" in (headers.get("Transfer-Encoding") or "").lower():
                data, truncated = self._read_chunked(MAX_BODY)
                info["body_chunked"] = True
                self.close_connection = True
            else:
                cl = headers.get("Content-Length")
                if cl is None:
                    return {}
                try:
                    declared = int(cl)
                except ValueError:
                    info["body_error"] = "bad_content_length"
                    self.close_connection = True
                    return info
                if declared <= 0:
                    return {}
                info["body_declared"] = declared
                data = self.rfile.read(min(declared, MAX_BODY))
                truncated = declared > MAX_BODY or len(data) < declared
                if truncated:
                    # 読み残しがあるので接続は再利用しない
                    self.close_connection = True
        except TimeoutError:
            info["body_error"] = "timeout"
            self.close_connection = True
            return info
        except OSError as e:
            info["body_error"] = e.__class__.__name__
            self.close_connection = True
            return info

        info["body"] = data.decode("utf-8", errors="backslashreplace")
        info["body_bytes"] = len(data)
        info["body_truncated"] = truncated
        return info

    def _read_chunked(self, limit: int) -> tuple[bytes, bool]:
        out = bytearray()
        while True:
            line = self.rfile.readline(1024)
            if not line:
                return bytes(out), True
            try:
                size = int(line.split(b";")[0].strip(), 16)
            except ValueError:
                return bytes(out), True
            if size == 0:
                return bytes(out), False
            want = min(size, limit - len(out))
            chunk = self.rfile.read(want)
            out += chunk
            if want < size or len(chunk) < want:
                return bytes(out), True
            self.rfile.readline(1024)  # チャンク末尾の CRLF

    def _deliver(self, with_body: bool = True) -> None:
        body_info = self._read_body()
        delivered = False
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(UNKO)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if with_body:
                self.wfile.write(UNKO)
                self.wfile.flush()
                delivered = True
        except OSError as e:
            body_info["send_error"] = e.__class__.__name__
            self.close_connection = True
        self._record(status=200, delivered=delivered, extra=body_info)

    def _record(
        self, status: int, delivered: bool, note: str | None = None, extra: dict | None = None
    ) -> None:
        headers = getattr(self, "headers", None)
        record = self._base("request")
        record.update({
            "method": clip(getattr(self, "command", None)),
            "path": clip(getattr(self, "path", None)),
            "version": getattr(self, "request_version", None),
            "host": clip(headers.get("Host")) if headers else None,
            "ua": clip(headers.get("User-Agent")) if headers else None,
            # 重複・順序を保ったまま全ヘッダーを記録
            "headers": self._headers_list(headers) if headers else None,
            "status": status,
            "unko": 1 if delivered else 0,
            "bytes": len(UNKO) if delivered else 0,
        })
        if note:
            record["note"] = note
        if status >= 400:
            raw = getattr(self, "raw_requestline", b"") or b""
            record["raw_hex"] = raw[:MAX_RAW].hex()
        if extra:
            record.update(extra)
        self._records = getattr(self, "_records", 0) + 1
        self.logger.write(record)

    def _headers_list(self, headers) -> list:
        out, total = [], 0
        for k, v in headers.items():
            k, v = clip(k), clip(v)
            total += len(k or "") + len(v or "")
            if total > MAX_HEADERS_TOTAL:
                out.append(["(truncated)", None])
                break
            out.append([k, v])
        return out

    def do_HEAD(self):
        # HEAD はボディを返してはいけないので、💩 は配送しない
        self._deliver(with_body=False)

    def __getattr__(self, name):
        # GET / POST / PUT / CONNECT / PROPFIND ... どのメソッドで来ても 💩
        if name.startswith("do_"):
            return self._deliver
        raise AttributeError(name)

    def send_error(self, code, message=None, explain=None):
        # 壊れたリクエストも記録しておく
        self._record(status=code, delivered=False, note=clip(message))
        super().send_error(code, message, explain)

    def log_message(self, format, *args):
        # 標準のアクセスログ（stderr）は使わず JSONL に一本化する
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description="💩 delivery server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument(
        "--port", type=int, action="append", help="待ち受けポート（複数指定可、既定 8080）"
    )
    parser.add_argument("--log", default=None, help="JSONL の出力先（省略時は stdout）")
    parser.add_argument("--timeout", type=float, default=10, help="無通信タイムアウト（秒）")
    parser.add_argument("--max-conn-seconds", type=float, default=30, help="1接続の寿命の上限（秒）")
    parser.add_argument("--max-conns", type=int, default=200, help="同時接続数の上限（ポートごと）")
    parser.add_argument(
        "--max-log-bytes", type=int, default=2 * 1024**3, help="ログサイズの上限（バイト、既定 2GiB）"
    )
    args = parser.parse_args()

    ports = args.port or [8080]

    logger = JsonlLogger(args.log, max_bytes=args.max_log_bytes)
    UnkoHandler.logger = logger
    UnkoHandler.reaper = ConnectionReaper()
    UnkoHandler.timeout = args.timeout
    UnkoHandler.max_conn_seconds = args.max_conn_seconds

    servers = [UnkoHTTPServer((args.host, port), UnkoHandler, args.max_conns) for port in ports]

    logger.write({"type": "start", "ts": now_iso(), "host": args.host, "ports": ports}, force=True)
    print(f"💩 delivering on {args.host}:{ports}", file=sys.stderr)

    threads = [
        threading.Thread(target=s.serve_forever, daemon=True) for s in servers
    ]
    for t in threads:
        t.start()

    # systemctl stop (SIGTERM) でも stop レコードを残す
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        for t in threads:
            t.join()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        logger.write({"type": "stop", "ts": now_iso(), "log_dropped": logger.dropped}, force=True)
        for s in servers:
            s.shutdown()
            s.server_close()


if __name__ == "__main__":
    main()
