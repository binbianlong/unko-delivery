#!/usr/bin/env python3
"""💩サーバーのアクセスログ (JSONL) と SSH ログを集計する。

    uv run --with-requirements analysis/requirements.txt \\
        analysis/analyze.py data/access.jsonl \\
        --ssh data/ssh.jsonl --geoip data/dbip-country-lite.mmdb

出力 (既定: data/out/):
    summary.md        集計結果の Markdown（IP は末尾マスク済み、URL は無害化済み）
    countries.csv     国・地域ごとの集計
    paths.csv         パスごとの集計
    payloads.csv      リクエストボディごとの集計（生データ。取り扱い注意）
    world_map.html    世界地図（インタラクティブ）
    world_map.png     世界地図（画像。kaleido + Chrome が必要）
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# パスの分類ルール: (正規表現, 探している可能性があるもの)
# 上から順に評価し、最初にマッチしたものを採用する
# ---------------------------------------------------------------------------
PATH_RULES: list[tuple[str, str]] = [
    (r"^/?$", "トップページ（生存確認）"),
    (r"\.env", "環境変数・認証情報"),
    (r"/\.git/", "Git の設定情報・ソースコード"),
    (r"/\.(aws|ssh|docker|kube)|credentials|id_rsa", "クラウド・SSH の認証情報"),
    (r"wp-|wordpress|xmlrpc\.php", "WordPress"),
    (r"phpmyadmin|pma|myadmin", "phpMyAdmin"),
    (r"phpunit|eval-stdin", "PHPUnit の RCE 脆弱性"),
    (r"actuator|/env$|/heapdump", "Spring Boot Actuator"),
    (r"cgi-bin|\.cgi", "CGI（ルーター等の脆弱性）"),
    (r"boaform|goform|HNAP1|/GponForm|setup\.cgi|/shell", "ルーター・IoT 機器"),
    (r"/(admin|manager|console|dashboard|login)", "管理画面・ログイン画面"),
    (r"\.(php|asp|aspx|jsp)(\?|$)", "Web シェル・その他スクリプト"),
    (r"config|\.json$|\.ya?ml$|\.bak$|\.sql$|backup", "設定ファイル・バックアップ"),
    (r"robots\.txt|sitemap|favicon|security\.txt", "クローラー・一般的なファイル"),
    (r"^https?://|^[^/]", "プロキシとしての悪用"),
]
_COMPILED_RULES = [(re.compile(p, re.IGNORECASE), label) for p, label in PATH_RULES]

# ヘッダーに仕込まれた攻撃のパターン: (正規表現, 名前)
HEADER_ATTACKS: list[tuple[str, str]] = [
    (r"\$\{(jndi|\$\{|lower:|upper:|env:|::-)", "Log4Shell（Log4j の脆弱性）"),
    (r"\(\)\s*\{", "Shellshock（Bash の脆弱性）"),
    (r"(wget|curl)\s|/bin/(ba)?sh|\bsh\s+-c|;\s*(cd|chmod|rm)\s", "コマンド実行"),
    (r"<script|javascript:|onerror\s*=", "XSS"),
    (r"(\bunion\b.+\bselect\b|\bor\b\s+1=1|sleep\(\d)", "SQL インジェクション"),
    (r"\.\./\.\./", "ディレクトリトラバーサル"),
]
_COMPILED_HEADER_ATTACKS = [(re.compile(p, re.IGNORECASE), label) for p, label in HEADER_ATTACKS]
# 攻撃判定から除外するヘッダー（自サーバーの情報しか入らない）
BENIGN_HEADERS = {"host", "content-length", "accept-encoding", "connection"}

URL_RE = re.compile(r"(?i)\b(?:https?|ftp|tftp)://[^\s'\"<>`;|&)\\]+")
IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def classify(path: str | None) -> str:
    if not path:
        return "不正なリクエスト"
    for pattern, label in _COMPILED_RULES:
        if pattern.search(path):
            return label
    return "その他"


def guess_protocol(rec: dict) -> str:
    """HTTP 以外の通信の先頭バイトからプロトコルを推定する。"""
    if rec.get("reason") == "incomplete_http":
        return "HTTP（途中で送信をやめた）"
    b = bytes.fromhex(rec.get("raw_hex") or "")
    if b[:1] == b"\x16" and b[1:2] == b"\x03":
        return "TLS（HTTPS など）"
    if b.startswith(b"SSH-"):
        return "SSH"
    if b[:1] in (b"l", b"B") and b[2:4] in (b"\x0b\x00", b"\x00\x0b"):
        return "X11（Linux の画面表示）"
    if b[:2] == b"\x03\x00":
        return "RDP（Windows リモートデスクトップ）"
    if b"\xffSMB" in b[:8] or b"\xfeSMB" in b[:8]:
        return "SMB（Windows ファイル共有）"
    if b[:1] in (b"\x04", b"\x05") and len(b) <= 10:
        return "SOCKS プロキシ"
    if b.startswith(b"*") and b"\r\n$" in b:
        return "Redis"
    if b.startswith(b"MGLNDD"):
        return "スキャナー固有の合図（MGLNDD）"
    if b.startswith(b"\x00\x00") and len(b) >= 8:
        return "バイナリ（長さ付きプロトコル）"
    if all(32 <= c < 127 or c in (9, 10, 13) for c in b):
        return "テキスト（その他）"
    return "不明なバイナリ"


def printable(b: bytes, n: int = 40) -> str:
    # ほとんど読めないバイナリは hex で見せる
    if b and sum(32 <= c < 127 for c in b[:n]) < len(b[:n]) / 2:
        return b[:16].hex(" ") + (" …" if len(b) > 16 else "")
    s = "".join(chr(c) if 32 <= c < 127 else "." for c in b[:n])
    return s + ("…" if len(b) > n else "")


def defang(s: str) -> str:
    """URL や IP をクリックできない形にする（hxxp://1.2.3[.]4/）。"""
    s = re.sub(r"(?i)\bhttp", "hxxp", s)
    s = re.sub(r"(?i)\bftp://", "fxp://", s)
    s = re.sub(r"(?i)\btftp://", "txftp://", s)
    s = IPV4_RE.sub(r"\1.\2.\3[.]\4", s)
    # URL のホスト部のドットも潰す
    return re.sub(r"(xxp|fxp|xftp)(s?)://([^/\s:]+)",
                  lambda m: f"{m[1]}{m[2]}://" + m[3].replace(".", "[.]").replace("[[.]]", "[.]"), s)


def csv_safe(v):
    """表計算ソフトで開いたときに数式として実行されないようにする（CSV インジェクション対策）。"""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def detect_self_ips(requests: list[dict]) -> set[str]:
    """Host ヘッダーに最も多く現れる IPv4 をハニーポット自身の IP とみなす。"""
    hosts = Counter()
    for r in requests:
        h = (r.get("host") or "").rsplit(":", 1)[0]  # "1.2.3.4:8080" -> "1.2.3.4"
        if IPV4_RE.fullmatch(h):
            hosts[h] += 1
    if not hosts:
        return set()
    ip, n = hosts.most_common(1)[0]
    return {ip} if n >= sum(hosts.values()) * 0.3 else set()


def hide_self_ips(text: str, self_ips: set[str]) -> str:
    """出力からハニーポット自身の IP を消す。

    実験後に VM を削除すると、そのエフェメラル IP は他の Google Cloud 利用者に再割り当てされうる。
    「ハニーポットの IP」として公開すると、無関係な第三者に迷惑がかかる。
    """
    for ip in self_ips:
        a, b, c, d = ip.split(".")
        for form in (ip, f"{a}.{b}.{c}[.]{d}", f"{a}[.]{b}[.]{c}[.]{d}", f"{a}.{b}.{c}.x"):
            text = text.replace(form, "<honeypot>")
    return text


def mask_ip(ip: str) -> str:
    """公開用に IP の末尾を伏せる。"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "?"
    if addr.version == 4:
        a, b, c, _ = ip.split(".")
        return f"{a}.{b}.{c}.x"
    return str(ipaddress.ip_network(f"{ip}/48", strict=False).network_address) + "/48"


INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
)]


def is_internal(ip: str) -> bool:
    """VM 内部・GCP 内部からの接続（自分の動作確認やヘルスチェック）か。"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local:
        return True
    return any(addr in n for n in INTERNAL_NETS if n.version == addr.version)


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def fmt_delta(td: timedelta) -> str:
    total = int(td.total_seconds())
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}時間{m}分{s}秒"
    if m:
        return f"{m}分{s}秒"
    return f"{s}秒"


def md_table(headers: list[str], rows: list[list]) -> str:
    def esc(v) -> str:
        return str(v).replace("|", "\\|").replace("\n", " ")

    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    out += ["| " + " | ".join(esc(c) for c in row) + " |" for row in rows]
    if not rows:
        out.append("| " + " | ".join(["—"] * len(headers)) + " |")
    return "\n".join(out)


def md_code(v: str, n: int = 80) -> str:
    # Markdown の表の中で安全に表示する
    v = v if len(v) <= n else v[:n] + "…"
    return "`" + v.replace("`", "'").replace("\n", "\\n").replace("\r", "\\r") + "`"


def pct(n: int, total: int) -> str:
    return f"{n / total:.1%}" if total else "—"


class GeoLookup:
    def __init__(self, mmdb_path: str | None):
        self.reader = None
        if mmdb_path:
            import maxminddb

            self.reader = maxminddb.open_database(mmdb_path)
        self._cache: dict[str, tuple[str, str]] = {}

    def country(self, ip: str) -> tuple[str, str]:
        """(ISO 3166-1 alpha-2, 表示名) を返す。"""
        if ip in self._cache:
            return self._cache[ip]
        result = ("??", "不明")
        if self.reader:
            try:
                rec = self.reader.get(ip) or {}
            except ValueError:
                rec = {}
            c = rec.get("country") or {}
            code = c.get("iso_code")
            if code:
                names = c.get("names") or {}
                result = (code, names.get("ja") or names.get("en") or code)
        self._cache[ip] = result
        return result


def load_jsonl(path: Path) -> list[dict]:
    out = []
    with path.open(encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


# ---------------------------------------------------------------------------
# SSH (journalctl -o json) の解析
# ---------------------------------------------------------------------------
SSH_PATTERNS = [
    re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+) port"),
    re.compile(r"(?:Connection closed|Connection reset|Disconnected from) by (?:authenticating|invalid) user (?P<user>\S*) (?P<ip>\S+) port"),
    re.compile(r"Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port"),
]
SSH_ACCEPTED = re.compile(r"Accepted \S+ for \S+ from (?P<ip>\S+) port")
SSH_PREAUTH = re.compile(r"(?:Connection closed|Connection reset|Disconnected from) by (?P<ip>[0-9a-fA-F.:]+) port \d+ \[preauth\]")
SSH_BANNER = re.compile(r"banner exchange: Connection from (?P<ip>\S+) port \d+: (?P<why>.+)")


def analyze_ssh(path: Path, start: datetime, end: datetime, exclude: set[str]) -> dict:
    entries = []
    for rec in load_jsonl(path):
        msg = rec.get("MESSAGE")
        if not isinstance(msg, str):
            continue
        ts = datetime.fromtimestamp(int(rec.get("__REALTIME_TIMESTAMP", 0)) / 1e6, tz=timezone.utc)
        entries.append((ts, rec.get("_PID"), msg))

    # 自分の gcloud compute ssh は除外
    own = {m["ip"] for _, _, msg in entries if (m := SSH_ACCEPTED.search(msg))}
    exclude = exclude | own

    attempts: dict[tuple, tuple[str, str]] = {}  # (pid, user) -> (user, ip)
    no_user: dict[str, str] = {}  # pid -> ip （ユーザー名を送る前に切断）
    banner = Counter()
    for ts, pid, msg in entries:
        if not (start <= ts < end):
            continue
        for p in SSH_PATTERNS:
            if m := p.search(msg):
                if m["ip"] not in exclude:
                    attempts[(pid, m["user"])] = (m["user"], m["ip"])
                break
        else:
            if (m := SSH_PREAUTH.search(msg)) and m["ip"] not in exclude:
                no_user[pid] = m["ip"]
            elif (m := SSH_BANNER.search(msg)) and m["ip"] not in exclude:
                banner[m["why"]] += 1

    users = Counter(u for u, _ in attempts.values())
    ips = Counter(ip for _, ip in attempts.values())
    return {
        "attempts": len(attempts),
        "users": users,
        "ips": ips,
        "no_user": len({p for p in no_user if not any(k[0] == p for k in attempts)}),
        "banner": banner,
        "excluded_own": len(own),
    }


def write_world_map(country_counts: Counter, names: dict[str, str], out_dir: Path) -> None:
    try:
        import plotly.graph_objects as go
        import pycountry
    except ImportError:
        print("plotly / pycountry が無いため世界地図はスキップします", file=sys.stderr)
        return

    iso3, z, text = [], [], []
    for code, n in country_counts.items():
        c = pycountry.countries.get(alpha_2=code)
        if not c:
            continue
        iso3.append(c.alpha_3)
        z.append(n)
        text.append(f"{names.get(code, code)}: {n}💩")

    fig = go.Figure(
        go.Choropleth(
            locations=iso3,
            z=z,
            text=text,
            hoverinfo="text",
            colorscale="YlOrBr",
            zmin=0,
            zmax=max(z, default=1),
            marker_line_color="white",
            marker_line_width=0.5,
            colorbar_title="💩",
        )
    )
    fig.update_layout(
        title="💩の配送先（アクセス元IPの推定地域）",
        geo=dict(
            showframe=False,
            showcoastlines=False,
            showcountries=True,
            countrycolor="#d0d0d0",
            landcolor="#f2f2f2",
            showland=True,
            projection_type="natural earth",
            projection_rotation=dict(lon=10),
            lonaxis_range=[-170, 190],
            lataxis_range=[-58, 85],
        ),
        margin=dict(l=0, r=0, t=50, b=0),
    )
    fig.write_html(out_dir / "world_map.html", include_plotlyjs="cdn")
    try:
        fig.write_image(out_dir / "world_map.png", width=1200, height=650, scale=2)
    except Exception as e:  # kaleido / Chrome が無い環境
        print(f"PNG 出力をスキップしました ({e.__class__.__name__}). "
              "world_map.html をブラウザで開いてスクリーンショットしてください", file=sys.stderr)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("log", type=Path)
    ap.add_argument("--ssh", type=Path, help="journalctl -u ssh -o json の出力")
    ap.add_argument("--geoip", help="DB-IP / MaxMind 互換の国別 mmdb ファイル")
    ap.add_argument("--out", type=Path, default=Path("data/out"))
    ap.add_argument("--hours", type=float, default=24, help="観測期間（start から何時間分を集計するか）")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--exclude-ip", action="append", default=[], help="集計から除外する IP（自分の IP など）")
    ap.add_argument("--self-ip", action="append", default=[],
                    help="ハニーポット自身の IP（出力から消す。省略時は Host ヘッダーから推定）")
    ap.add_argument("--no-mask", action="store_true", help="IP をマスクせずに出力する")
    args = ap.parse_args()

    records = load_jsonl(args.log)
    starts = [parse_ts(r["ts"]) for r in records if r.get("type") == "start"]
    conns_all = [r for r in records if r.get("type") in ("request", "raw", "empty")]
    if not starts and not conns_all:
        sys.exit("ログが空です")
    start = min(starts) if starts else min(parse_ts(r["ts"]) for r in conns_all)
    end = start + timedelta(hours=args.hours)

    exclude = set(args.exclude_ip)
    in_window = [r for r in conns_all if start <= parse_ts(r["ts"]) < end]
    conns = [r for r in in_window if r["ip"] not in exclude and not is_internal(r["ip"])]
    n_excluded = len(in_window) - len(conns)
    if not conns:
        sys.exit("観測期間内の接続がありません")

    requests = [r for r in conns if r["type"] == "request"]
    raws = [r for r in conns if r["type"] == "raw"]
    empties = [r for r in conns if r["type"] == "empty"]

    geo = GeoLookup(args.geoip)
    show_ip = (lambda ip: ip) if args.no_mask else mask_ip

    # ---- 基本指標 -------------------------------------------------------
    first = min(parse_ts(r["ts"]) for r in conns)
    ips = Counter(r["ip"] for r in conns)
    unko_count = sum(r.get("unko", 0) for r in conns)
    unko_bytes = sum(r.get("bytes", 0) for r in conns)

    country_unko: Counter = Counter()
    country_conns: Counter = Counter()
    country_ips: dict[str, set] = defaultdict(set)
    country_names: dict[str, str] = {}
    for r in conns:
        code, name = geo.country(r["ip"])
        country_unko[code] += r.get("unko", 0)
        country_conns[code] += 1
        country_ips[code].add(r["ip"])
        country_names[code] = name
    known_countries = [c for c in country_conns if c != "??"]

    # ---- パス ----------------------------------------------------------
    def path_key(r):
        return r.get("path") or "(不正なリクエスト)"

    paths = Counter(path_key(r) for r in requests)
    path_ips: dict[str, set] = defaultdict(set)
    for r in requests:
        path_ips[path_key(r)].add(r["ip"])
    categories = Counter(classify(r.get("path")) for r in requests)

    # ---- ペイロード（ボディ） --------------------------------------------
    with_body = [r for r in requests if r.get("body")]
    bodies = Counter(r["body"].strip() for r in with_body)
    body_ips: dict[str, set] = defaultdict(set)
    body_paths: dict[str, Counter] = defaultdict(Counter)
    for r in with_body:
        body_ips[r["body"].strip()].add(r["ip"])
        body_paths[r["body"].strip()][path_key(r)] += 1

    # ---- ヘッダーに仕込まれた攻撃 -----------------------------------------
    header_hits: Counter = Counter()
    header_ips: dict[str, set] = defaultdict(set)
    header_example: dict[str, str] = {}
    for r in requests:
        found = set()
        for k, v in r.get("headers") or []:
            if not v or (k or "").lower() in BENIGN_HEADERS:
                continue
            for pattern, label in _COMPILED_HEADER_ATTACKS:
                if pattern.search(v) and label not in found:
                    found.add(label)
                    header_example.setdefault(label, f"{k}: {v}")
        for label in found:
            header_hits[label] += 1
            header_ips[label].add(r["ip"])

    # ---- 送り込まれた URL（ダウンロードさせようとしたもの） -------------------
    urls: Counter = Counter()
    for r in requests:
        texts = [r.get("body") or ""]
        if (r.get("path") or "").startswith("/"):
            texts.append(r["path"])
        # User-Agent の URL は調査スキャナーの名乗り（連絡先）なので別に数える
        texts += [v or "" for k, v in (r.get("headers") or [])
                  if (k or "").lower() not in BENIGN_HEADERS | {"referer", "origin", "user-agent"}]
        for t in texts:
            urls.update(set(URL_RE.findall(t)))

    # ---- 名乗っているスキャナー（User-Agent に連絡先 URL を書いている） ------------
    scanner_sites: Counter = Counter()
    scanner_ips: dict[str, set] = defaultdict(set)
    for r in requests:
        for u in set(URL_RE.findall(r.get("ua") or "")):
            site = re.sub(r"(?i)^[a-z]+://([^/:]+).*", r"\1", u)
            scanner_sites[site] += 1
            scanner_ips[site].add(r["ip"])

    # ---- HTTP 以外の通信 / 空の接続 ---------------------------------------
    protocols = Counter(guess_protocol(r) for r in raws)
    proto_ips: dict[str, set] = defaultdict(set)
    proto_example: dict[str, bytes] = {}
    for r in raws:
        p = guess_protocol(r)
        proto_ips[p].add(r["ip"])
        proto_example.setdefault(p, bytes.fromhex(r.get("raw_hex") or ""))
    empty_reasons = Counter(r.get("reason") for r in empties)

    # ---- 繰り返しアクセス ------------------------------------------------
    ip_paths: dict[str, set] = defaultdict(set)
    ip_times: dict[str, list] = defaultdict(list)
    for r in conns:
        if r["type"] == "request":
            ip_paths[r["ip"]].add(r.get("path"))
        ip_times[r["ip"]].append(parse_ts(r["ts"]))
    repeaters = [ip for ip, n in ips.items() if n > 1]

    # ---- ポート・メソッド・UA・時間帯 --------------------------------------
    ports = Counter(r.get("dst_port") for r in conns)
    methods = Counter(r.get("method") or "(不正)" for r in requests)
    uas = Counter(r.get("ua") or "(なし)" for r in requests)
    hourly = Counter(int((parse_ts(r["ts"]) - start).total_seconds() // 3600) for r in conns)

    # ---- SSH -----------------------------------------------------------
    ssh = analyze_ssh(args.ssh, start, end, exclude) if args.ssh else None

    # ---- 出力 ----------------------------------------------------------
    args.out.mkdir(parents=True, exist_ok=True)
    md: list[str] = []
    md.append(f"<!-- 集計期間: {start.isoformat()} から {args.hours:g} 時間"
              f" / 除外した内部・指定IPからの接続: {n_excluded} 件 -->\n")
    md.append("## 実験結果\n")
    md.append(md_table(["項目", "結果"], [
        ["最初のアクセスまでの時間", fmt_delta(first - start)],
        ["総接続数", f"{len(conns):,}"],
        ["　うち HTTP リクエスト", f"{len(requests):,}"],
        ["　うち HTTP 以外の通信", f"{len(raws):,}"],
        ["　うち何も送らずに切断", f"{len(empties):,}"],
        ["ユニークIPアドレス数", f"{len(ips):,}"],
        ["アクセス元の国・地域数", f"{len(known_countries):,}" if args.geoip else "（GeoIP未指定）"],
        ["配送したうんこの数", f"{unko_count:,}💩"],
        ["うんこの総データ量", f"{unko_bytes:,} バイト"],
    ] + ([["SSH ログイン試行数", f"{ssh['attempts']:,}"]] if ssh else [])))

    md.append("\n\n### どこの国に最もうんこが届いたのか\n")
    md.append(md_table(["順位", "国・地域", "💩", "接続数", "ユニークIP"], [
        [i + 1, country_names[c], f"{country_unko[c]:,}", f"{country_conns[c]:,}", len(country_ips[c])]
        for i, (c, _) in enumerate(country_unko.most_common(args.top))
    ]))

    md.append("\n\n### ハッカーは何を探しているのか\n")
    md.append("#### カテゴリ別\n")
    md.append(md_table(["探している可能性があるもの", "リクエスト数", "割合"], [
        [label, f"{n:,}", pct(n, len(requests))] for label, n in categories.most_common()
    ]))
    md.append("\n\n#### パス別\n")
    md.append(md_table(["順位", "パス", "リクエスト数", "ユニークIP", "探している可能性があるもの"], [
        [i + 1, md_code(p), f"{n:,}", len(path_ips[p]), classify(None if p.startswith("(") else p)]
        for i, (p, n) in enumerate(paths.most_common(args.top))
    ]))

    md.append("\n\n### 何を送り込もうとしたのか\n")
    md.append(f"ボディ付きのリクエスト: **{len(with_body):,}** 件"
              f"（ユニーク {len(bodies):,} 種類）\n")
    for i, (b, n) in enumerate(bodies.most_common(min(args.top, 10))):
        top_path = body_paths[b].most_common(1)[0][0]
        snippet = defang(b if len(b) <= 600 else b[:600] + "…").replace("```", "'''")
        md.append(f"\n**{i + 1}. {n:,} 件 / {len(body_ips[b])} IP** → {md_code(defang(top_path), 60)}\n")
        md.append(f"```text\n{snippet}\n```")
    md.append("\n\n#### ダウンロードさせようとした URL\n")
    md.append(md_table(["URL（無害化済み）", "出現数"], [
        [md_code(defang(u), 100), f"{n:,}"] for u, n in urls.most_common(args.top)
    ]))
    md.append("\n\n#### 調査目的と名乗っているスキャナー\n")
    md.append("User-Agent に連絡先やオプトアウト方法の URL を書いているアクセスです。\n")
    md.append(md_table(["名乗っているサイト（無害化済み）", "リクエスト数", "ユニークIP"], [
        [md_code(defang("https://" + s_)), f"{n:,}", len(scanner_ips[s_])]
        for s_, n in scanner_sites.most_common(args.top)
    ]))
    md.append("\n\n#### ヘッダーに仕込まれた攻撃\n")
    md.append(md_table(["種類", "リクエスト数", "ユニークIP", "例"], [
        [label, f"{n:,}", len(header_ips[label]), md_code(defang(header_example[label]), 80)]
        for label, n in header_hits.most_common()
    ]))

    md.append("\n\n### HTTP 以外の通信\n")
    md.append("Web サーバーなのに、HTTP 以外のプロトコルで話しかけてきた接続です（💩は送りつけました）。\n")
    md.append(md_table(["推定プロトコル", "接続数", "ユニークIP", "先頭バイトの例"], [
        [p, f"{n:,}", len(proto_ips[p]), md_code(printable(proto_example[p]), 50)]
        for p, n in protocols.most_common()
    ]))
    md.append("\n\n### 何も送らずに切断した接続\n")
    md.append("ポートが開いているかだけを確かめるスキャンと考えられます。\n")
    md.append(md_table(["理由", "接続数"], [
        [{"closed": "すぐに切断", "timeout": "無言のまま居座ってタイムアウト"}.get(k, k), f"{n:,}"]
        for k, n in empty_reasons.most_common()
    ]))

    if ssh:
        md.append("\n\n### SSH（22番ポート）へのログイン試行\n")
        md.append(
            f"- ログイン試行: **{ssh['attempts']:,}** 回 / {len(ssh['ips']):,} IP\n"
            f"- ユーザー名を送る前に切断: {ssh['no_user']:,} 回\n"
        )
        md.append("\n#### 試されたユーザー名\n")
        md.append(md_table(["順位", "ユーザー名", "試行数"], [
            [i + 1, md_code(u or "(空)"), f"{n:,}"] for i, (u, n) in enumerate(ssh["users"].most_common(args.top))
        ]))
        md.append("\n\n#### 試行回数の多い IP\n")
        md.append(md_table(["IP", "国・地域", "試行数"], [
            [show_ip(ip), geo.country(ip)[1], f"{n:,}"] for ip, n in ssh["ips"].most_common(10)
        ]))

    md.append("\n\n### うんこを返してもアクセスは続くのか\n")
    md.append(
        f"- 2回以上接続してきたIP: **{len(repeaters):,} / {len(ips):,}** "
        f"({pct(len(repeaters), len(ips))})\n"
        f"- 1IPあたりの平均接続数: **{len(conns) / len(ips):.1f}**\n"
    )
    rows = []
    for ip, n in ips.most_common(10):
        t = sorted(ip_times[ip])
        rows.append([show_ip(ip), geo.country(ip)[1], f"{n:,}", len(ip_paths[ip]), fmt_delta(t[-1] - t[0])])
    md.append(md_table(["IP", "国・地域", "接続数", "異なるパス数", "最初〜最後"], rows))

    md.append("\n\n### おまけ\n")
    md.append("#### ポート別\n")
    md.append(md_table(["ポート", "接続数"], [[p, f"{n:,}"] for p, n in ports.most_common()]))
    md.append("\n\n#### メソッド別\n")
    md.append(md_table(["メソッド", "リクエスト数"], [[m, f"{n:,}"] for m, n in methods.most_common()]))
    md.append("\n\n#### User-Agent 上位\n")
    md.append(md_table(["User-Agent", "リクエスト数"], [[md_code(defang(u)), f"{n:,}"] for u, n in uas.most_common(10)]))
    md.append("\n\n#### 時間帯別（実験開始からの経過時間）\n")
    md.append(md_table(["経過時間", "接続数"], [
        [f"{h}〜{h + 1}時間", f"{hourly.get(h, 0):,}"] for h in range(int(args.hours + 0.999))
    ]))
    if args.geoip:
        md.append("\n\n<sub>IP Geolocation by [DB-IP](https://db-ip.com)</sub>\n")

    self_ips = set(args.self_ip) or detect_self_ips(requests)
    summary = hide_self_ips("\n".join(md) + "\n", self_ips)
    (args.out / "summary.md").write_text(summary, encoding="utf-8")

    with (args.out / "countries.csv").open("w", newline="", encoding="utf-8") as fp:
        w = csv.writer(fp)
        w.writerow(["iso2", "name", "unko", "connections", "unique_ips"])
        for c, n in country_conns.most_common():
            w.writerow([csv_safe(c), csv_safe(country_names[c]), country_unko[c], n, len(country_ips[c])])

    with (args.out / "paths.csv").open("w", newline="", encoding="utf-8") as fp:
        w = csv.writer(fp)
        w.writerow(["path", "requests", "unique_ips", "category"])
        for p, n in paths.most_common():
            w.writerow([csv_safe(p), n, len(path_ips[p]), classify(None if p.startswith("(") else p)])

    with (args.out / "payloads.csv").open("w", newline="", encoding="utf-8") as fp:
        w = csv.writer(fp)
        w.writerow(["body", "requests", "unique_ips", "top_path"])
        for b, n in bodies.most_common():
            w.writerow([csv_safe(b), n, len(body_ips[b]), csv_safe(body_paths[b].most_common(1)[0][0])])

    if args.geoip:
        write_world_map(Counter({c: n for c, n in country_unko.items() if c != "??"}), country_names, args.out)

    print(summary)
    if self_ips:
        print(f"ハニーポット自身の IP {sorted(self_ips)} を <honeypot> に置き換えました", file=sys.stderr)
    print(f"\n→ {args.out}/ に出力しました", file=sys.stderr)


if __name__ == "__main__":
    main()
