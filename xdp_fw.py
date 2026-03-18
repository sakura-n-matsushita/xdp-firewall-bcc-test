#!/usr/bin/env python3
"""
XDP iptables-like firewall using BCC.

Requirements (Ubuntu 22.04):
  sudo apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)

Usage:
  # ターミナル 1: デーモン起動 (XDP をアタッチして常駐)
  sudo python3 xdp_fw.py start eth0

  # ターミナル 2: ルール操作
  sudo python3 xdp_fw.py add -s 10.0.0.0/8 -j DROP
  sudo python3 xdp_fw.py add -p tcp --dport 80 -j PASS
  sudo python3 xdp_fw.py add -p icmp -j DROP
  sudo python3 xdp_fw.py list
  sudo python3 xdp_fw.py del 2
  sudo python3 xdp_fw.py stats
  sudo python3 xdp_fw.py stop
"""

import sys
import os
import json
import socket
import signal
import ctypes
import ipaddress
import argparse
import threading

try:
    from bcc import BPF
except ImportError:
    try:
        from bpfcc import BPF
    except ImportError:
        BPF = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SOCK_PATH = "/var/run/xdp_fw.sock"
MAX_RULES = 32

PROTO_MAP: dict[str, int] = {"icmp": 1, "tcp": 6, "udp": 17}
ACTION_MAP: dict[str, int] = {"PASS": 0, "DROP": 1}

# ---------------------------------------------------------------------------
# BPF C program
# ---------------------------------------------------------------------------

BPF_TEXT = r"""
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/icmp.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/udp.h>
#include <uapi/linux/in.h>

#define MAX_RULES 32

/*
 * Rule entry stored in BPF array.
 * IP addresses and ports are in network byte order so the XDP handler
 * can compare them directly against packet fields without conversion.
 */
struct rule_entry {
    __u32 src_ip;     /* network byte order; 0 = any (when src_mask==0) */
    __u32 src_mask;   /* 0 = match any source */
    __u32 dst_ip;
    __u32 dst_mask;
    __u8  protocol;   /* 0=any, 1=ICMP, 6=TCP, 17=UDP */
    __u8  _pad;
    __u16 src_port;   /* network byte order; 0 = any */
    __u16 dst_port;
    __u8  action;     /* 0=PASS, 1=DROP */
    __u8  valid;      /* 1 = slot occupied */
};

BPF_ARRAY(rules,      struct rule_entry, MAX_RULES);
BPF_ARRAY(rule_count, u32,               1);
BPF_ARRAY(stats,      u64,               MAX_RULES);

int xdp_fw(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    /* Extract L4 ports; use ip+1 (skips fixed 20-byte IP header). */
    __u16 pkt_sport = 0, pkt_dport = 0;
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) <= data_end) {
            pkt_sport = tcp->source;
            pkt_dport = tcp->dest;
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)(ip + 1);
        if ((void *)(udp + 1) <= data_end) {
            pkt_sport = udp->source;
            pkt_dport = udp->dest;
        }
    }

    u32 cnt_key = 0;
    u32 *cnt_ptr = rule_count.lookup(&cnt_key);
    u32 cnt = cnt_ptr ? *cnt_ptr : 0;
    if (cnt > MAX_RULES)
        cnt = MAX_RULES;

    /* Iterate through active rules in order (first match wins).
     * #pragma unroll is required on Ubuntu 22.04 / kernel 5.15:
     * the BPF verifier rejects bounded loops with many branches as
     * "sequence of N jumps too complex". Unrolling eliminates backward
     * jumps so the verifier processes the body as straight-line code. */
    #pragma unroll
    for (int i = 0; i < MAX_RULES; i++) {
        if ((__u32)i >= cnt)
            continue;

        u32 key = i;
        struct rule_entry *r = rules.lookup(&key);
        if (!r || !r->valid)
            continue;

        if (r->protocol != 0 && r->protocol != ip->protocol)
            continue;

        if (r->src_mask != 0 &&
            (ip->saddr & r->src_mask) != r->src_ip)
            continue;

        if (r->dst_mask != 0 &&
            (ip->daddr & r->dst_mask) != r->dst_ip)
            continue;

        if (r->src_port != 0 && r->src_port != pkt_sport)
            continue;

        if (r->dst_port != 0 && r->dst_port != pkt_dport)
            continue;

        u64 *stat = stats.lookup(&key);
        if (stat)
            __sync_fetch_and_add(stat, 1);

        return r->action == 1 ? XDP_DROP : XDP_PASS;
    }

    return XDP_PASS;
}
"""

# ---------------------------------------------------------------------------
# ctypes struct — must match BPF struct rule_entry byte-for-byte
# ---------------------------------------------------------------------------

class RuleEntry(ctypes.Structure):
    _fields_ = [
        ("src_ip",   ctypes.c_uint32),
        ("src_mask", ctypes.c_uint32),
        ("dst_ip",   ctypes.c_uint32),
        ("dst_mask", ctypes.c_uint32),
        ("protocol", ctypes.c_uint8),
        ("_pad",     ctypes.c_uint8),
        ("src_port", ctypes.c_uint16),
        ("dst_port", ctypes.c_uint16),
        ("action",   ctypes.c_uint8),
        ("valid",    ctypes.c_uint8),
    ]

# ---------------------------------------------------------------------------
# Helpers: IP / CIDR / port parsing and formatting
# ---------------------------------------------------------------------------

def parse_cidr(s: str | None) -> tuple[int, int]:
    """
    Parse 'a.b.c.d[/prefix]' → (ip_u32, mask_u32) in network byte order.
    Returns (0, 0) when s is None (= match any).
    Stored in NBO so XDP can compare directly against ip->saddr / ip->daddr.
    """
    if not s:
        return 0, 0
    net = ipaddress.ip_network(s, strict=False)
    # socket.htonl converts host-byte-order u32 to NBO u32 on any platform
    ip_nbo   = socket.htonl(int(net.network_address))
    mask_nbo = socket.htonl(int(net.netmask))
    return ip_nbo, mask_nbo


def parse_port(s: str | int | None) -> int:
    """Parse port → u16 in network byte order, or 0 for any."""
    if s is None:
        return 0
    return socket.htons(int(s))


def rule_to_entry(rule: dict) -> RuleEntry:
    src_ip, src_mask = parse_cidr(rule.get("src"))
    dst_ip, dst_mask = parse_cidr(rule.get("dst"))
    protocol = PROTO_MAP.get((rule.get("proto") or "").lower(), 0)
    src_port = parse_port(rule.get("sport"))
    dst_port = parse_port(rule.get("dport"))
    action   = ACTION_MAP.get((rule.get("action") or "PASS").upper(), 0)
    return RuleEntry(
        src_ip=src_ip, src_mask=src_mask,
        dst_ip=dst_ip, dst_mask=dst_mask,
        protocol=protocol, _pad=0,
        src_port=src_port, dst_port=dst_port,
        action=action, valid=1,
    )


def format_rule_line(num: int, r: dict) -> str:
    """Return a single human-readable rule line (1-based num)."""
    src   = r.get("src")   or "any"
    dst   = r.get("dst")   or "any"
    proto = r.get("proto") or "any"
    sport = r.get("sport") or "any"
    dport = r.get("dport") or "any"
    action = r.get("action", "PASS")
    return (
        f"{num:>3}  src={src:<18} dst={dst:<18} "
        f"proto={proto:<6} sport={sport:<6} dport={dport:<6} -> {action}"
    )

# ---------------------------------------------------------------------------
# Daemon
# ---------------------------------------------------------------------------

class XDPFirewall:
    def __init__(self, iface: str) -> None:
        self.iface = iface
        self.rules: list[dict] = []
        self.b = None
        self._lock = threading.Lock()
        self._stop_event = threading.Event()

    # --- BPF lifecycle ---

    def start(self) -> None:
        if BPF is None:
            raise RuntimeError(
                "BCC が見つかりません。\n"
                "  sudo apt install -y bpfcc-tools python3-bpfcc "
                "linux-headers-$(uname -r)"
            )
        print("[*] BPF プログラムをコンパイル中 (BCC)...")
        self.b = BPF(text=BPF_TEXT)
        fn = self.b.load_func("xdp_fw", BPF.XDP)
        print(f"[*] XDP を '{self.iface}' にアタッチ中...")
        self.b.attach_xdp(dev=self.iface, fn=fn, flags=0)
        print("[*] XDP アタッチ完了。ルールなしで起動 (デフォルト: すべて PASS)。")

    def _detach(self) -> None:
        if self.b:
            print("[*] XDP をデタッチ中...")
            self.b.remove_xdp(dev=self.iface, flags=0)
            self.b = None

    # --- BPF map sync ---

    def _sync_bpf(self) -> None:
        """Rebuild BPF rules array from the Python-side list."""
        rules_map = self.b["rules"]
        count_map = self.b["rule_count"]
        n = len(self.rules)
        for i in range(MAX_RULES):
            key = ctypes.c_uint32(i)
            entry = rule_to_entry(self.rules[i]) if i < n else RuleEntry()
            rules_map[key] = entry
        count_map[ctypes.c_uint32(0)] = ctypes.c_uint32(n)

    def _reset_stats(self) -> None:
        stats_map = self.b["stats"]
        for i in range(MAX_RULES):
            stats_map[ctypes.c_uint32(i)] = ctypes.c_uint64(0)

    # --- Rule CRUD ---

    def add_rule(self, rule: dict) -> dict:
        with self._lock:
            if len(self.rules) >= MAX_RULES:
                return {"ok": False, "error": f"ルール上限 ({MAX_RULES}) に達しています"}
            self.rules.append(rule)
            self._sync_bpf()
            idx = len(self.rules)
            return {"ok": True, "index": idx, "message": f"ルール {idx} を追加しました"}

    def del_rule(self, index: int) -> dict:
        """index は 1-based。"""
        with self._lock:
            n = len(self.rules)
            if index < 1 or index > n:
                return {
                    "ok": False,
                    "error": f"ルール番号 {index} は存在しません (有効範囲: 1-{n})",
                }
            del self.rules[index - 1]
            # Stats indices shift after deletion — reset all counters
            self._reset_stats()
            self._sync_bpf()
            return {"ok": True, "message": f"ルール {index} を削除しました"}

    def list_rules(self) -> dict:
        with self._lock:
            return {"ok": True, "rules": list(self.rules)}

    def get_stats(self) -> dict:
        with self._lock:
            stats_map = self.b["stats"]
            result = []
            for i, rule in enumerate(self.rules):
                count = stats_map[ctypes.c_uint32(i)].value
                result.append({"index": i + 1, "rule": rule, "matches": count})
            return {"ok": True, "stats": result}

    # --- Socket handler ---

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            data = b""
            while b"\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            if not data:
                return

            msg = json.loads(data.decode())
            cmd = msg.get("cmd")

            if cmd == "add":
                resp = self.add_rule(msg["rule"])
            elif cmd == "del":
                resp = self.del_rule(msg["index"])
            elif cmd == "list":
                resp = self.list_rules()
            elif cmd == "stats":
                resp = self.get_stats()
            elif cmd == "stop":
                resp = {"ok": True, "message": "デーモンを停止します"}
                conn.sendall(json.dumps(resp).encode() + b"\n")
                conn.close()
                self._stop_event.set()
                return
            else:
                resp = {"ok": False, "error": f"不明なコマンド: {cmd}"}

            conn.sendall(json.dumps(resp).encode() + b"\n")
        except Exception as exc:
            try:
                conn.sendall(
                    json.dumps({"ok": False, "error": str(exc)}).encode() + b"\n"
                )
            except Exception:
                pass
        finally:
            conn.close()

    # --- Main serve loop ---

    def serve(self) -> None:
        def _sig(sig: int, frame: object) -> None:
            self._stop_event.set()

        signal.signal(signal.SIGTERM, _sig)
        signal.signal(signal.SIGINT,  _sig)

        if os.path.exists(SOCK_PATH):
            os.unlink(SOCK_PATH)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(SOCK_PATH)
        os.chmod(SOCK_PATH, 0o600)
        srv.listen(8)
        srv.settimeout(0.5)

        print(f"[*] 待受中: {SOCK_PATH}  (stop コマンドまたは Ctrl+C で終了)\n")

        try:
            while not self._stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                t = threading.Thread(
                    target=self._handle_client, args=(conn,), daemon=True
                )
                t.start()
        finally:
            self._detach()
            srv.close()
            if os.path.exists(SOCK_PATH):
                os.unlink(SOCK_PATH)
            print("[*] 終了しました。")

# ---------------------------------------------------------------------------
# CLI: send command to daemon via Unix socket
# ---------------------------------------------------------------------------

def _send(msg: dict) -> dict:
    if not os.path.exists(SOCK_PATH):
        print(
            f"[!] デーモンが起動していません。\n"
            f"    まず: sudo python3 {os.path.basename(__file__)} start <iface>"
        )
        sys.exit(1)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(SOCK_PATH)
        s.sendall(json.dumps(msg).encode() + b"\n")
        data = b""
        while b"\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return json.loads(data.decode())
    finally:
        s.close()

# ---------------------------------------------------------------------------
# Sub-command handlers
# ---------------------------------------------------------------------------

def cmd_start(args: argparse.Namespace) -> None:
    fw = XDPFirewall(args.interface)
    fw.start()
    fw.serve()


def cmd_stop(_args: argparse.Namespace) -> None:
    resp = _send({"cmd": "stop"})
    print(resp.get("message", resp))


def cmd_add(args: argparse.Namespace) -> None:
    rule: dict = {}
    if args.src:   rule["src"]   = args.src
    if args.dst:   rule["dst"]   = args.dst
    if args.proto: rule["proto"] = args.proto.lower()
    if args.sport: rule["sport"] = args.sport
    if args.dport: rule["dport"] = args.dport
    rule["action"] = args.jump.upper()

    resp = _send({"cmd": "add", "rule": rule})
    if resp.get("ok"):
        print(resp["message"])
    else:
        print(f"[!] エラー: {resp.get('error')}")
        sys.exit(1)


def cmd_del(args: argparse.Namespace) -> None:
    resp = _send({"cmd": "del", "index": args.rule_num})
    if resp.get("ok"):
        print(resp["message"])
    else:
        print(f"[!] エラー: {resp.get('error')}")
        sys.exit(1)


def cmd_list(_args: argparse.Namespace) -> None:
    resp = _send({"cmd": "list"})
    if not resp.get("ok"):
        print(f"[!] エラー: {resp.get('error')}")
        sys.exit(1)
    rules = resp["rules"]
    if not rules:
        print("(ルールなし)")
        return
    header = (
        f"{'Num':>3}  {'Src':<18} {'Dst':<18} "
        f"{'Proto':<6} {'Sport':<6} {'Dport':<6}   Action"
    )
    print(header)
    print("-" * len(header))
    for i, r in enumerate(rules):
        print(format_rule_line(i + 1, r))


def cmd_stats(_args: argparse.Namespace) -> None:
    resp = _send({"cmd": "stats"})
    if not resp.get("ok"):
        print(f"[!] エラー: {resp.get('error')}")
        sys.exit(1)
    items = resp["stats"]
    if not items:
        print("(ルールなし)")
        return
    print(f"{'Num':>3}  {'Matches':>10}  Rule")
    print("-" * 70)
    for item in items:
        rule_str = format_rule_line(item["index"], item["rule"])
        print(f"{item['index']:>3}  {item['matches']:>10}  {rule_str.split(None, 1)[1]}")

# ---------------------------------------------------------------------------
# argparse
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xdp_fw.py",
        description="XDP iptables-like firewall (BCC / Ubuntu 22.04)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 xdp_fw.py start eth0
  sudo python3 xdp_fw.py add -s 192.168.1.100 -j DROP
  sudo python3 xdp_fw.py add -s 10.0.0.0/8 -p tcp --dport 22 -j PASS
  sudo python3 xdp_fw.py add -p icmp -j DROP
  sudo python3 xdp_fw.py add -d 8.8.8.8 --dport 53 -p udp -j DROP
  sudo python3 xdp_fw.py list
  sudo python3 xdp_fw.py del 3
  sudo python3 xdp_fw.py stats
  sudo python3 xdp_fw.py stop
""",
    )
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("start", help="デーモン起動・XDP アタッチ (フォアグラウンド)")
    sp.add_argument("interface", help="NIC 名 (例: eth0, enp0s1)")
    sp.set_defaults(func=cmd_start)

    sp = sub.add_parser("stop", help="デーモン停止・XDP デタッチ")
    sp.set_defaults(func=cmd_stop)

    sp = sub.add_parser(
        "add",
        help="ルールを末尾に追加 (先頭のルールから順にマッチ)",
    )
    sp.add_argument("-s", "--src",   metavar="CIDR",               help="送信元 IP / CIDR (省略=any)")
    sp.add_argument("-d", "--dst",   metavar="CIDR",               help="宛先 IP / CIDR (省略=any)")
    sp.add_argument("-p", "--proto", choices=["tcp", "udp", "icmp"], help="プロトコル (省略=any)")
    sp.add_argument("--sport",       metavar="PORT",               help="送信元ポート (省略=any)")
    sp.add_argument("--dport",       metavar="PORT",               help="宛先ポート (省略=any)")
    sp.add_argument(
        "-j", "--jump", required=True, choices=["DROP", "PASS"],
        help="アクション: DROP または PASS",
    )
    sp.set_defaults(func=cmd_add)

    sp = sub.add_parser("del", help="ルール番号を指定して削除")
    sp.add_argument("rule_num", type=int, metavar="NUM", help="削除するルール番号 (1-based)")
    sp.set_defaults(func=cmd_del)

    sp = sub.add_parser("list", help="ルール一覧を表示")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("stats", help="各ルールのマッチ数を表示")
    sp.set_defaults(func=cmd_stats)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
