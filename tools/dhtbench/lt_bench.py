"""Measure libtorrent's DHT on live Mainline, for cmd/dhtbench to compare.

Usage: python -I lt_bench.py WARMUP_SECONDS CONCURRENCY ROUTERS [trace]

ROUTERS is a comma-separated list of host:port bootstrap routers, the same
ones the warren node uses. With "trace", each batch also prints the get
queries it sends and the responses it receives, as
{"t": "pkt", "out": bool, "peer": "host:port", "buf": hex, "at": s}, at is
the packet's own alert time in seconds (only differences mean anything).

Warms up its routing table, printing {"t": "table", "at": s, "nodes": n}
every 5 seconds, then {"t": "ready"}. Then reads commands from stdin, one
JSON object per line:
  {"label": L, "targets": [hex, ...]}  immutable gets, CONCURRENCY at a time;
      prints {"t": "lookup", "label": L, "ms": ms, "found": bool} for each
      (ms -1 on a 60 s timeout), then {"t": "batch", "label": L}
  {"quit": true}
"""
import json
import sys
import time

import libtorrent as lt


def emit(o):
    print(json.dumps(o), flush=True)


warmup = float(sys.argv[1])
concurrency = int(sys.argv[2])
if concurrency < 1:
    sys.exit('CONCURRENCY must be at least 1')

routers = sys.argv[3]
trace = len(sys.argv) > 4 and sys.argv[4] == 'trace'

s = lt.session({
    'listen_interfaces': '0.0.0.0:0',
    'enable_dht': True,
    'dht_bootstrap_nodes': routers,
    'enable_lsd': False,
    'enable_upnp': False,
    'enable_natpmp': False,
    'alert_mask': lt.alert_category.dht | lt.alert_category.status,
})
tracing = False  # packet alerts are turned on at the first batch, not in warm-up


def emit_packet(a):
    """Prints a traced packet: a get query sent, or any response received
    (the reader matches responses to queries by transaction and peer)."""
    m = a.message()  # "==> [peer] {...}" sent, "<== [peer] {...}" received
    out = m.startswith('==>')
    peer = m[5:m.index('] ', 5)]
    try:
        d = lt.bdecode(a.pkt_buf)
    except Exception:
        return
    if not isinstance(d, dict):
        return
    if out and d.get(b'q') != b'get':
        return
    if not out and d.get(b'y') not in (b'r', b'e'):
        return
    emit({'t': 'pkt', 'out': out, 'peer': peer, 'buf': bytes(a.pkt_buf).hex(),
          'at': a.timestamp().timestamp()})


def table_size():
    s.post_dht_stats()
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        s.wait_for_alert(200)
        for a in s.pop_alerts():
            if isinstance(a, lt.dht_stats_alert):
                return sum(b['num_nodes'] for b in a.routing_table)
    return -1


start = time.monotonic()
next_sample = 0.0
while time.monotonic() - start < warmup:
    at = time.monotonic() - start
    if at >= next_sample:
        emit({'t': 'table', 'at': round(at), 'nodes': table_size()})
        next_sample += 5
    time.sleep(0.2)
emit({'t': 'table', 'at': round(time.monotonic() - start), 'nodes': table_size()})
emit({'t': 'ready'})


def batch(label, targets):
    global tracing
    if trace and not tracing:
        # Every DHT datagram and log line is an alert: a queue large enough
        # that none is dropped between pops.
        s.apply_settings({'alert_mask': lt.alert_category.dht | lt.alert_category.status | lt.alert_category.dht_log,
                          'alert_queue_size': 1 << 20})
        tracing = True
    pending = {}  # target hex -> start time
    queue = list(targets)
    while queue or pending:
        while queue and len(pending) < concurrency:
            t = bytes.fromhex(queue.pop(0)).hex()  # lowercase, as alerts report it
            target = lt.sha1_hash(bytes.fromhex(t))
            pending[t] = time.monotonic()  # timed from the call, as warren's are
            s.dht_get_immutable_item(target)
        s.wait_for_alert(200)
        for a in s.pop_alerts():
            if trace and isinstance(a, lt.dht_pkt_alert):
                emit_packet(a)
                continue
            if isinstance(a, lt.dht_immutable_item_alert):
                t = str(a.target)
                if t in pending:
                    ms = round((time.monotonic() - pending.pop(t)) * 1000, 1)
                    try:
                        # 2.1's binding gives an empty value for a missing
                        # item (the benchmark's items are never empty).
                        found = bool(a.item)
                    except Exception:
                        # 2.0's binding raises reading a missing item.
                        found = False
                    emit({'t': 'lookup', 'label': label, 'ms': ms, 'found': found})
        for t, began in list(pending.items()):
            if time.monotonic() - began > 60:
                emit({'t': 'lookup', 'label': label, 'ms': -1, 'found': False})
                del pending[t]
    emit({'t': 'batch', 'label': label})


for line in sys.stdin:
    cmd = json.loads(line)
    if cmd.get('quit'):
        break
    batch(cmd['label'], cmd['targets'])
