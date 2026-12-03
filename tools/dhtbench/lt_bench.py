"""Measure libtorrent's DHT on live Mainline, for cmd/dhtbench to compare.

Usage: python -I lt_bench.py WARMUP_SECONDS CONCURRENCY ROUTERS [trace]

ROUTERS is a comma-separated list of host:port bootstrap routers, the same
ones the warren node uses. With "trace" (libtorrent 2.1 or later), each
batch also prints, after its lookups, the get queries it sent and the
responses to get queries (a response may come in a later batch than its
query), as
{"t": "pkt", "out": bool, "peer": "host:port", "buf": hex, "at": s}, at is
the packet's own alert time in seconds (only differences mean anything).

Warms up its routing table, printing {"t": "table", "at": s, "nodes": n}
every 5 seconds, then {"t": "ready"}. Then reads commands from stdin, one
JSON object per line:
  {"label": L, "targets": [hex, ...]}  immutable gets, CONCURRENCY at a time;
      prints {"t": "lookup", "label": L, "ms": ms, "found": bool, "target": hex} for each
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
if trace and tuple(int(x) for x in lt.__version__.split('.')[:2]) < (2, 1):
    # Older bindings convert alert times through time_t: whole seconds.
    sys.exit('trace needs libtorrent 2.1 or later, for sub-second alert times')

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


def plain_peer(peer):
    """'1.2.3.4:6881' for an IPv4-mapped '[::ffff:1.2.3.4]:6881', so a
    query and its response match however libtorrent prints the address."""
    if peer.startswith('[::ffff:') and ']:' in peer:
        host, port = peer[len('[::ffff:'):].split(']:', 1)
        if host.count('.') == 3:
            return host + ':' + port
    return peer


gets = {}  # (transaction, peer) -> send time of get queries unanswered, across batches
GET_LIFE = 15  # seconds a get query is matched for: libtorrent's query timeout (rpc_manager); ltQueryTimeout in cmd/dhtbench/trace.go


def traced_record(message, buf, at):
    """A traced packet's record: a get query sent, or the response to one
    (matched by transaction and peer, as the reader does), else None."""
    out = message.startswith('==>')  # "==> [peer] {...}" sent, "<== [peer] {...}" received
    end = message.find('] ', 5)
    if end < 0:
        return None
    peer = plain_peer(message[5:end])
    try:
        d = lt.bdecode(buf)
    except Exception:
        return None
    if not isinstance(d, dict) or not isinstance(d.get(b't'), bytes):
        return None  # malformed: no transaction to match on
    key = (d[b't'], peer)
    if out:
        if d.get(b'q') != b'get':
            return None
        gets[key] = at
    elif d.get(b'y') not in (b'r', b'e') or key not in gets:
        return None
    elif at - gets[key] > GET_LIFE:
        return None  # to a get too old: a reused transaction, not its answer
    # Not consumed: a malformed reply mustn't hide a valid one after it.
    # The reader takes the first that parses, as it does warren's.
    return {'t': 'pkt', 'out': out, 'peer': peer, 'buf': buf.hex(), 'at': at}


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
    raw = []  # traced packets' fields, decoded after the lookups
    queue = list(targets)
    while queue or pending:
        while queue and len(pending) < concurrency:
            t = bytes.fromhex(queue.pop(0)).hex()  # lowercase, as alerts report it
            target = lt.sha1_hash(bytes.fromhex(t))
            pending[t] = time.monotonic()  # timed from the call, as warren's are
            s.dht_get_immutable_item(target)
        s.wait_for_alert(200)
        alerts = s.pop_alerts()
        # Lookups first, so tracing's work doesn't delay their timing.
        for a in alerts:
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
                    emit({'t': 'lookup', 'label': label, 'ms': ms, 'found': found, 'target': t})
        if trace:
            # Only copied here (an alert is gone at the next pop; message()
            # is the binding's only way to its direction and peer): decoding
            # waits for the batch's end.
            for a in alerts:
                if isinstance(a, lt.dht_pkt_alert):
                    raw.append((a.message(), bytes(a.pkt_buf), a.timestamp().timestamp()))
        for t, began in list(pending.items()):
            if time.monotonic() - began > 60:
                emit({'t': 'lookup', 'label': label, 'ms': -1, 'found': False, 'target': t})
                del pending[t]
    if trace and raw:
        # Replies to the last lookups' queries still count within the query
        # timeout (the trace's late-reply round trips): capture that long
        # past the batch.
        until = time.monotonic() + GET_LIFE
        while time.monotonic() < until:
            s.wait_for_alert(200)
            for a in s.pop_alerts():
                if isinstance(a, lt.dht_pkt_alert):
                    raw.append((a.message(), bytes(a.pkt_buf), a.timestamp().timestamp()))
    for m, buf, at in raw:
        r = traced_record(m, buf, at)
        if r is not None:
            emit(r)
    if raw:
        last = raw[-1][2]
        for key, sent in list(gets.items()):
            if last - sent > GET_LIFE:
                del gets[key]
    emit({'t': 'batch', 'label': label})


for line in sys.stdin:
    cmd = json.loads(line)
    if cmd.get('quit'):
        break
    batch(cmd['label'], cmd['targets'])
