#!/usr/bin/env python3
"""Regenerate the dht_periodic_fuzz seed corpus (mayhem/dht_periodic_fuzz/testsuite).

Each seed is a record stream in the harness's input format (see
mayhem/harnesses/dht_periodic_fuzz.c). Replies to our own searches need the
search transaction id, which is glibc random() after srandom(1) (the harness
seeds it per input); tokens for announce_peer are computed with the
harness's deterministic dht_hash/dht_random_bytes.
"""
import ctypes
import os
import struct
import sys

libc = ctypes.CDLL("libc.so.6")
libc.random.restype = ctypes.c_long
libc.srandom(1)
libc.random()                      # confirm_nodes_time
SEARCH_ID = libc.random() & 0xFFFF  # search_id; first dht_search gets this tid

MYID = bytes([0x4d, 0x61, 0x79, 0x68, 0x65, 0x6d, 0x44, 0x48, 0x54, 0x46,
              0x75, 0x7a, 0x7a, 0x4d, 0x79, 0x49, 0x64, 0x30, 0x30, 0x31])
M64 = (1 << 64) - 1


def fnv(h, data):
    for b in data:
        h ^= b
        h = (h * 1099511628211) & M64
    return h


def dht_hash(size, *parts):
    h = 14695981039346656037
    for p in parts:
        h = fnv(h, p)
    out = bytearray()
    for i in range(size):
        h ^= i
        h = (h * 1099511628211) & M64
        out.append(h >> 56)
    return bytes(out)


# rotate_secrets() at dht_init: dht_random_bytes(secret, 8) with counter 0..7
SECRET = bytes(((0x5a ^ (i * 131)) & 0xFF) for i in range(8))


def token4(a, b, port):
    ip = bytes([10, 0, a, b])
    return dht_hash(8, SECRET, ip, struct.pack("<H", port))


def make_id(seed, counter):
    i = bytearray((seed[k % 4] ^ (k * 37)) & 0xFF for k in range(20))
    i[18] ^= (counter >> 8) & 0xFF
    i[19] ^= counter & 0xFF
    return bytes(i)


def pkt(payload, a=1, b=2, v6=False, port_off=0):
    op = 0 | (8 if v6 else 0) | (port_off << 4)
    return bytes([op, a, b]) + struct.pack("<H", len(payload)) + payload


def search(count, seed, v6=False, announce=False):
    op = 3 | (8 if v6 else 0) | (0x10 if announce else 0)
    return bytes([op, count]) + bytes(seed)


def tick(n):
    return bytes([6, n])


def bstr(b):
    return str(len(b)).encode() + b":" + b


P1 = b"PEERNODEIDAAAAAAAAA1"
P2 = b"PEERNODEIDBBBBBBBBB2"
HASH = b"INFOHASHINFOHASH0001"
tid_gp = b"gp" + struct.pack("<H", SEARCH_ID)
tid_ap = b"ap" + struct.pack("<H", SEARCH_ID)


def query(q, args, tid=b"aa"):
    return b"d1:ad" + args + b"e1:q" + bstr(q) + b"1:t" + bstr(tid) + b"1:y1:qe"


def reply(body, tid):
    return b"d1:rd" + body + b"e1:t" + bstr(tid) + b"1:y1:re"


nodeinfo = P2 + bytes([10, 0, 3, 4]) + struct.pack(">H", 6881)
nodeinfo6 = P2 + bytes([0x20, 0x01, 0x0d, 0xb8] + [0] * 10 + [3, 4]) + struct.pack(">H", 6881)
seed_id = b"\x11\x22\x33\x44"
target = make_id(seed_id, 0)

seeds = {
    "ping": pkt(query(b"ping", b"2:id20:" + P1)),
    "ping6": pkt(query(b"ping", b"2:id20:" + P1), v6=True),
    "find_node": pkt(query(b"find_node", b"2:id20:" + P1 + b"6:target20:" + P2
                           + b"4:wantl2:n42:n6e")),
    "get_peers": pkt(query(b"get_peers", b"2:id20:" + P1 + b"9:info_hash20:" + HASH)),
    "announce": pkt(query(b"get_peers", b"2:id20:" + P1 + b"9:info_hash20:" + HASH))
    + pkt(query(b"announce_peer", b"2:id20:" + P1 + b"12:implied_porti1e9:info_hash20:" + HASH
                + b"4:porti6881e5:token8:" + token4(1, 2, 6881), tid=b"bb"))
    + pkt(query(b"get_peers", b"2:id20:" + P2 + b"9:info_hash20:" + HASH, tid=b"cc"), a=3, b=4)
    + search(0, b"INFO"),
    "search_reply": search(0, seed_id, announce=True)
    + pkt(reply(b"2:id20:" + P1 + b"5:nodes26:" + nodeinfo + b"5:token4:tokn"
                + b"6:valuesl6:\x0a\x00\x05\x06\x1a\xe1e", tid_gp))
    + pkt(reply(b"2:id20:" + P2 + b"5:token4:tokn", tid_gp), a=3, b=4)
    + tick(20) + pkt(reply(b"2:id20:" + P1, tid_ap)) + tick(60) + tick(255),
    "search_reply6": search(0, seed_id, v6=True)
    + pkt(reply(b"2:id20:" + P1 + b"6:nodes638:" + nodeinfo6 + b"5:token4:tokn"
                + b"6:valuesl18:" + bytes(16) + b"\x1a\xe1e", tid_gp), v6=True),
    "error": pkt(b"d1:eli201e5:Errore1:t2:aa1:y1:ee"),
    "nodes_tick": bytes([4]) + b"ABCD" + bytes([7, 8]) + bytes([5, 9, 9]) + tick(10) + tick(200)
    + bytes([7]),
    "many_searches": b"".join(search(255, bytes([i, i, i, i])) for i in range(5)),
}

out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "testsuite")
os.makedirs(out, exist_ok=True)
for name, data in seeds.items():
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)
print(f"wrote {len(seeds)} seeds to {out} (search tid 0x{SEARCH_ID:04x})")
