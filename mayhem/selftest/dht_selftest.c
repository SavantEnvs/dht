/*
 * Known-answer functional tests for jech/dht (upstream ships no test suite).
 * Drives the public API (dht_init/dht_periodic/dht_search/dht_nodes/...)
 * with hand-built KRPC datagrams and checks the exact datagrams the library
 * sends back through dht_sendto, the routing-table counts and the search
 * callbacks. Prints "PASS <name>" / "FAIL <name>" per test; mayhem/test.sh
 * counts them against the expected total.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "dht.h"

/* ---- environment the library needs (dht.h) ---- */
static unsigned char sent[4096];
static int sent_len, sent_count;
static struct sockaddr_storage sent_to;

int dht_sendto(int sockfd, const void *buf, int len, int flags,
               const struct sockaddr *to, int tolen)
{
    (void)sockfd; (void)flags;
    if (len > (int)sizeof(sent))
        len = sizeof(sent);
    memcpy(sent, buf, len);
    sent_len = len;
    sent_count++;
    memset(&sent_to, 0, sizeof(sent_to));
    memcpy(&sent_to, to, tolen);
    return len;
}

int dht_blacklisted(const struct sockaddr *sa, int salen)
{
    (void)sa; (void)salen;
    return 0;
}

void dht_hash(void *hash_return, int hash_size,
              const void *v1, int len1, const void *v2, int len2,
              const void *v3, int len3)
{
    unsigned char *out = hash_return;
    unsigned h = 2166136261u;
    const unsigned char *p;
    int i;
    p = v1; for (i = 0; i < len1; i++) h = (h ^ p[i]) * 16777619u;
    p = v2; for (i = 0; i < len2; i++) h = (h ^ p[i]) * 16777619u;
    p = v3; for (i = 0; i < len3; i++) h = (h ^ p[i]) * 16777619u;
    for (i = 0; i < hash_size; i++) {
        h = (h ^ (unsigned)i) * 16777619u;
        out[i] = (unsigned char)(h >> 24);
    }
}

int dht_random_bytes(void *buf, size_t size)
{
    memset(buf, 0x42, size);
    return (int)size;
}

/* ---- helpers ---- */
static int passed, failed;

static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (ok) passed++; else failed++;
}

static const unsigned char myid[20] = "SELFTESTNODEID000001";
static const unsigned char peer1[20] = "PEERNODEIDAAAAAAAAA1";
static const unsigned char peer2[20] = "PEERNODEIDBBBBBBBBB2";
static const unsigned char hash1[20] = "INFOHASHINFOHASH0001";

static struct sockaddr_in addr4(const char *ip, int port)
{
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    inet_pton(AF_INET, ip, &sin.sin_addr);
    return sin;
}

static int cb_events, cb_values_len;
static unsigned char cb_values[64];

static void callback(void *closure, int event, const unsigned char *info_hash,
                     const void *data, size_t data_len)
{
    (void)closure; (void)info_hash;
    if (event == DHT_EVENT_VALUES) {
        cb_events++;
        cb_values_len = (int)data_len;
        memcpy(cb_values, data, data_len < 64 ? data_len : 64);
    }
}

/* Feed one datagram; returns dht_periodic's result. */
static int feed(const void *msg, int len, struct sockaddr_in *from)
{
    char buf[2048];
    time_t tosleep;
    memcpy(buf, msg, len);
    buf[len] = '\0';
    sent_len = 0;
    return dht_periodic(buf, len, (struct sockaddr *)from, sizeof(*from),
                        &tosleep, callback, NULL);
}

static int sent_is(const void *expect, int len)
{
    return sent_len == len && memcmp(sent, expect, len) == 0;
}

static int sent_has(const char *needle, int nlen)
{
    for (int i = 0; i + nlen <= sent_len; i++)
        if (memcmp(sent + i, needle, nlen) == 0)
            return i + 1;
    return 0;
}

int main(void)
{
    char msg[1024], expect[1024];
    int n, e, rc, good, dubious, cached, incoming;
    struct sockaddr_in from1 = addr4("10.1.2.3", 6881);
    struct sockaddr_in from2 = addr4("10.4.5.6", 7000);
    struct sockaddr_in local = addr4("127.0.0.1", 6881);
    unsigned char token[8];
    time_t tosleep;
    int pos;

    srandom(1);
    rc = dht_init(3, -1, myid, NULL);
    check("init", rc >= 0);
    check("init_twice_busy", dht_init(3, -1, myid, NULL) < 0 && errno == EBUSY);

    /* 1. ping -> pong echoing the transaction id */
    n = sprintf(msg, "d1:ad2:id20:%.20se1:q4:ping1:t2:aa1:y1:qe", peer1);
    feed(msg, n, &from1);
    e = sprintf(expect, "d1:rd2:id20:%.20se1:t2:aa1:y1:re", myid);
    check("ping_pong_bytes", sent_is(expect, e));
    check("pong_destination",
          ((struct sockaddr_in *)&sent_to)->sin_port == htons(6881) &&
          ((struct sockaddr_in *)&sent_to)->sin_addr.s_addr ==
              from1.sin_addr.s_addr);

    /* 2. the pinging node was learned, as dubious (it never replied) */
    dht_nodes(AF_INET, &good, &dubious, &cached, &incoming);
    check("node_learned", good == 0 && dubious == 1);

    /* 3. dht_ping_node sends a ping with a "pn" transaction id; the pong
       makes both peers good nodes */
    sent_len = 0;
    dht_ping_node((struct sockaddr *)&from1, sizeof(from1));
    e = sprintf(expect, "d1:ad2:id20:%.20se1:q4:ping1:t4:pn", myid);
    check("ping_node_sends", sent_len == e + 2 + 7 &&
          memcmp(sent, expect, e) == 0 &&
          memcmp(sent + e + 2, "1:y1:qe", 7) == 0);
    n = sprintf(msg, "d1:rd2:id20:%.20se1:t4:pn", peer1);
    msg[n++] = 0; msg[n++] = 0;
    n += sprintf(msg + n, "1:y1:re");
    feed(msg, n, &from1);
    n = sprintf(msg, "d1:rd2:id20:%.20se1:t4:pn", peer2);
    msg[n++] = 0; msg[n++] = 0;
    n += sprintf(msg + n, "1:y1:re");
    feed(msg, n, &from2);
    dht_nodes(AF_INET, &good, &dubious, &cached, &incoming);
    check("pong_makes_good", good == 2 && dubious == 0);

    /* 3. find_node from peer2 returns peer1 in compact node info */
    n = sprintf(msg, "d1:ad2:id20:%.20s6:target20:%.20se1:q9:find_node"
                "1:t2:bb1:y1:qe", peer2, peer1);
    feed(msg, n, &from2);
    {
        char ni[27];
        memcpy(ni, peer1, 20);
        memcpy(ni + 20, &from1.sin_addr, 4);
        memcpy(ni + 24, &from1.sin_port, 2);
        pos = sent_has("5:nodes", 7);
        check("find_node_reply",
              sent_has("1:t2:bb1:y1:re", 14) && pos &&
              sent_has(ni, 26));
    }

    /* 4. get_peers for an unknown hash returns a token and no values */
    n = sprintf(msg, "d1:ad2:id20:%.20s9:info_hash20:%.20se1:q9:get_peers"
                "1:t2:cc1:y1:qe", peer2, hash1);
    feed(msg, n, &from2);
    pos = sent_has("5:token8:", 9);
    check("get_peers_token", pos && !sent_has("6:values", 8));
    if (pos)
        memcpy(token, sent + pos - 1 + 9, 8);
    else
        memset(token, 0, 8);

    /* 5. announce_peer with a wrong token is refused */
    n = sprintf(msg, "d1:ad2:id20:%.20s9:info_hash20:%.20s4:porti5555e"
                "5:token8:XXXXXXXXe1:q13:announce_peer1:t2:dd1:y1:qe",
                peer2, hash1);
    feed(msg, n, &from2);
    check("announce_bad_token", sent_has("1:y1:e", 6) &&
          sent_has("wrong token", 11));

    /* 6. announce_peer with the right token is accepted */
    n = sprintf(msg, "d1:ad2:id20:%.20s9:info_hash20:%.20s4:porti5555e"
                "5:token8:", peer2, hash1);
    memcpy(msg + n, token, 8); n += 8;
    n += sprintf(msg + n, "e1:q13:announce_peer1:t2:ee1:y1:qe");
    feed(msg, n, &from2);
    e = sprintf(expect, "d1:rd2:id20:%.20se1:t2:ee1:y1:re", myid);
    check("announce_ok", sent_is(expect, e));

    /* 7. get_peers now returns the announced peer 10.4.5.6:5555 */
    n = sprintf(msg, "d1:ad2:id20:%.20s9:info_hash20:%.20se1:q9:get_peers"
                "1:t2:ff1:y1:qe", peer1, hash1);
    feed(msg, n, &from1);
    {
        unsigned char v[9] = { '6', ':', 10, 4, 5, 6, 0x15, 0xb3, 0 };
        check("get_peers_values", sent_has("6:valuesl", 9) &&
              sent_has((char *)v, 8));
    }

    /* 8. a local dht_search answers from storage through the callback */
    cb_events = 0;
    rc = dht_search(hash1, 0, AF_INET, callback, NULL);
    {
        unsigned char v[6] = { 10, 4, 5, 6, 0x15, 0xb3 };
        check("search_local_values", rc >= 0 && cb_events == 1 &&
              cb_values_len == 6 && memcmp(cb_values, v, 6) == 0);
    }

    /* 9. malformed / martian / unterminated input produce no reply */
    feed("d1:ad2:id5:shorte1:q4:ping1:t2:gg1:y1:qe", 39, &from1);
    check("garbage_ignored", sent_len == 0);
    n = sprintf(msg, "d1:ad2:id20:%.20se1:q4:ping1:t2:hh1:y1:qe", peer1);
    feed(msg, n, &local);
    check("martian_ignored", sent_len == 0);
    n = sprintf(msg, "d1:ad2:id20:%.20se1:q4:ping1:t2:ii1:y1:qe", peer1);
    msg[n] = 'X';
    errno = 0;
    rc = dht_periodic(msg, n, (struct sockaddr *)&from1, sizeof(from1),
                      &tosleep, callback, NULL);
    check("unterminated_rejected", rc < 0 && errno == EINVAL);
    n = sprintf(msg, "d1:ad2:id20:%.20se1:q4:ping1:t2:jj1:y1:qe", myid);
    feed(msg, n, &from1);
    check("self_ignored", sent_len == 0);

    /* 10. dht_get_nodes returns the two learned nodes */
    {
        struct sockaddr_in sin[8];
        struct sockaddr_in6 sin6[8];
        int num = 8, num6 = 8;
        dht_get_nodes(sin, &num, sin6, &num6);
        check("get_nodes", num == 2 && num6 == 0);
    }

    check("uninit", dht_uninit() == 1);

    printf("SUMMARY passed=%d failed=%d\n", passed, failed);
    return failed ? 1 : 0;
}
