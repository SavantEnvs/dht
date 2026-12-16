/*
 * libFuzzer harness for jech/dht: drives the library's one untrusted-input
 * entry point, dht_periodic(), with a sequence of UDP datagrams, interleaved
 * with the public calls a client makes (dht_search, dht_insert_node,
 * dht_ping_node, timer ticks, dht_nodes/dht_get_nodes), so replies can hit
 * live searches and the routing table/storage/search state machines.
 *
 * Input: a sequence of records, each starting with one op byte.
 *   kind = op & 7, af = (op >> 3) & 1 ? AF_INET6 : AF_INET
 *   0,1,2  packet:   a b lenlo lenhi payload[len]  (source 10.0.a.b or
 *                    2001:db8::a:b, port 6881 + (op >> 4)); the payload is
 *                    copied into a NUL-terminated buffer, as dht_periodic's
 *                    contract requires (it reads buf[buflen]).
 *   3      search:   count s0 s1 s2 s3 -> count+1 dht_search() calls on ids
 *                    derived from seed s0..s3 and a counter; bit4: announce
 *                    port 6881, bit5: no callback.
 *   4      insert:   s0 s1 s2 s3 a b   -> dht_insert_node(id(seed), addr(a,b))
 *   5      ping:     a b               -> dht_ping_node(addr(a,b))
 *   6      tick:     n                 -> advance the clock n*n seconds,
 *                                         dht_periodic(NULL, 0)
 *   7      query                       -> dht_nodes(), dht_get_nodes()
 *
 * Environment mocks (dht.h: "must be provided by the user"): dht_sendto
 * drops the datagram, dht_hash/dht_random_bytes are deterministic, and the
 * clock (gettimeofday, which dht.c calls through its dht_gettimeofday macro)
 * is a fake clock the input advances.
 *
 * State kept across inputs, on purpose, and why each input still depends
 * only on itself:
 *  - every input runs between dht_init() and dht_uninit(), with srandom()
 *    and the random-bytes counter reset, so tables, storage, searches,
 *    secrets, the token bucket and search ids start fresh;
 *  - dht.c's expire_stuff_time is not reset by dht_init(), so the fake clock
 *    jumps forward by a large amount at the start of every input: the stale
 *    deadline left by the previous input is then always in the past;
 *  - dht.c's static blacklist ring is not cleared by dht_init(). After each
 *    input the harness refills all 10 slots with sentinel addresses
 *    (10.255.255.x, which no input can produce; two alternating sets, so the
 *    set being sent is never itself already blacklisted), so no address an
 *    input can use is blacklisted when the next input starts.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>

#include "dht.h"

static time_t fake_sec = 1000000000;
static long fake_usec = 0;

int gettimeofday(struct timeval *restrict tv, void *restrict tz)
{
    (void)tz;
    if (tv) {
        tv->tv_sec = fake_sec;
        tv->tv_usec = fake_usec;
    }
    return 0;
}

static volatile unsigned sink;

int dht_sendto(int sockfd, const void *buf, int len, int flags,
               const struct sockaddr *to, int tolen)
{
    const unsigned char *p = buf;
    unsigned s = 0;
    (void)sockfd; (void)flags; (void)to; (void)tolen;
    for (int i = 0; i < len; i++)
        s += p[i];
    sink += s;
    return len;
}

int dht_blacklisted(const struct sockaddr *sa, int salen)
{
    (void)sa; (void)salen;
    return 0;
}

static uint64_t fnv(uint64_t h, const void *v, int len)
{
    const unsigned char *p = v;
    for (int i = 0; i < len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

void dht_hash(void *hash_return, int hash_size,
              const void *v1, int len1,
              const void *v2, int len2,
              const void *v3, int len3)
{
    unsigned char *out = hash_return;
    uint64_t h = 14695981039346656037ULL;
    h = fnv(h, v1, len1);
    h = fnv(h, v2, len2);
    h = fnv(h, v3, len3);
    for (int i = 0; i < hash_size; i++) {
        h ^= (uint64_t)i;
        h *= 1099511628211ULL;
        out[i] = (unsigned char)(h >> 56);
    }
}

static unsigned random_counter;

int dht_random_bytes(void *buf, size_t size)
{
    unsigned char *p = buf;
    for (size_t i = 0; i < size; i++)
        p[i] = (unsigned char)(0x5a ^ (random_counter++ * 131u));
    return (int)size;
}

static const unsigned char myid[20] = {
    0x4d, 0x61, 0x79, 0x68, 0x65, 0x6d, 0x44, 0x48, 0x54, 0x46,
    0x75, 0x7a, 0x7a, 0x4d, 0x79, 0x49, 0x64, 0x30, 0x30, 0x31
};

static void callback(void *closure, int event, const unsigned char *info_hash,
                     const void *data, size_t data_len)
{
    const unsigned char *p = data;
    unsigned s = (unsigned)event;
    (void)closure;
    if (info_hash)
        for (int i = 0; i < 20; i++)
            s += info_hash[i];
    for (size_t i = 0; i < data_len; i++)
        s += p[i];
    sink += s;
}

static int make_addr(int af, unsigned char a, unsigned char b, unsigned port,
                     struct sockaddr_storage *ss)
{
    memset(ss, 0, sizeof(*ss));
    if (af == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr.s_addr = htonl(0x0a000000u | ((unsigned)a << 8) | b);
        return sizeof(*sin);
    } else {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr.s6_addr[0] = 0x20;
        sin6->sin6_addr.s6_addr[1] = 0x01;
        sin6->sin6_addr.s6_addr[2] = 0x0d;
        sin6->sin6_addr.s6_addr[3] = 0xb8;
        sin6->sin6_addr.s6_addr[14] = a;
        sin6->sin6_addr.s6_addr[15] = b;
        return sizeof(*sin6);
    }
}

static void make_id(const unsigned char seed[4], unsigned counter,
                    unsigned char id[20])
{
    for (int i = 0; i < 20; i++)
        id[i] = seed[i % 4] ^ (unsigned char)(i * 37);
    id[18] ^= (unsigned char)(counter >> 8);
    id[19] ^= (unsigned char)counter;
}

static void periodic(const unsigned char *buf, size_t len,
                     const struct sockaddr_storage *from, int fromlen)
{
    time_t tosleep = 0;
    dht_periodic(len ? buf : NULL, len, (const struct sockaddr *)from,
                 fromlen, &tosleep, callback, NULL);
}

static unsigned iteration;

/* Fill the blacklist ring with sentinel addresses (see the header). */
static void flush_blacklist(void)
{
    /* A reply whose transaction id is not 4 bytes long gets its sender
       blacklisted (dht_periodic, case REPLY). */
    static const char bad_reply[] =
        "d1:rd2:id20:SENTINELNODEID000001e1:t2:xx1:y1:re";
    unsigned base = (iteration & 1) ? 0x10 : 0x20;
    for (unsigned i = 0; i < 10; i++) {
        struct sockaddr_storage ss;
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
        memset(&ss, 0, sizeof(ss));
        sin->sin_family = AF_INET;
        sin->sin_port = htons(1);
        sin->sin_addr.s_addr = htonl(0x0affff00u | (base + i));
        periodic((const unsigned char *)bad_reply, sizeof(bad_reply) - 1,
                 &ss, sizeof(*sin));
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *p = data, *end = data + size;
    unsigned search_counter = 0;

    iteration++;
    fake_sec += 10000000;
    fake_usec = 0;
    random_counter = 0;
    srandom(1);

    if (dht_init(3, 4, myid, (const unsigned char *)"FZ\0\1") < 0)
        abort();

    while (p < end) {
        uint8_t op = *p++;
        int af = ((op >> 3) & 1) ? AF_INET6 : AF_INET;
        struct sockaddr_storage ss;
        int sslen;

        switch (op & 7) {
        case 0: case 1: case 2: {
            size_t len;
            unsigned char *pkt;
            if (end - p < 4)
                goto done;
            sslen = make_addr(af, p[0], p[1], 6881 + (op >> 4), &ss);
            len = p[2] | ((size_t)p[3] << 8);
            p += 4;
            if (len > (size_t)(end - p))
                len = (size_t)(end - p);
            pkt = malloc(len + 1);
            if (!pkt)
                abort();
            memcpy(pkt, p, len);
            pkt[len] = '\0';
            p += len;
            periodic(pkt, len, &ss, sslen);
            free(pkt);
            break;
        }
        case 3: {
            unsigned count;
            unsigned char id[20];
            if (end - p < 5)
                goto done;
            count = p[0] + 1u;
            for (unsigned i = 0; i < count; i++) {
                make_id(p + 1, search_counter++, id);
                dht_search(id, (op & 0x10) ? 6881 : 0, af,
                           (op & 0x20) ? NULL : callback, NULL);
            }
            p += 5;
            break;
        }
        case 4: {
            unsigned char id[20];
            if (end - p < 6)
                goto done;
            make_id(p, 0xffff, id);
            sslen = make_addr(af, p[4], p[5], 6881, &ss);
            dht_insert_node(id, (struct sockaddr *)&ss, sslen);
            p += 6;
            break;
        }
        case 5:
            if (end - p < 2)
                goto done;
            sslen = make_addr(af, p[0], p[1], 6881, &ss);
            dht_ping_node((struct sockaddr *)&ss, sslen);
            p += 2;
            break;
        case 6:
            if (end - p < 1)
                goto done;
            fake_sec += (time_t)p[0] * p[0];
            fake_usec = (fake_usec + 1) % 1000000;
            p += 1;
            sslen = make_addr(AF_INET, 0, 1, 6881, &ss);
            periodic(NULL, 0, &ss, sslen);
            break;
        case 7: {
            int g, d, c, in;
            struct sockaddr_in sin[16];
            struct sockaddr_in6 sin6[16];
            int n = 16, n6 = 16;
            dht_nodes(AF_INET, &g, &d, &c, &in);
            dht_nodes(AF_INET6, &g, &d, &c, &in);
            dht_get_nodes(sin, &n, sin6, &n6);
            break;
        }
        }
    }
done:
    flush_blacklist();
    {
        static FILE *devnull;
        if (!devnull)
            devnull = fopen("/dev/null", "w");
        if (devnull)
            dht_dump_tables(devnull);
    }
    dht_uninit();
    return 0;
}
