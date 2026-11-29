/* Needed for clock_gettime, getaddrinfo, and other POSIX.1-2008 APIs when
 * building with a strict -std=c11 (rather than gnu11): glibc hides them
 * behind this feature-test macro otherwise. Must come before any system
 * header is included. */
#define _POSIX_C_SOURCE 200809L

/* endpoint.c - the public API surface: sockets, background I/O thread,
 * connect handshake state machine, connection table, and event queue.
 *
 * Locking discipline (read this before touching connection/pending
 * tables):
 *   - `connections_lock` guards the connections[] array AND is held for
 *     the full duration of any wn_connection_* call made through it. This
 *     is coarser than strictly necessary (two unrelated connections can't
 *     send concurrently) but it is what makes connection lifetime safe
 *     without reference counting: a connection is only ever freed while
 *     this lock is held, and it is only ever looked up while this lock is
 *     held, so there is no window for another thread to be holding a
 *     stale pointer when it's freed. A sharded lock (e.g. per-bucket in a
 *     real hash table) would remove this bottleneck; see README roadmap.
 *   - `pending_lock` guards the in-progress-handshake table, independent
 *     of `connections_lock`. Nesting is one-way only: connections_lock
 *     may be held while acquiring pending_lock (ep_on_connected releasing
 *     an AWAIT_ACCEPTED entry), never the reverse -- every pending_lock
 *     holder releases it before taking connections_lock.
 *   - `queue_lock` (+ `queue_cond`) guards the event queue.
 *   - Callbacks invoked *while* connections_lock is already held (i.e.
 *     from inside a call chain that started under it) must NOT attempt to
 *     take connections_lock again -- see ep_on_disconnected/ep_on_connected.
 */
#include "../include/weft_net.h"
#include "connection.h"
#include "protocol.h"
#include "crypto.h"
#include "byteorder.h"
#include "socket_compat.h"
#include "websocket.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <netdb.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define WN_MAX_CONNECTIONS_INTERNAL 512
#define WN_MAX_PENDING 128
#define WN_PENDING_TIMEOUT_MS 5000
#define WN_RECV_BUFFER_SIZE 2048
#define WN_RATE_LIMIT_WINDOW_MS 1000
#define WN_RATE_LIMIT_MAX_PER_WINDOW 200
#define WN_IO_POLL_INTERVAL_MS 50

/* Max datagrams drained from one UDP socket per poll cycle. A peer that
 * keeps the socket readable must not monopolize the single I/O thread: the
 * level-triggered poll reports the socket again immediately, so nothing is
 * lost, and connection ticks (keepalives, retransmits, ack flushes), the
 * other sockets, and pending-handshake expiry all get a turn in between. */
#define WN_UDP_READ_MAX_PER_CYCLE 32
/* WebSocket link lifetimes: a connecting link gets WN_WS_CONNECT_TIMEOUT_
 * MS to finish TCP + HTTP upgrade + the WN handshake; after that any
 * link that has not moved a byte for WN_WS_IDLE_TIMEOUT_MS is closed.
 * Lives are enforced by the IO thread's reap sweep (ws_reap_links); see
 * also the last_activity_ms notes on ws_link_t. */
#define WN_WS_CONNECT_TIMEOUT_MS 10000
#define WN_WS_IDLE_TIMEOUT_MS 60000
/* Handshake retransmit cadence. UDP is lossy; a single lost REQUEST,
 * CHALLENGE, or RESPONSE would otherwise stall connect until the pending
 * timeout. Matches WN_HANDSHAKE_RETRY_MS in connection.c for ACCEPTED. */
#define WN_HANDSHAKE_RETRY_MS 250
/* A retransmitted REQUEST for a handshake already in flight is answered at
 * most this often per pending entry, so replaying one captured REQUEST (from
 * a spoofed source) cannot turn the server into a CHALLENGE reflector. */
#define WN_HANDSHAKE_MIN_RESEND_MS 100
/* One WebSocket link per accepted/active TCP connection. HTTP and frame
 * bytes are buffered here until the upgrade completes / a full message
 * is reassembled. */
#define WN_WS_LINK_MAX (WN_MAX_CONNECTIONS_INTERNAL + WN_MAX_PENDING)
#define WN_WS_RECV_CHUNK 2048
/* RFC 6455 §5.5 caps control-frame payloads at 125 bytes. Echoing a close
 * frame must fit the largest legal one: a 2-byte header, a 4-byte mask key
 * (client side, the worst case), and the echoed payload. A smaller buffer
 * silently dropped the echo. */
#define WN_WS_CONTROL_MAX_PAYLOAD 125
#define WN_WS_CLOSE_ECHO_MAX (2 + 4 + WN_WS_CONTROL_MAX_PAYLOAD)

/* Outbound frames are queued whole and drained on POLLOUT, never written
 * from inside a lock or a blocking poll: a peer that sends pings and never
 * reads must not wedge the single I/O thread. The caps bound per-link
 * memory; when they are hit a data frame is dropped (the reliability layer
 * retransmits it) while a link that stays stuck long enough is closed. */
#define WN_WS_OUTBUF_MAX_BYTES (64 * 1024)
#define WN_WS_OUTBUF_MAX_FRAMES 32
#define WN_WS_OUTBUF_STUCK_MS 2000

/* Queue marker for raw HTTP handshake bytes (not a WebSocket opcode). */
#define WN_WS_OUT_RAW 0xFF

/* One already-encoded WebSocket frame waiting for the socket to accept it.
 * `off` tracks a partially written frame so the remainder is finished on a
 * later POLLOUT instead of being abandoned mid-frame. */
typedef struct ws_out_frame {
    struct ws_out_frame *next;
    uint16_t len;
    uint16_t off;
    uint8_t opcode;
    uint8_t data[];
} ws_out_frame_t;

typedef struct ws_link {
    struct ws_link *next;
    wn_socket_t sock;
    struct sockaddr_storage addr;
    socklen_t addr_len;
    bool is_server_side;      /* accepted on the server vs. client dial-out */
    bool upgraded;            /* HTTP 101 completed; frames only after this */
    bool client_connecting;   /* nonblocking TCP connect still in progress */
    bool client_sent_request; /* HTTP upgrade request written */
    char http_buf[WN_WS_HTTP_MAX];
    size_t http_len;
    char client_key[25];      /* Sec-WebSocket-Key we sent (client only) */
    wn_ws_decoder_t decoder;
    /* Bounded outbound queue, drained without ever waiting on the peer.
     * Guarded by ws_links_lock like the rest of the link's mutable state.
     * out_bytes/out_frames are the caps; out_stuck_since_ms is when a
     * non-empty queue last stopped making progress, so a peer that will
     * not read is eventually closed instead of holding memory forever. */
    ws_out_frame_t *out_head;
    ws_out_frame_t *out_tail;
    size_t out_bytes;
    uint16_t out_frames;
    uint64_t out_stuck_since_ms;
    bool out_error;           /* hard send error: link needs closing */
    uint64_t created_ms;
    /* Read-side activity marker for the IO thread's reap sweep: bumped
     * whenever this link moved bytes (TCP data in, upgrade request out).
     * Without it, a peer that stalls at any pre-WN stage (TCP connected
     * but no HTTP request, HTTP sent but no 101, no WN handshake after
     * the 101) holds its socket/file descriptor and decoder memory for
     * as long as the TCP connection itself lives. Written only by the IO
     * thread, read by the IO thread's reap sweep: no locks involved. */
    uint64_t last_activity_ms;
} ws_link_t;

/* ---- address helpers ---- */

/* Normalized (family, port, raw address bytes) encoding used anywhere we
 * need deterministic bytes derived from a socket address (cookie HMACs).
 * We deliberately do NOT hash the raw struct sockaddr_storage: it can
 * contain uninitialized padding that differs between two calls to
 * recvfrom() for packets from the same logical address, which would make
 * cookie verification fail unpredictably. */
static size_t normalize_addr_bytes(const struct sockaddr_storage *addr, uint8_t out[19]) {
    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
        out[0] = 4;
        wn_put_u16(out + 1, ntohs(a->sin_port));
        memcpy(out + 3, &a->sin_addr, 4);
        return 7;
    } else if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
        out[0] = 6;
        wn_put_u16(out + 1, ntohs(a->sin6_port));
        memcpy(out + 3, &a->sin6_addr, 16);
        return 19;
    }
    out[0] = 0;
    return 1;
}

static bool addr_equal(const struct sockaddr_storage *a, const struct sockaddr_storage *b) {
    uint8_t na[19], nb[19];
    size_t la = normalize_addr_bytes(a, na);
    size_t lb = normalize_addr_bytes(b, nb);
    return la == lb && memcmp(na, nb, la) == 0;
}

static void sockaddr_to_wn_address(const struct sockaddr_storage *addr, socklen_t addr_len, wn_address_t *out) {
    (void)addr_len;
    memset(out, 0, sizeof(*out));
    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
        inet_ntop(AF_INET, &a->sin_addr, out->host, sizeof(out->host));
        out->port = ntohs(a->sin_port);
        out->family = WN_AF_INET;
    } else if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
        inet_ntop(AF_INET6, &a->sin6_addr, out->host, sizeof(out->host));
        out->port = ntohs(a->sin6_port);
        out->family = WN_AF_INET6;
    }
}

static bool resolve_address(const wn_address_t *addr, bool passive, int socktype,
                             struct sockaddr_storage *out, socklen_t *out_len, int *out_family) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = socktype;
    hints.ai_family = (addr->family == WN_AF_INET) ? AF_INET
                     : (addr->family == WN_AF_INET6) ? AF_INET6
                     : AF_UNSPEC;
    if (passive) hints.ai_flags = AI_PASSIVE;

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", addr->port);

    /* Empty host: valid for a server bind (NULL = any address), but never
     * for a client dial -- silently defaulting to 127.0.0.1 hid caller
     * bugs. Reject instead. */
    if (!passive && addr->host[0] == '\0') return false;
    const char *host = addr->host[0] ? addr->host : NULL;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, port_str, &hints, &res);
    if (rc != 0 || !res) return false;

    memcpy(out, res->ai_addr, res->ai_addrlen);
    *out_len = (socklen_t)res->ai_addrlen;
    *out_family = res->ai_family;
    freeaddrinfo(res);
    return true;
}

/* ---- pending handshake table ---- */

typedef enum {
    PENDING_SERVER_AWAIT_RESPONSE,
    PENDING_CLIENT_AWAIT_CHALLENGE,
    PENDING_CLIENT_AWAIT_ACCEPTED,
} pending_role_t;

typedef struct {
    bool in_use;
    pending_role_t role;
    struct sockaddr_storage addr;
    socklen_t addr_len;
    wn_keypair_t *my_keypair;
    uint8_t my_nonce[16];
    uint8_t peer_pubkey[32];
    uint8_t peer_nonce[16];
    uint8_t cookie[16];
    uint64_t connection_id;
    uint8_t channel_count;
    uint32_t peer_caps;      /* client's advertised WN_CAP_* from REQUEST */
    uint64_t created_ms;
    /* Last cleartext handshake datagram we put on the wire for this entry
     * (REQUEST / CHALLENGE / RESPONSE), retained so the IO thread can
     * retransmit it while the entry is still in_use. CONNECT_ACCEPTED is
     * handled separately by connection.c's accept_retries_left budget. */
    /* Sized for the largest handshake packet, not for any one of them: a
     * server entry retains a CONNECT_CHALLENGE (69 bytes), which is bigger
     * than a CONNECT_RESPONSE (65). */
    uint8_t retry_packet[WN_CONNECT_MAX_PACKET_SIZE];
    uint16_t retry_packet_len;
    /* Server role only: the CONNECT_REQUEST exactly as received. Together with
     * the CONNECT_CHALLENGE kept in retry_packet it forms the handshake
     * transcript that the session keys are bound to (see derive_session_keys). */
    uint8_t request_packet[WN_CONNECT_REQUEST_SIZE];
    uint64_t last_retry_ms;
    /* True once the entry's peer RE-SENT its REQUEST and the server
     * refreshed the challenge in the existing-entry path. Never set by
     * the server's own challenge-retransmit loop (that touches
     * last_retry_ms too), so it marks the handshake as live and shields
     * it from flood-pressure eviction: see acquire_pending_slot_locked.
     * memset-zeroed by release, false for fresh entries. */
    bool req_refreshed;
} pending_t;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* Forward decls for helpers defined later but used by the WebSocket link
 * teardown path (see ws_link_drop_peer_state). */
static pending_t *find_pending_by_addr_locked(wn_endpoint_t *ep, const struct sockaddr_storage *addr,
                                               pending_role_t role);
static void release_pending_locked(pending_t *p);

/* ---- event queue ---- */

typedef struct event_node {
    wn_event_t pub;
    uint8_t *payload;
    uint32_t payload_len;
    struct event_node *next;
} event_node_t;

/* A payload handed to the application by wn_poll_event, still owned by the
 * library until that same thread polls again (or the endpoint is destroyed).
 *
 * One borrow per (endpoint, thread) rather than one per endpoint: the
 * payload borrow is a per-thread loan of a shared buffer, and wn_poll_event
 * is documented as callable from any thread. With a single endpoint-wide
 * slot, one thread's poll freed a payload another thread was still reading
 * -- a use-after-free that also made the Rust binding's `unsafe impl Sync`
 * unsound, since its poll_event hands out a pointer into that same slot. */
typedef struct borrow_node {
    uint8_t *data;
    uint32_t len;
    wn_peer_id_t peer;
    bool is_data;
    pthread_t owner;
    struct borrow_node *next;
} borrow_node_t;

struct wn_endpoint {
    bool is_server;
    wn_config_t config;
    char server_name_buf[WN_SERVER_NAME_MAX]; /* owned copy of config.server_name */
    wn_socket_t sock;

    uint8_t server_secret[32]; /* server role only: HMAC key for connect cookies */

    pending_t pending[WN_MAX_PENDING];
    pthread_mutex_t pending_lock;

    wn_connection_t *connections[WN_MAX_CONNECTIONS_INTERNAL];
    pthread_mutex_t connections_lock;

    event_node_t *queue_head, *queue_tail;
    pthread_mutex_t queue_lock;
    pthread_cond_t queue_cond;
    /* Set by wn_endpoint_destroy (under queue_lock) to wake threads blocked
     * in wn_poll_event: wait loops check it alongside queue_head so a
     * destroy never leaves a waiter blocked forever, and never destroys
     * queue_cond underneath a waiter (destroy waits for active_pollers to
     * drain before freeing). */
    bool shutdown;
    int active_pollers; /* threads currently inside wn_poll_event, guarded by queue_lock */
    /* Payloads currently borrowed by the application via wn_poll_event,
     * one per polling thread (see borrow_node_t). Each entry also carries
     * the metadata needed to release that payload's receive-window charge
     * when the borrow ends -- flow control's "app consumed" signal. */
    borrow_node_t *borrows;
    /* Total payload bytes of queued, undispatched events, and the cap on
     * them (wn_config_t.event_queue_max_bytes resolved: 0 -> the library
     * default). Both guarded by queue_lock; released events account in
     * push_event/wn_poll_event. */
    uint64_t event_queue_bytes;
    uint32_t event_queue_cap;

    /* TCP listen socket for WN_TRANSPORT_WEBSOCKET servers (WN_INVALID_
     * SOCKET when using UDP or on clients). */
    wn_socket_t listen_sock;
    /* WebSocket links: one per TCP connection (server-accepted or the
     * client's dial-out). Guarded by ws_links_lock. Lock order: never
     * hold ws_links_lock while acquiring connections_lock/pending_lock
     * (the reverse -- those locks then ws_links_lock -- is allowed). */
    ws_link_t *ws_links;
    /* Links unlinked by a non-IO thread (user disconnect) but not yet
     * freed: only the IO thread (and endpoint_free after join) frees, so
     * a concurrent poll iteration can't UAF. Drained at the end of each
     * IO cycle. */
    ws_link_t *ws_dead;
    pthread_mutex_t ws_links_lock;

    pthread_t io_thread;
    /* Read by the I/O thread (ws_drain_dead) with no synchronisation edge
     * from the creating thread's write after pthread_create, so it must be
     * atomic like `running` beside it. */
    atomic_bool io_thread_started;
    atomic_bool running;

    /* Guards discovery_sock/discovery_port/discovery_expected_nonce and
     * the discovery rate window: wn_discovery_enable/probe run on user
     * threads while the IO thread reads the same fields. (The main sock
     * is set once before the IO thread starts and never changes.) */
    pthread_mutex_t discovery_lock;
    wn_socket_t discovery_sock;
    uint16_t discovery_port;
    uint32_t discovery_expected_nonce; /* last probe's nonce; replies must echo it */
    uint64_t discovery_rate_window_start_ms;
    uint32_t discovery_rate_count;

    uint64_t rate_window_start_ms;
    uint32_t rate_count;
};

typedef struct {
    wn_endpoint_t *ep;
    wn_connection_t *conn;
} conn_ctx_t;

static void release_pending_by_connid(wn_endpoint_t *ep, wn_peer_id_t connid, pending_role_t role);

/* ---- event queue push/pop ---- */

/* Queue one event. Returns TRUE if the event was queued and may be
 * charged for by the connection's receive-window accounting; FALSE if it
 * was not handed to the application (payload allocation failed, or the
 * endpoint-wide event_queue_max_bytes cap was hit -- see WN_EVENT_QUEUE_
 * UNLIMITED in weft_net.h).
 *
 * The event_queue_bytes total and the cap live in the endpoint, both
 * guarded by queue_lock. Nothing is charged/byte-counted for an event that
 * is refused, so the endpoint rejects the NEW event rather than dropping
 * already-queued ones: queued events must never silently vanish (a
 * CONNECTED/DISCONNECTED that did), and refusing the new event instead
 * lets wn_connection_on_packet keep its receive-window charge un-added
 * (via on_channel_deliver) so the sender's window self-limits.
 *
 * Callers may hold connections_lock (the DATA path runs under it), so
 * this never takes connections_lock itself. */
static bool push_event(wn_endpoint_t *ep, wn_event_t ev, const uint8_t *data, uint32_t len) {
    event_node_t *node = (event_node_t *)calloc(1, sizeof(event_node_t));
    if (!node) return false; /* OOM: drop the event rather than crash */
    node->pub = ev;
    node->pub.data = NULL;
    node->pub.data_len = 0;
    if (len > 0 && data) {
        node->payload = (uint8_t *)malloc(len);
        if (!node->payload) { free(node); return false; }
        memcpy(node->payload, data, len);
        node->payload_len = len;
    }
    pthread_mutex_lock(&ep->queue_lock);
    if (ep->event_queue_cap != WN_EVENT_QUEUE_UNLIMITED &&
        ep->event_queue_bytes + (uint64_t)len > (uint64_t)ep->event_queue_cap) {
        /* Refuse the new event instead of dropping queued ones. */
        pthread_mutex_unlock(&ep->queue_lock);
        free(node->payload);
        free(node);
        return false;
    }
    node->next = NULL;
    if (ep->queue_tail) ep->queue_tail->next = node; else ep->queue_head = node;
    ep->queue_tail = node;
    ep->event_queue_bytes += (uint64_t)len;
    pthread_cond_signal(&ep->queue_cond);
    pthread_mutex_unlock(&ep->queue_lock);
    return true;
}

/* ---- connection table helpers (caller must hold connections_lock) ---- */

static wn_connection_t *find_connection_locked(wn_endpoint_t *ep, wn_peer_id_t id) {
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) {
        if (ep->connections[i] && ep->connections[i]->id == id) return ep->connections[i];
    }
    return NULL;
}

static int find_free_connection_slot_locked(wn_endpoint_t *ep) {
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) {
        if (!ep->connections[i]) return i;
    }
    return -1;
}

static int find_connection_slot_by_ptr_locked(wn_endpoint_t *ep, wn_connection_t *conn) {
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) {
        if (ep->connections[i] == conn) return i;
    }
    return -1;
}

static uint32_t count_active_connections_locked(wn_endpoint_t *ep) {
    uint32_t n = 0;
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) if (ep->connections[i]) n++;
    return n;
}

/* ---- WebSocket links ---- */

/* Best-effort, nonblocking send used only for the close echo: RFC 6455
 * says the echo is a courtesy, and the link is dropped either way, so a
 * peer that will not read must never stall the IO thread here. */
static void sock_send_best_effort(wn_socket_t s, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(s, buf + off, len - off, MSG_NOSIGNAL);
        if (w > 0) { off += (size_t)w; continue; }
        return; /* EAGAIN or hard error: give up on the echo */
    }
}

static void ws_out_queue_free(ws_link_t *l) {
    ws_out_frame_t *f = l->out_head;
    while (f) {
        ws_out_frame_t *n = f->next;
        free(f);
        f = n;
    }
    l->out_head = l->out_tail = NULL;
    l->out_bytes = 0;
    l->out_frames = 0;
    l->out_stuck_since_ms = 0;
}

static void ws_link_free(ws_link_t *l) {
    if (!l) return;
    if (l->sock != WN_INVALID_SOCKET) wn_close_socket(l->sock);
    ws_out_queue_free(l);
    wn_ws_decoder_free(&l->decoder);
    free(l);
}

/* Append one already-encoded frame. Caller holds ws_links_lock.
 *
 * Pongs coalesce onto the newest ping: a peer that sends pings faster
 * than it reads must not grow the queue by one reply per ping. Data
 * frames are never coalesced (each carries a distinct WN packet). */
static bool ws_link_enqueue_locked(ws_link_t *l, uint8_t opcode,
                                   const uint8_t *buf, size_t len) {
    if (len == 0 || len > UINT16_MAX) return false;
    if (opcode == WN_WS_OPCODE_PONG) {
        ws_out_frame_t **pp = &l->out_head;
        while (*pp) {
            ws_out_frame_t *f = *pp;
            /* Never drop a partially written frame: its first bytes are
             * already on the wire and freeing it would splice the next
             * frame into the middle of it. */
            if (f->opcode != WN_WS_OPCODE_PONG || f->off != 0) {
                pp = &f->next;
                continue;
            }
            *pp = f->next;
            if (l->out_tail == f) l->out_tail = NULL; /* rebuilt below */
            l->out_bytes -= f->len;
            l->out_frames--;
            free(f);
        }
        /* Recompute the tail after removals (cheap: queue is short). */
        l->out_tail = NULL;
        for (ws_out_frame_t *f = l->out_head; f; f = f->next) l->out_tail = f;
    }
    if (l->out_frames >= WN_WS_OUTBUF_MAX_FRAMES ||
        l->out_bytes + len > WN_WS_OUTBUF_MAX_BYTES)
        return false;
    ws_out_frame_t *f = (ws_out_frame_t *)malloc(sizeof(*f) + len);
    if (!f) return false;
    f->next = NULL;
    f->len = (uint16_t)len;
    f->off = 0;
    f->opcode = opcode;
    memcpy(f->data, buf, len);
    if (l->out_tail) l->out_tail->next = f;
    else l->out_head = f;
    l->out_tail = f;
    l->out_bytes += len;
    l->out_frames++;
    return true;
}

/* Push as much of the queue as the socket accepts right now. Caller holds
 * ws_links_lock. Never waits: a partial frame keeps its offset and the
 * remainder is finished on the next POLLOUT. Returns bytes written. */
static size_t ws_link_flush_locked(ws_link_t *l, uint64_t now) {
    size_t sent = 0;
    while (l->out_head) {
        ws_out_frame_t *f = l->out_head;
        ssize_t w = send(l->sock, f->data + f->off, f->len - f->off, MSG_NOSIGNAL);
        if (w > 0) {
            f->off = (uint16_t)(f->off + (uint16_t)w);
            sent += (size_t)w;
            if (f->off < f->len) break; /* socket full, keep the remainder */
            l->out_head = f->next;
            if (!l->out_head) l->out_tail = NULL;
            l->out_bytes -= f->len;
            l->out_frames--;
            free(f);
            continue;
        }
        if (w < 0) {
            int e = wn_sock_errno();
            if (e == EAGAIN || e == EWOULDBLOCK) break;
            l->out_error = true;
        }
        break;
    }
    if (!l->out_head) {
        l->out_stuck_since_ms = 0;
    } else if (sent > 0) {
        l->out_stuck_since_ms = now; /* still draining: progress */
    } else if (l->out_stuck_since_ms == 0) {
        l->out_stuck_since_ms = now;
    }
    return sent;
}

/* Queue a frame and try to send it immediately. Caller holds
 * ws_links_lock. Returns false only when the frame was not queued: data
 * frames are then dropped (the reliability layer retransmits them) while
 * a stuck control/upgrade frame marks the link for closing. */
static bool ws_link_send_locked(ws_link_t *l, uint8_t opcode,
                                const uint8_t *buf, size_t len, uint64_t now) {
    if (!ws_link_enqueue_locked(l, opcode, buf, len)) {
        if (opcode != WN_WS_OPCODE_BINARY && opcode != WN_WS_OPCODE_TEXT)
            l->out_error = true;
        return false;
    }
    ws_link_flush_locked(l, now);
    return true;
}

static void ws_add_link_locked(wn_endpoint_t *ep, ws_link_t *l) {
    l->next = ep->ws_links;
    ep->ws_links = l;
}

/* Unlink `target` from the live list onto the dead list. Does NOT free:
 * only the IO thread (after its current poll iteration) and endpoint_free
 * (after join) call ws_drain_dead. Safe to call with connections_lock or
 * pending_lock held (takes only ws_links_lock). */
static void ws_close_link(wn_endpoint_t *ep, ws_link_t *target) {
    if (!target) return;
    pthread_mutex_lock(&ep->ws_links_lock);
    ws_link_t **pp = &ep->ws_links;
    bool found = false;
    while (*pp) {
        if (*pp == target) {
            *pp = target->next;
            found = true;
            break;
        }
        pp = &(*pp)->next;
    }
    if (found) {
        target->next = ep->ws_dead;
        ep->ws_dead = target;
        if (target->sock != WN_INVALID_SOCKET) {
            shutdown(target->sock, SHUT_RDWR);
        }
    }
    pthread_mutex_unlock(&ep->ws_links_lock);
}

static void ws_link_drop_peer_state(wn_endpoint_t *ep, const struct sockaddr_storage *addr);

/* Close WebSocket links past their timeouts (WN_WS_CONNECT_TIMEOUT_MS
 * while connecting, WN_WS_IDLE_TIMEOUT_MS otherwise). IO thread only:
 * pointers are validated as live-list members under the lock and are
 * never freed by anyone else (ws_drain_dead is our job), so closing them
 * after unlock is safe -- a concurrent ws_close_link by a user thread
 * just becomes a no-op found=false. */
static void ws_reap_links(wn_endpoint_t *ep, uint64_t now) {
    ws_link_t *victims[WN_WS_LINK_MAX];
    int n_victims = 0;

    pthread_mutex_lock(&ep->ws_links_lock);
    for (ws_link_t *l = ep->ws_links; l; l = l->next) {
        uint64_t idle = now - l->last_activity_ms;
        bool overdue = (now - l->created_ms > WN_WS_CONNECT_TIMEOUT_MS &&
                        !l->upgraded) ||
                       idle > WN_WS_IDLE_TIMEOUT_MS;
        if (overdue && n_victims < WN_WS_LINK_MAX) victims[n_victims++] = l;
    }
    pthread_mutex_unlock(&ep->ws_links_lock);

    for (int i = 0; i < n_victims; i++) {
        struct sockaddr_storage a = victims[i]->addr;
        ws_close_link(ep, victims[i]);
        /* Tear down WN state for this peer (if any). Safe: we hold no
         * connections or pending locks. */
        ws_link_drop_peer_state(ep, &a);
    }
}

/* Free every dead link. IO thread calls this at the end of each cycle;
 * endpoint_free calls it after the IO thread has joined (at which point
 * any still-live links are also reclaimed). */
static void ws_drain_dead(wn_endpoint_t *ep) {
    pthread_mutex_lock(&ep->ws_links_lock);
    ws_link_t *list = ep->ws_dead;
    ep->ws_dead = NULL;
    bool also_live = !atomic_load(&ep->io_thread_started) || !atomic_load(&ep->running);
    if (also_live) {
        ws_link_t *live = ep->ws_links;
        ep->ws_links = NULL;
        /* Reverse-append live onto dead list so both are freed. */
        while (live) {
            ws_link_t *n = live->next;
            live->next = list;
            list = live;
            live = n;
        }
    }
    pthread_mutex_unlock(&ep->ws_links_lock);
    while (list) {
        ws_link_t *n = list->next;
        list->next = NULL;
        ws_link_free(list);
        list = n;
    }
}

/* Find-and-close under one lock hold (avoids the find/unlock/relock race
 * where another thread could move the link to the dead list and the IO
 * thread could free it in between). */
static void ws_close_link_by_addr(wn_endpoint_t *ep, const struct sockaddr_storage *addr) {
    pthread_mutex_lock(&ep->ws_links_lock);
    ws_link_t **pp = &ep->ws_links;
    while (*pp) {
        ws_link_t *t = *pp;
        if (addr_equal(&t->addr, addr)) {
            *pp = t->next;
            t->next = ep->ws_dead;
            ep->ws_dead = t;
            if (t->sock != WN_INVALID_SOCKET) shutdown(t->sock, SHUT_RDWR);
            break;
        }
        pp = &t->next;
    }
    pthread_mutex_unlock(&ep->ws_links_lock);
}

/* After a TCP link dies, tear down any half-open/established weft-net
 * state keyed by that address. Must NOT be called with connections_lock
 * or pending_lock held (takes both). */
static void ws_link_drop_peer_state(wn_endpoint_t *ep, const struct sockaddr_storage *addr) {
    wn_peer_id_t connid = WN_INVALID_PEER;
    bool have_conn = false;

    pthread_mutex_lock(&ep->connections_lock);
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) {
        wn_connection_t *c = ep->connections[i];
        if (c && addr_equal(&c->addr, addr)) {
            connid = c->id;
            have_conn = true;
            ep->connections[i] = NULL;
            wn_connection_destroy(c);
            break;
        }
    }
    pthread_mutex_unlock(&ep->connections_lock);

    if (have_conn) {
        wn_event_t ev; memset(&ev, 0, sizeof(ev));
        ev.event_type = WN_EVENT_DISCONNECTED;
        ev.peer = connid;
        ev.disconnect_reason = WN_ERR_SOCKET;
        push_event(ep, ev, NULL, 0);
        return;
    }

    /* Still mid-handshake: release any pending entry for this peer so
     * retries stop targeting a closed socket. */
    pthread_mutex_lock(&ep->pending_lock);
    pending_t *p = find_pending_by_addr_locked(ep, addr, PENDING_CLIENT_AWAIT_CHALLENGE);
    pending_role_t failed_role = PENDING_CLIENT_AWAIT_CHALLENGE;
    if (!p) {
        p = find_pending_by_addr_locked(ep, addr, PENDING_CLIENT_AWAIT_ACCEPTED);
        failed_role = PENDING_CLIENT_AWAIT_ACCEPTED;
    }
    if (!p) {
        p = find_pending_by_addr_locked(ep, addr, PENDING_SERVER_AWAIT_RESPONSE);
        failed_role = PENDING_SERVER_AWAIT_RESPONSE;
    }
    if (p) {
        connid = p->connection_id;
        bool client_role = (failed_role != PENDING_SERVER_AWAIT_RESPONSE);
        release_pending_locked(p);
        pthread_mutex_unlock(&ep->pending_lock);
        if (client_role) {
            wn_event_t ev; memset(&ev, 0, sizeof(ev));
            ev.event_type = WN_EVENT_CONNECT_FAILED;
            ev.peer = connid;
            ev.disconnect_reason = WN_ERR_SOCKET;
            push_event(ep, ev, NULL, 0);
        }
    } else {
        pthread_mutex_unlock(&ep->pending_lock);
    }
}

/* Send one weft-net packet to `addr`. UDP: datagram on the main socket.
 * WebSocket: binary frame on the upgraded TCP link for that address
 * (no-op if the link is missing or still mid-HTTP-handshake).
 *
 * The frame is queued and sent nonblocking; this never waits on a slow
 * peer. ws_links_lock is held while touching the queue (which keeps a
 * concurrent ws_close_link/ws_drain_dead from freeing the link under us)
 * but no wait happens under it. Callers already hold connections_lock
 * (or pending_lock) when they got here from a connection callback --
 * matching the documented lock order. */
static bool ep_send_wn(wn_endpoint_t *ep, const struct sockaddr_storage *addr, socklen_t addr_len,
                       const uint8_t *pkt, size_t len) {
    if (ep->config.transport == WN_TRANSPORT_WEBSOCKET) {
        bool ok = false;
        pthread_mutex_lock(&ep->ws_links_lock);
        ws_link_t *l = NULL;
        for (ws_link_t *it = ep->ws_links; it; it = it->next) {
            if (addr_equal(&it->addr, addr)) { l = it; break; }
        }
        if (l && l->upgraded && l->sock != WN_INVALID_SOCKET) {
            /* Client endpoints mask (RFC 6455 §5.3); servers do not. */
            uint8_t frame[16 + WN_WS_MAX_MESSAGE];
            size_t n = wn_ws_encode_binary(pkt, len, !ep->is_server, frame, sizeof(frame));
            if (n > 0)
                ok = ws_link_send_locked(l, WN_WS_OPCODE_BINARY, frame, n, now_ms());
        }
        pthread_mutex_unlock(&ep->ws_links_lock);
        return ok;
    }
    if (ep->sock == WN_INVALID_SOCKET) return false;
    return sendto(ep->sock, pkt, len, 0, (const struct sockaddr *)addr, addr_len) >= 0;
}

/* ---- connection.c callback glue ---- */

static void ep_send_wire(void *ctx, wn_peer_id_t peer, const uint8_t *packet, size_t len) {
    (void)peer;
    conn_ctx_t *c = (conn_ctx_t *)ctx;
    ep_send_wn(c->ep, &c->conn->addr, c->conn->addr_len, packet, len);
}

static void ep_send_wire_to(void *ctx, wn_peer_id_t peer, const struct sockaddr_storage *addr,
                            socklen_t addr_len, const uint8_t *packet, size_t len) {
    (void)peer;
    conn_ctx_t *c = (conn_ctx_t *)ctx;
    ep_send_wn(c->ep, addr, addr_len, packet, len);
}

static bool ep_on_data(void *ctx, wn_peer_id_t peer, uint8_t channel, wn_delivery_t delivery,
                        const uint8_t *data, uint32_t len) {
    (void)delivery;
    conn_ctx_t *c = (conn_ctx_t *)ctx;
    wn_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.event_type = WN_EVENT_DATA;
    ev.peer = peer;
    ev.channel = channel;
    /* False means the endpoint's event cap refused the event: on_channel_
     * deliver then keeps the rejector's receive-window charge un-added. */
    return push_event(c->ep, ev, data, len);
}

/* Called while connections_lock is ALREADY held (see file header). Must
 * not attempt to lock it again. */
static void ep_on_disconnected(void *ctx, wn_peer_id_t peer, wn_result_t reason) {
    conn_ctx_t *c = (conn_ctx_t *)ctx;
    bool never_confirmed = c->conn->is_client_side && !c->conn->handshake_confirmed;

    int slot = find_connection_slot_by_ptr_locked(c->ep, c->conn);
    if (slot >= 0) c->ep->connections[slot] = NULL;
    /* WebSocket: the TCP link dies with the weft-net connection.
     * ws_close_link_by_addr only takes ws_links_lock (allowed under
     * connections_lock) and moves the link to the dead list. */
    if (c->ep->config.transport == WN_TRANSPORT_WEBSOCKET)
        ws_close_link_by_addr(c->ep, &c->conn->addr);
    wn_connection_destroy(c->conn);

    wn_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.event_type = never_confirmed ? WN_EVENT_CONNECT_FAILED : WN_EVENT_DISCONNECTED;
    ev.peer = peer;
    ev.disconnect_reason = reason;
    push_event(c->ep, ev, NULL, 0);
}

static void ep_on_connected(void *ctx, wn_peer_id_t peer) {
    conn_ctx_t *c = (conn_ctx_t *)ctx;
    /* Client-side ACCEPTED confirmed: stop retransmitting the RESPONSE.
     * Nesting connections_lock -> pending_lock is the one allowed order
     * (see file header). Server side never fires this (it pushes CONNECTED
     * directly from handle_connect_response). */
    release_pending_by_connid(c->ep, peer, PENDING_CLIENT_AWAIT_ACCEPTED);

    wn_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.event_type = WN_EVENT_CONNECTED;
    ev.peer = peer;
    sockaddr_to_wn_address(&c->conn->addr, c->conn->addr_len, &ev.from_address);
    push_event(c->ep, ev, NULL, 0);
}

/* Same admission test push_event applies, without queueing anything. taken
 * under queue_lock so the answer matches what push_event would decide. */

/* Must match the rule in push_event(), and change both together. */
static bool ep_can_accept(void *ctx, uint32_t len) {
    conn_ctx_t *c = (conn_ctx_t *)ctx;
    wn_endpoint_t *ep = c->ep;
    bool ok = true;
    pthread_mutex_lock(&ep->queue_lock);
    if (ep->event_queue_cap != WN_EVENT_QUEUE_UNLIMITED &&
        ep->event_queue_bytes + (uint64_t)len > (uint64_t)ep->event_queue_cap) {
        ok = false;
    }
    pthread_mutex_unlock(&ep->queue_lock);
    return ok;
}

static wn_conn_callbacks_t make_callbacks(conn_ctx_t *cctx) {
    wn_conn_callbacks_t cb;
    cb.on_data = ep_on_data;
    cb.can_accept = ep_can_accept;
    cb.on_disconnected = ep_on_disconnected;
    cb.send_wire = ep_send_wire;
    cb.send_wire_to = ep_send_wire_to;
    cb.on_connected = ep_on_connected;
    cb.ctx = cctx;
    return cb;
}

/* ---- pending table helpers ---- */

static void release_pending_locked(pending_t *p) {
    if (p->my_keypair) { wn_keypair_free(p->my_keypair); p->my_keypair = NULL; }
    memset(p, 0, sizeof(*p));
}

static pending_t *acquire_pending_slot_locked(wn_endpoint_t *ep, uint64_t now) {
    for (int i = 0; i < WN_MAX_PENDING; i++) {
        if (!ep->pending[i].in_use) return &ep->pending[i];
    }
    /* Table full: evict the oldest entry that has NEVER been progressed
     * (req_refreshed false). A live handshake is refreshed the moment its
     * peer retransmits the REQUEST (existing-entry path in
     * handle_connect_request, at most WN_HANDSHAKE_RETRY_MS in the
     * making), so a never-refreshed entry is almost certainly a one-shot
     * flood packet whose "client" never followed up. Plain created_ms LRU
     * here would instead pick the entry built BEFORE the flood -- a
     * live, retx-armed handshake -- and 200 fake REQUESTs/s turned the
     * whole table over every ~0.6s, starving legit handshakes even with
     * HMAC cookies. If EVERY entry is progressed (all live, or a
     * retx-consistent attacker), deny the new request via NULL rather
     * than steal a slot that may be mid-RESPONSE. */
    int victim = -1;
    for (int i = 0; i < WN_MAX_PENDING; i++) {
        if (ep->pending[i].req_refreshed) continue;
        if (victim < 0 || ep->pending[i].created_ms < ep->pending[victim].created_ms) victim = i;
    }
    if (victim < 0) return NULL;
    release_pending_locked(&ep->pending[victim]);
    (void)now;
    return &ep->pending[victim];
}

static pending_t *find_pending_by_addr_locked(wn_endpoint_t *ep, const struct sockaddr_storage *addr,
                                               pending_role_t role) {
    for (int i = 0; i < WN_MAX_PENDING; i++) {
        if (ep->pending[i].in_use && ep->pending[i].role == role && addr_equal(&ep->pending[i].addr, addr)) {
            return &ep->pending[i];
        }
    }
    return NULL;
}

/* Match a CONNECT_RESPONSE to its pending entry on the full triple the
 * client echoes back (cookie + pubkey + nonce), not address alone. Two
 * in-flight handshakes from the same source address would otherwise
 * collide on addr-only lookup and cross-derive keys. */
static pending_t *find_pending_response_locked(wn_endpoint_t *ep, const struct sockaddr_storage *addr,
                                               const uint8_t cookie[16], const uint8_t pub[32],
                                               const uint8_t nonce[16]) {
    for (int i = 0; i < WN_MAX_PENDING; i++) {
        pending_t *p = &ep->pending[i];
        if (!p->in_use || p->role != PENDING_SERVER_AWAIT_RESPONSE) continue;
        if (!addr_equal(&p->addr, addr)) continue;
        if (!wn_crypto_const_time_eq(cookie, p->cookie, 16)) continue;
        if (memcmp(pub, p->peer_pubkey, 32) != 0) continue;
        if (memcmp(nonce, p->peer_nonce, 16) != 0) continue;
        return p;
    }
    return NULL;
}

static void release_pending_by_connid(wn_endpoint_t *ep, wn_peer_id_t connid, pending_role_t role) {
    pthread_mutex_lock(&ep->pending_lock);
    for (int i = 0; i < WN_MAX_PENDING; i++) {
        pending_t *p = &ep->pending[i];
        if (p->in_use && p->role == role && p->connection_id == connid) {
            release_pending_locked(p);
            break;
        }
    }
    pthread_mutex_unlock(&ep->pending_lock);
}

/* Test-only (declared in tests/test_helpers.h): number of in-use pending
 * handshake slots. Lets regression tests assert a failed connect doesn't
 * leak its entry. Also not ABI: exported only so tests can read endpoint
 * internals. */
int wn_endpoint_pending_used_for_test(wn_endpoint_t *ep) {
    if (!ep) return 0;
    int n = 0;
    pthread_mutex_lock(&ep->pending_lock);
    for (int i = 0; i < WN_MAX_PENDING; i++) if (ep->pending[i].in_use) n++;
    pthread_mutex_unlock(&ep->pending_lock);
    return n;
}

/* Test-only (declared in tests/test_helpers.h): total payload bytes
 * currently queued endpoint-wide (the event-level cap target). Not ABI:
 * exported only so tests can assert the event_queue_max_bytes invariant
 * and that legit traffic still fits. */
size_t wn_endpoint_event_queue_bytes_for_test(wn_endpoint_t *ep) {
    if (!ep) return 0;
    pthread_mutex_lock(&ep->queue_lock);
    size_t n = (size_t)ep->event_queue_bytes;
    pthread_mutex_unlock(&ep->queue_lock);
    return n;
}

/* Test-only (declared in tests/test_helpers.h): number of currently live
 * WebSocket links on either side. Lets regression tests assert the link
 * reap sweep actually closes pre-upgrade links (M2). Not ABI: exported
 * only so tests can read endpoint internals. */
int wn_endpoint_ws_links_used_for_test(wn_endpoint_t *ep) {
    if (!ep) return 0;
    int n = 0;
    pthread_mutex_lock(&ep->ws_links_lock);
    for (ws_link_t *l = ep->ws_links; l; l = l->next) n++;
    pthread_mutex_unlock(&ep->ws_links_lock);
    return n;
}

static void expire_pending(wn_endpoint_t *ep, uint64_t now) {
    /* Collect AWAIT_ACCEPTED timeouts first: those have a live (but never
     * confirmed) client-side connection that must be torn down under
     * connections_lock -- and that lock must not be taken while holding
     * pending_lock (see file-header locking discipline). */
    wn_peer_id_t accepted_timeouts[WN_MAX_PENDING];
    int n_accepted = 0;

    pthread_mutex_lock(&ep->pending_lock);
    for (int i = 0; i < WN_MAX_PENDING; i++) {
        if (ep->pending[i].in_use && (now - ep->pending[i].created_ms) > WN_PENDING_TIMEOUT_MS) {
            pending_role_t role = ep->pending[i].role;
            uint64_t connid = ep->pending[i].connection_id;
            struct sockaddr_storage paddr = ep->pending[i].addr;
            release_pending_locked(&ep->pending[i]);
            if (role == PENDING_CLIENT_AWAIT_CHALLENGE) {
                wn_event_t ev; memset(&ev, 0, sizeof(ev));
                ev.event_type = WN_EVENT_CONNECT_FAILED;
                ev.peer = connid;
                ev.disconnect_reason = WN_ERR_TIMEOUT;
                push_event(ep, ev, NULL, 0);
                /* WebSocket: abandon the dial-out link too. */
                if (ep->config.transport == WN_TRANSPORT_WEBSOCKET)
                    ws_close_link_by_addr(ep, &paddr);
            } else if (role == PENDING_CLIENT_AWAIT_ACCEPTED && n_accepted < WN_MAX_PENDING) {
                accepted_timeouts[n_accepted++] = connid;
                if (ep->config.transport == WN_TRANSPORT_WEBSOCKET)
                    ws_close_link_by_addr(ep, &paddr);
            }
        }
    }
    pthread_mutex_unlock(&ep->pending_lock);

    if (n_accepted > 0) {
        pthread_mutex_lock(&ep->connections_lock);
        for (int j = 0; j < n_accepted; j++) {
            wn_connection_t *conn = find_connection_locked(ep, accepted_timeouts[j]);
            if (!conn || !conn->is_client_side || conn->handshake_confirmed) continue;
            int slot = find_connection_slot_by_ptr_locked(ep, conn);
            if (slot >= 0) ep->connections[slot] = NULL;
            wn_connection_destroy(conn);
            wn_event_t ev; memset(&ev, 0, sizeof(ev));
            ev.event_type = WN_EVENT_CONNECT_FAILED;
            ev.peer = accepted_timeouts[j];
            ev.disconnect_reason = WN_ERR_TIMEOUT;
            push_event(ep, ev, NULL, 0);
        }
        pthread_mutex_unlock(&ep->connections_lock);
    }
}

/* Retransmit any pending cleartext handshake datagram that is due. Runs on
 * the IO thread each poll cycle; entries stop retrying when released (or
 * when expire_pending reclaims them at WN_PENDING_TIMEOUT_MS). */
static void retry_pending_handshakes(wn_endpoint_t *ep, uint64_t now) {
    /* Copy due packets out under pending_lock, then send after release:
     * ep_send_wn on the WebSocket path can block up to ~1s on a stalled
     * TCP write, and holding pending_lock that long would freeze the
     * whole handshake table. */
    /* pkt is sized WN_CONNECT_MAX_PACKET_SIZE, not a specific handshake
     * packet's size: a server entry retains a CONNECT_CHALLENGE, and a
     * RESPONSE-sized buffer overflowed by 4 bytes here -- on the I/O
     * thread's stack -- on every retransmitted server handshake. */
    struct { struct sockaddr_storage addr; socklen_t addr_len;
             uint8_t pkt[WN_CONNECT_MAX_PACKET_SIZE];
             uint16_t len; } due[WN_MAX_PENDING];
    int n_due = 0;

    pthread_mutex_lock(&ep->pending_lock);
    for (int i = 0; i < WN_MAX_PENDING; i++) {
        pending_t *p = &ep->pending[i];
        if (!p->in_use || p->retry_packet_len == 0) continue;
        if (now - p->last_retry_ms < WN_HANDSHAKE_RETRY_MS) continue;
        if (n_due >= WN_MAX_PENDING) break;
        due[n_due].addr = p->addr;
        due[n_due].addr_len = p->addr_len;
        memcpy(due[n_due].pkt, p->retry_packet, p->retry_packet_len);
        due[n_due].len = p->retry_packet_len;
        p->last_retry_ms = now; /* mark sent while we still hold the lock */
        n_due++;
    }
    pthread_mutex_unlock(&ep->pending_lock);

    for (int i = 0; i < n_due; i++)
        ep_send_wn(ep, &due[i].addr, due[i].addr_len, due[i].pkt, due[i].len);
}

static bool rate_limit_check(wn_endpoint_t *ep, uint64_t now) {
    /* Simple fixed-window counter -- bounds how much handshake-processing
     * CPU an attacker can force us to spend per second. Not as smooth as
     * a token bucket, but a great deal simpler and sufficient to blunt a
     * flood without adding real complexity. */
    if (now - ep->rate_window_start_ms > WN_RATE_LIMIT_WINDOW_MS) {
        ep->rate_window_start_ms = now;
        ep->rate_count = 0;
    }
    ep->rate_count++;
    return ep->rate_count <= WN_RATE_LIMIT_MAX_PER_WINDOW;
}

/* Separate fixed-window counter for discovery responses. Shares neither
 * bucket nor budget with the handshake limiter so a discovery flood cannot
 * also starve legitimate CONNECT_REQUESTs (and vice versa). Caller holds
 * discovery_lock (the window is mutated from the IO thread while probes
 * can run on a user thread). */
static bool rate_limit_discovery_locked(wn_endpoint_t *ep, uint64_t now) {
    if (now - ep->discovery_rate_window_start_ms > WN_RATE_LIMIT_WINDOW_MS) {
        ep->discovery_rate_window_start_ms = now;
        ep->discovery_rate_count = 0;
    }
    ep->discovery_rate_count++;
    return ep->discovery_rate_count <= WN_RATE_LIMIT_MAX_PER_WINDOW;
}

static wn_result_t deny_reason_to_result(uint8_t reason) {
    switch (reason) {
        case WN_DENY_SERVER_FULL: return WN_ERR_SERVER_FULL;
        case WN_DENY_PROTOCOL_MISMATCH: return WN_ERR_PROTOCOL_MISMATCH;
        default: return WN_ERR_DENIED;
    }
}

static void send_denied(wn_endpoint_t *ep, const struct sockaddr_storage *addr, socklen_t addr_len, uint8_t reason) {
    uint8_t out[WN_CONNECT_DENIED_SIZE];
    out[0] = WN_PKT_CONNECT_DENIED;
    out[1] = reason;
    ep_send_wn(ep, addr, addr_len, out, sizeof(out));
}

/* ---- HKDF-derived session key/salt bundle ---- */

typedef struct {
    uint8_t c2s_key[32], s2c_key[32];
    uint8_t c2s_salt[12], s2c_salt[12];
} session_keys_t;

/* Derives the four per-session secrets. The HKDF info input carries the
 * handshake transcript: the CONNECT_REQUEST and CONNECT_CHALLENGE exactly as
 * the client sent them and the server answered them. Those packets are
 * cleartext and carry the protocol version, requested channel count, both
 * capability sets, both public keys and both nonces, so binding the keys to
 * their bytes means any edit made in flight leaves the two peers with
 * different keys and the handshake fails at the first encrypted packet.
 * Without this an on-path attacker could, for example, strip capability bits
 * from the CHALLENGE and silently downgrade the connection.
 *
 * Both packets have fixed sizes, so the concatenation is unambiguous. */
static bool derive_session_keys(const uint8_t shared[32], const uint8_t client_nonce[16],
                                 const uint8_t server_nonce[16],
                                 const uint8_t request[WN_CONNECT_REQUEST_SIZE],
                                 const uint8_t challenge[WN_CONNECT_CHALLENGE_SIZE],
                                 session_keys_t *out) {
    static const struct { const char *label; size_t len; } labels[4] = {
        { "weft-net v1 c2s key",  19 },
        { "weft-net v1 s2c key",  19 },
        { "weft-net v1 c2s salt", 20 },
        { "weft-net v1 s2c salt", 20 },
    };
    uint8_t *outs[4] = { out->c2s_key, out->s2c_key, out->c2s_salt, out->s2c_salt };
    size_t out_lens[4] = { 32, 32, 12, 12 };

    uint8_t salt[32];
    memcpy(salt, client_nonce, 16);
    memcpy(salt + 16, server_nonce, 16);

    uint8_t info[20 + WN_CONNECT_REQUEST_SIZE + WN_CONNECT_CHALLENGE_SIZE];
    bool ok = true;
    for (int i = 0; i < 4; i++) {
        size_t n = 0;
        memcpy(info + n, labels[i].label, labels[i].len); n += labels[i].len;
        memcpy(info + n, request, WN_CONNECT_REQUEST_SIZE); n += WN_CONNECT_REQUEST_SIZE;
        memcpy(info + n, challenge, WN_CONNECT_CHALLENGE_SIZE); n += WN_CONNECT_CHALLENGE_SIZE;
        ok &= wn_crypto_hkdf_sha256(shared, 32, salt, 32, info, n, outs[i], out_lens[i]);
    }
    return ok;
}

/* ---- handshake: server side ---- */

static void handle_connect_request(wn_endpoint_t *ep, const uint8_t *buf, size_t len,
                                    const struct sockaddr_storage *from, socklen_t from_len, uint64_t now) {
    /* v1 clients send a 64-byte REQUEST without capabilities and with
     * version==1; parse the stable prefix first so they get an explicit
     * PROTOCOL_MISMATCH deny instead of a silent drop. */
    if (len < WN_CONNECT_REQUEST_SIZE - 4) return;
    size_t off = 1;
    uint32_t magic = wn_get_u32(buf + off); off += 4;
    uint16_t version = wn_get_u16(buf + off); off += 2;
    if (magic != WN_MAGIC || version != WN_PROTOCOL_VERSION) {
        send_denied(ep, from, from_len, WN_DENY_PROTOCOL_MISMATCH);
        return;
    }
    if (len < WN_CONNECT_REQUEST_SIZE) return; /* truncated v2 */
    uint8_t req_channels = buf[off]; off += 1;
    uint64_t client_connid = wn_get_u64(buf + off); off += 8;
    uint8_t client_pub[32]; memcpy(client_pub, buf + off, 32); off += 32;
    uint8_t client_nonce[16]; memcpy(client_nonce, buf + off, 16); off += 16;
    uint32_t client_caps = wn_get_u32(buf + off); off += 4;

    /* The connection id doubles as the peer handle the application sees, and
     * 0 is WN_INVALID_PEER. Drop silently: nothing to reflect or allocate. */
    if (client_connid == 0) return;

    /* A retransmitted REQUEST for a handshake that was already admitted needs
     * no new state, so it must not draw on the shared handshake budget: an
     * attacker spending that budget would otherwise also cancel the retries of
     * every client mid-handshake. Each pending entry is rate limited on its
     * own instead. */
    pthread_mutex_lock(&ep->pending_lock);
    pending_t *retrans = find_pending_by_addr_locked(ep, from, PENDING_SERVER_AWAIT_RESPONSE);
    if (retrans && retrans->connection_id == client_connid &&
        memcmp(client_pub, retrans->peer_pubkey, 32) == 0 &&
        memcmp(client_nonce, retrans->peer_nonce, 16) == 0 &&
        retrans->retry_packet_len > 0) {
        /* A retry proves a live client even when we do not answer it: it is
         * what protects this entry from flood eviction (see
         * acquire_pending_slot_locked). */
        retrans->req_refreshed = true;
        if (now - retrans->last_retry_ms < WN_HANDSHAKE_MIN_RESEND_MS) {
            pthread_mutex_unlock(&ep->pending_lock);
            return;
        }
        uint8_t copy[WN_CONNECT_CHALLENGE_SIZE];
        memcpy(copy, retrans->retry_packet, retrans->retry_packet_len);
        uint16_t clen = retrans->retry_packet_len;
        struct sockaddr_storage faddr = *from;
        socklen_t flen = from_len;
        retrans->last_retry_ms = now;
        retrans->req_refreshed = true;
        pthread_mutex_unlock(&ep->pending_lock);
        ep_send_wn(ep, &faddr, flen, copy, clen);
        return;
    }
    pthread_mutex_unlock(&ep->pending_lock);

    if (!rate_limit_check(ep, now)) return; /* silently drop under flood, don't amplify */

    pthread_mutex_lock(&ep->connections_lock);
    uint32_t active = count_active_connections_locked(ep);
    pthread_mutex_unlock(&ep->connections_lock);
    uint32_t max_conn = ep->config.max_connections ? ep->config.max_connections : 64;
    if (active >= max_conn) {
        send_denied(ep, from, from_len, WN_DENY_SERVER_FULL);
        return;
    }

    /* Negotiate the channel count down to what THIS server was configured
     * to serve: a client can ask for up to WN_MAX_CHANNELS (32), and
     * honoring it would multiply this connection's per-channel buffers
     * (channels x lanes x reassembly slots) at attacker-controlled cost,
     * unrelated to the server's own configured limit. Clamping to
     * max(client request, server config) mirrors how the handshake
     * negotiates capability bits (AND of both) and max_connections
     * (server-truth): the peer's request never raises server-side limits.
     * The client still allocates its own requested count for its side;
     * DATA on a channel the server did not negotiate is dropped by the
     * receiver's channel-bounds check. */
    uint8_t channel_count = req_channels;
    if (channel_count == 0 || channel_count > WN_MAX_CHANNELS ||
        channel_count > ep->config.channel_count) {
        channel_count = ep->config.channel_count;
    }

    /* Generate the ephemeral keypair before taking pending_lock. Key
     * generation costs tens of microseconds, and the I/O thread, the retry
     * timer and the RESPONSE handler all contend for this lock, so doing it
     * inside the critical section would stall them for every admitted REQUEST.
     * The price is one wasted keygen when the checks below find the request
     * is a duplicate or the table is full, which the handshake rate limiter
     * already bounds. */
    wn_keypair_t *new_keypair = wn_keypair_generate();
    if (!new_keypair) return;

    pthread_mutex_lock(&ep->pending_lock);
    /* A retransmitted REQUEST for a handshake still in flight: refresh the
     * CHALLENGE retry timer instead of allocating a second pending entry
     * (which would collide on address-only lookups below). */
    pending_t *existing = find_pending_by_addr_locked(ep, from, PENDING_SERVER_AWAIT_RESPONSE);
    if (existing && existing->connection_id == client_connid &&
        memcmp(client_pub, existing->peer_pubkey, 32) == 0 &&
        memcmp(client_nonce, existing->peer_nonce, 16) == 0 &&
        existing->retry_packet_len > 0) {
        uint8_t copy[WN_CONNECT_CHALLENGE_SIZE];
        memcpy(copy, existing->retry_packet, existing->retry_packet_len);
        uint16_t clen = existing->retry_packet_len;
        struct sockaddr_storage faddr = *from;
        socklen_t flen = from_len;
        existing->last_retry_ms = now;
        existing->req_refreshed = true;
        pthread_mutex_unlock(&ep->pending_lock);
        wn_keypair_free(new_keypair);
        ep_send_wn(ep, &faddr, flen, copy, clen);
        return;
    }

    pending_t *p = acquire_pending_slot_locked(ep, now);
    if (!p) {
        /* Table full of too-young entries (eviction refused, see
         * acquire_pending_slot_locked). Deny explicitly rather than
         * silently dropping: clients learn the truth immediately, and the
         * rate limiter above bounds the reply volume. */
        pthread_mutex_unlock(&ep->pending_lock);
        wn_keypair_free(new_keypair);
        send_denied(ep, from, from_len, WN_DENY_SERVER_FULL);
        return;
    }
    p->my_keypair = new_keypair;
    p->in_use = true;
    p->role = PENDING_SERVER_AWAIT_RESPONSE;
    memcpy(&p->addr, from, sizeof(*from));
    p->addr_len = from_len;
    wn_crypto_random(p->my_nonce, 16);
    memcpy(p->peer_pubkey, client_pub, 32);
    memcpy(p->peer_nonce, client_nonce, 16);
    p->connection_id = client_connid;
    p->channel_count = channel_count;
    p->peer_caps = client_caps;
    p->created_ms = now;
    memcpy(p->request_packet, buf, WN_CONNECT_REQUEST_SIZE); /* len >= REQUEST_SIZE checked above */

    uint8_t addr_bytes[19];
    size_t addr_bytes_len = normalize_addr_bytes(from, addr_bytes);
    uint8_t cookie_input[19 + 32 + 16 + 16];
    size_t ci = 0;
    memcpy(cookie_input + ci, addr_bytes, addr_bytes_len); ci += addr_bytes_len;
    memcpy(cookie_input + ci, client_pub, 32); ci += 32;
    memcpy(cookie_input + ci, client_nonce, 16); ci += 16;
    memcpy(cookie_input + ci, p->my_nonce, 16); ci += 16;
    if (!wn_crypto_hmac_sha256(ep->server_secret, 32, cookie_input, ci, p->cookie, 16)) {
        release_pending_locked(p);
        pthread_mutex_unlock(&ep->pending_lock);
        return;
    }

    uint8_t server_pub[32];
    if (!wn_keypair_public(p->my_keypair, server_pub)) {
        release_pending_locked(p);
        pthread_mutex_unlock(&ep->pending_lock);
        return;
    }

    /* Build and retain the CHALLENGE under pending_lock so a concurrent
     * retransmitted REQUEST can find it already armed for retry. */
    uint8_t *out = p->retry_packet;
    size_t o = 0;
    out[o++] = WN_PKT_CONNECT_CHALLENGE;
    memcpy(out + o, server_pub, 32); o += 32;
    memcpy(out + o, p->my_nonce, 16); o += 16;
    memcpy(out + o, p->cookie, 16); o += 16;
    wn_put_u32(out + o, ep->config.capabilities); o += 4;
    p->retry_packet_len = (uint16_t)o;
    p->last_retry_ms = now;
    uint8_t copy[WN_CONNECT_CHALLENGE_SIZE];
    memcpy(copy, out, o);
    struct sockaddr_storage faddr = *from;
    socklen_t flen = from_len;
    pthread_mutex_unlock(&ep->pending_lock);
    ep_send_wn(ep, &faddr, flen, copy, o);
}

static void handle_connect_response(wn_endpoint_t *ep, const uint8_t *buf, size_t len,
                                     const struct sockaddr_storage *from, socklen_t from_len, uint64_t now) {
    (void)from_len; /* the pending entry's own stored addr_len is used instead, see below */
    if (len < WN_CONNECT_RESPONSE_SIZE) return;
    /* No draw on the shared handshake budget here. The expensive part
     * (X25519 + HKDF) only runs for a RESPONSE that echoes a genuine cookie
     * for a pending entry, and that entry is consumed by the first success, so
     * the work is already bounded by the REQUESTs the limiter admitted. A bad
     * RESPONSE costs one table scan and a constant-time compare. Charging the
     * budget up front let anyone spending it also cancel every handshake that
     * was already in progress. */
    size_t off = 1;
    uint8_t cookie[16]; memcpy(cookie, buf + off, 16); off += 16;
    uint8_t client_pub[32]; memcpy(client_pub, buf + off, 32); off += 32;
    uint8_t client_nonce[16]; memcpy(client_nonce, buf + off, 16); off += 16;

    pthread_mutex_lock(&ep->pending_lock);
    pending_t *p = find_pending_response_locked(ep, from, cookie, client_pub, client_nonce);
    if (!p) {
        pthread_mutex_unlock(&ep->pending_lock);
        return; /* invalid/spoofed/stale response, drop silently */
    }

    uint8_t shared[32];
    bool ok = wn_crypto_x25519(p->my_keypair, p->peer_pubkey, shared);
    session_keys_t keys;
    if (ok) ok = p->retry_packet_len == WN_CONNECT_CHALLENGE_SIZE;
    if (ok) ok = derive_session_keys(shared, p->peer_nonce /*client nonce*/, p->my_nonce /*server nonce*/,
                                     p->request_packet, p->retry_packet /*our CHALLENGE*/, &keys);
    wn_crypto_wipe(shared, sizeof(shared));
    if (!ok) { release_pending_locked(p); pthread_mutex_unlock(&ep->pending_lock); return; }

    uint64_t connid = p->connection_id;
    uint8_t channel_count = p->channel_count;
    uint32_t negotiated_caps = p->peer_caps & ep->config.capabilities;
    struct sockaddr_storage paddr = p->addr;
    socklen_t paddr_len = p->addr_len;
    release_pending_locked(p);
    pthread_mutex_unlock(&ep->pending_lock);

    pthread_mutex_lock(&ep->connections_lock);
    if (find_connection_locked(ep, connid)) {
        pthread_mutex_unlock(&ep->connections_lock); /* astronomically-unlikely id collision: reject */
        wn_crypto_wipe(&keys, sizeof(keys));
        return;
    }
    wn_connection_t *conn = wn_connection_create(connid, &paddr, paddr_len, false, channel_count,
                                                  keys.s2c_key, keys.c2s_key, keys.s2c_salt, keys.c2s_salt,
                                                  ep->config.connection_timeout_ms, ep->config.keepalive_interval_ms,
                                                  now);
    wn_crypto_wipe(&keys, sizeof(keys));
    if (!conn) { pthread_mutex_unlock(&ep->connections_lock); return; }
    conn->capabilities = negotiated_caps;
    conn->rate_bps = ep->config.max_send_bytes_per_sec;
    conn->rate_tokens = conn->rate_bps ? (double)conn->rate_bps : 0.0;
    conn->rate_last_refill_ms = now;
    if (ep->config.recv_window_bytes) {
        uint32_t rw = ep->config.recv_window_bytes;
        if (rw > WN_RECV_WINDOW_MAX) rw = WN_RECV_WINDOW_MAX;
        conn->recv_window_size = rw;
    }
    int slot = find_free_connection_slot_locked(ep);
    if (slot < 0) {
        /* Table filled past max_connections between the REQUEST-time check
         * and now (or max_connections was raised above the hard internal
         * cap). Fail closed with an explicit deny so the client doesn't
         * hang until its pending timeout. */
        wn_connection_destroy(conn);
        send_denied(ep, &paddr, paddr_len, WN_DENY_SERVER_FULL);
        pthread_mutex_unlock(&ep->connections_lock);
        return;
    }
    ep->connections[slot] = conn;

    conn_ctx_t cctx = { ep, conn };
    wn_conn_callbacks_t cb = make_callbacks(&cctx);
    wn_connection_send_handshake_complete(conn, now, /*is_retry*/ false, &cb);

    wn_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.event_type = WN_EVENT_CONNECTED;
    ev.peer = connid;
    sockaddr_to_wn_address(&paddr, paddr_len, &ev.from_address);
    push_event(ep, ev, NULL, 0);

    pthread_mutex_unlock(&ep->connections_lock);
}

/* ---- handshake: client side ---- */

static void handle_connect_challenge(wn_endpoint_t *ep, const uint8_t *buf, size_t len,
                                      const struct sockaddr_storage *from, socklen_t from_len, uint64_t now) {
    if (len < WN_CONNECT_CHALLENGE_SIZE) return;
    /* Rate-limit before the pending lookup: the X25519 below consumes the
     * server_pub straight off the wire, so an attacker-controlled packet
     * must not be able to force unbounded key agreement per second. */
    if (!rate_limit_check(ep, now)) return;
    size_t off = 1;
    uint8_t server_pub[32]; memcpy(server_pub, buf + off, 32); off += 32;
    uint8_t server_nonce[16]; memcpy(server_nonce, buf + off, 16); off += 16;
    uint8_t cookie[16]; memcpy(cookie, buf + off, 16); off += 16;
    uint32_t server_caps = wn_get_u32(buf + off); off += 4;

    pthread_mutex_lock(&ep->pending_lock);
    pending_t *p = find_pending_by_addr_locked(ep, from, PENDING_CLIENT_AWAIT_CHALLENGE);
    if (!p) { pthread_mutex_unlock(&ep->pending_lock); return; /* not expecting this, or already handled */ }

    uint8_t shared[32];
    bool ok = wn_crypto_x25519(p->my_keypair, server_pub, shared);
    session_keys_t keys;
    /* retry_packet still holds our REQUEST here: it is replaced by the RESPONSE below. */
    if (ok) ok = p->retry_packet_len == WN_CONNECT_REQUEST_SIZE;
    if (ok) ok = derive_session_keys(shared, p->my_nonce /*client nonce*/, server_nonce,
                                     p->retry_packet /*our REQUEST*/, buf /*their CHALLENGE*/, &keys);
    wn_crypto_wipe(shared, sizeof(shared));
    if (!ok) { release_pending_locked(p); pthread_mutex_unlock(&ep->pending_lock); return; }

    uint64_t connid = p->connection_id;
    uint8_t channel_count = p->channel_count;
    uint32_t negotiated_caps = ep->config.capabilities & server_caps;
    uint8_t client_pub[32]; wn_keypair_public(p->my_keypair, client_pub);

    /* Keep the pending entry as AWAIT_ACCEPTED with the RESPONSE armed for
     * retry: a lost RESPONSE would otherwise stall until the 5s timeout.
     * Released by ep_on_connected when ACCEPTED decrypts, by DENIED, or by
     * expire_pending. The keypair is only needed through RESPONSE. */
    uint8_t out[WN_CONNECT_RESPONSE_SIZE];
    size_t o = 0;
    out[o++] = WN_PKT_CONNECT_RESPONSE;
    memcpy(out + o, cookie, 16); o += 16;
    memcpy(out + o, client_pub, 32); o += 32;
    memcpy(out + o, p->my_nonce, 16); o += 16;
    memcpy(p->retry_packet, out, o);
    p->retry_packet_len = (uint16_t)o;
    p->last_retry_ms = now;
    p->role = PENDING_CLIENT_AWAIT_ACCEPTED;
    if (p->my_keypair) { wn_keypair_free(p->my_keypair); p->my_keypair = NULL; }
    pthread_mutex_unlock(&ep->pending_lock);

    pthread_mutex_lock(&ep->connections_lock);
    if (!find_connection_locked(ep, connid)) {
        wn_connection_t *conn = wn_connection_create(connid, from, from_len, true, channel_count,
                                                       keys.c2s_key, keys.s2c_key, keys.c2s_salt, keys.s2c_salt,
                                                       ep->config.connection_timeout_ms,
                                                       ep->config.keepalive_interval_ms, now);
        if (conn) {
            conn->capabilities = negotiated_caps;
            conn->rate_bps = ep->config.max_send_bytes_per_sec;
            conn->rate_tokens = conn->rate_bps ? (double)conn->rate_bps : 0.0;
            conn->rate_last_refill_ms = now;
            if (ep->config.recv_window_bytes) {
                uint32_t rw = ep->config.recv_window_bytes;
                if (rw > WN_RECV_WINDOW_MAX) rw = WN_RECV_WINDOW_MAX;
                conn->recv_window_size = rw;
            }
            int slot = find_free_connection_slot_locked(ep);
            if (slot >= 0) ep->connections[slot] = conn; else wn_connection_destroy(conn);
        }
    }
    pthread_mutex_unlock(&ep->connections_lock);
    wn_crypto_wipe(&keys, sizeof(keys));

    ep_send_wn(ep, from, from_len, out, o);
}

static void handle_connect_denied(wn_endpoint_t *ep, const uint8_t *buf, size_t len,
                                   const struct sockaddr_storage *from) {
    if (len < WN_CONNECT_DENIED_SIZE) return;
    uint8_t reason = buf[1];

    wn_peer_id_t connid = WN_INVALID_PEER;
    bool was_accepted = false;

    pthread_mutex_lock(&ep->pending_lock);
    pending_t *p = find_pending_by_addr_locked(ep, from, PENDING_CLIENT_AWAIT_CHALLENGE);
    if (!p) {
        p = find_pending_by_addr_locked(ep, from, PENDING_CLIENT_AWAIT_ACCEPTED);
        if (p) was_accepted = true;
    }
    if (!p) {
        /* No handshake in flight from this address: a spoofed/stale
         * DENIED. Surface nothing rather than a CONNECT_FAILED(peer=0). */
        pthread_mutex_unlock(&ep->pending_lock);
        return;
    }
    connid = p->connection_id;
    release_pending_locked(p);
    pthread_mutex_unlock(&ep->pending_lock);

    /* DENIED can arrive after the client already created a connection
     * (server's table filled between CHALLENGE and RESPONSE). Tear that
     * half-open connection down so CONNECT_FAILED isn't followed later by
     * a spurious DISCONNECT. */
    if (was_accepted && connid != WN_INVALID_PEER) {
        pthread_mutex_lock(&ep->connections_lock);
        wn_connection_t *conn = find_connection_locked(ep, connid);
        if (conn && conn->is_client_side && !conn->handshake_confirmed) {
            int slot = find_connection_slot_by_ptr_locked(ep, conn);
            if (slot >= 0) ep->connections[slot] = NULL;
            wn_connection_destroy(conn);
        }
        pthread_mutex_unlock(&ep->connections_lock);
    }

    wn_event_t ev; memset(&ev, 0, sizeof(ev));
    ev.event_type = WN_EVENT_CONNECT_FAILED;
    ev.peer = connid;
    ev.disconnect_reason = deny_reason_to_result(reason);
    push_event(ep, ev, NULL, 0);
}

/* ---- discovery ---- */

static void process_discovery_packet(wn_endpoint_t *ep, const uint8_t *buf, size_t len,
                                      const struct sockaddr_storage *from, socklen_t from_len) {
    if (len < 1) return;
    uint8_t type = buf[0];
    if (type == WN_PKT_DISCOVERY_REQUEST && ep->is_server) {
        if (ep->config.transport == WN_TRANSPORT_WEBSOCKET) return; /* discovery is UDP/LAN only */
        /* Reflection bound: the datagram's source address is unauthenticated
         * and can be spoofed, so only answer probes at least as large as the
         * largest reply. The reply can then never be bigger than the probe,
         * which means this server cannot be used to multiply traffic aimed at
         * a victim. Checked before the rate limiter so undersized junk does
         * not spend the discovery budget either. */
        _Static_assert(WN_DISCOVERY_REQUEST_PADDED_SIZE >= WN_DISCOVERY_RESPONSE_MIN_SIZE + WN_SERVER_NAME_MAX - 1,
                       "a padded probe must be at least as large as the biggest discovery reply");
        if (len < WN_DISCOVERY_REQUEST_PADDED_SIZE) return;
        uint32_t magic = wn_get_u32(buf + 1);
        if (magic != WN_MAGIC) return;
        uint32_t nonce = wn_get_u32(buf + 5);
        /* Own budget so a discovery flood can't starve the handshake
         * rate limiter (and vice versa). */
        pthread_mutex_lock(&ep->discovery_lock);
        bool allow = rate_limit_discovery_locked(ep, now_ms());
        pthread_mutex_unlock(&ep->discovery_lock);
        if (!allow) return;

        pthread_mutex_lock(&ep->connections_lock);
        uint32_t player_count = count_active_connections_locked(ep);
        pthread_mutex_unlock(&ep->connections_lock);

        const char *name = ep->config.server_name ? ep->config.server_name : "";
        size_t name_len = strlen(name);
        if (name_len > WN_SERVER_NAME_MAX - 1) name_len = WN_SERVER_NAME_MAX - 1;

        uint8_t out[WN_DISCOVERY_RESPONSE_MIN_SIZE + WN_SERVER_NAME_MAX];
        size_t o = 0;
        out[o++] = WN_PKT_DISCOVERY_RESPONSE;
        wn_put_u32(out + o, nonce); o += 4;
        struct sockaddr_storage local_addr; socklen_t local_len = sizeof(local_addr);
        uint16_t server_port = 0;
        if (getsockname(ep->sock, (struct sockaddr *)&local_addr, &local_len) == 0) {
            wn_address_t a; sockaddr_to_wn_address(&local_addr, local_len, &a);
            server_port = a.port;
        }
        wn_put_u16(out + o, server_port); o += 2;
        wn_put_u32(out + o, player_count); o += 4;
        wn_put_u32(out + o, ep->config.max_connections ? ep->config.max_connections : 64); o += 4;
        out[o++] = (uint8_t)name_len;
        memcpy(out + o, name, name_len); o += name_len;

        /* Reply from the MAIN (game) socket so the datagram's source port
         * is the advertised game port -- a prober that trusts the socket
         * source (and only the source) to locate the server can then
         * connect to it directly. Fall back to the discovery socket only
         * if the main socket can't reach this address (e.g. an IPv6-only
         * main socket replying to an IPv4 prober). */
        if (sendto(ep->sock, out, o, 0, (const struct sockaddr *)from, from_len) < 0) {
            pthread_mutex_lock(&ep->discovery_lock);
            wn_socket_t dsock = ep->discovery_sock;
            pthread_mutex_unlock(&ep->discovery_lock);
            if (dsock != WN_INVALID_SOCKET) {
                sendto(dsock, out, o, 0, (const struct sockaddr *)from, from_len);
            }
        }
    } else if (type == WN_PKT_DISCOVERY_RESPONSE && !ep->is_server) {
        if (ep->config.transport == WN_TRANSPORT_WEBSOCKET) return;
        if (len < WN_DISCOVERY_RESPONSE_MIN_SIZE) return;
        size_t off = 1;
        uint32_t nonce = wn_get_u32(buf + off); off += 4;
        /* Only the most recent probe's nonce is accepted: a delayed or
         * spoofed reply from an earlier probe (or a forged one, which
         * would also have to race the random nonce) is dropped rather
         * than surfaced as a live discovery result. */
        pthread_mutex_lock(&ep->discovery_lock);
        bool expected = nonce == ep->discovery_expected_nonce;
        pthread_mutex_unlock(&ep->discovery_lock);
        if (!expected) return;
        /* Body's server_port is parsed for layout compatibility but NOT
         * used for from_address: an attacker can put anything there.
         * The socket source is the only trustworthy origin -- and with
         * servers replying from the game socket, it IS the game port. */
        off += 2; /* skip server_port */
        uint32_t player_count = wn_get_u32(buf + off); off += 4;
        uint32_t max_players = wn_get_u32(buf + off); off += 4;
        uint8_t name_len = buf[off++];
        if (off + name_len > len) return;

        wn_event_t ev; memset(&ev, 0, sizeof(ev));
        ev.event_type = WN_EVENT_DISCOVERY_REPLY;
        sockaddr_to_wn_address(from, from_len, &ev.from_address);
        ev.server_player_count = player_count;
        ev.server_max_players = max_players;
        size_t copy_len = name_len < WN_SERVER_NAME_MAX - 1 ? name_len : WN_SERVER_NAME_MAX - 1;
        memcpy(ev.server_name, buf + off, copy_len);
        ev.server_name[copy_len] = '\0';
        push_event(ep, ev, NULL, 0);
    }
}

/* ---- main packet dispatch ---- */

static void process_main_packet(wn_endpoint_t *ep, const uint8_t *buf, size_t len,
                                 const struct sockaddr_storage *from, socklen_t from_len, uint64_t now,
                                 bool udp) {
    if (len < 1) return;
    uint8_t type = buf[0];
    switch (type) {
        case WN_PKT_CONNECT_REQUEST:
            if (ep->is_server) handle_connect_request(ep, buf, len, from, from_len, now);
            break;
        case WN_PKT_CONNECT_CHALLENGE:
            if (!ep->is_server) handle_connect_challenge(ep, buf, len, from, from_len, now);
            break;
        case WN_PKT_CONNECT_RESPONSE:
            if (ep->is_server) handle_connect_response(ep, buf, len, from, from_len, now);
            break;
        case WN_PKT_CONNECT_DENIED:
            if (!ep->is_server) handle_connect_denied(ep, buf, len, from);
            break;
        case WN_PKT_DATA:
        case WN_PKT_ACK:
        case WN_PKT_KEEPALIVE:
        case WN_PKT_DISCONNECT:
        case WN_PKT_PATH_CHALLENGE:
        case WN_PKT_PATH_RESPONSE:
        case WN_PKT_CONNECT_ACCEPTED: {
            if (len < 1 + 8) return;
            uint64_t connid = wn_get_u64(buf + 1);
            pthread_mutex_lock(&ep->connections_lock);
            wn_connection_t *conn = find_connection_locked(ep, connid);
            if (conn) {
                conn_ctx_t cctx = { ep, conn };
                wn_conn_callbacks_t cb = make_callbacks(&cctx);
                /* Only UDP datagrams carry a source address that migration can use. */
                wn_connection_on_packet_from(conn, type, buf + 1, len - 1, now, &cb,
                                             udp ? from : NULL, from_len);
            }
            pthread_mutex_unlock(&ep->connections_lock);
            break;
        }
        default:
            break; /* unknown type: ignore */
    }
}

static void tick_all_connections(wn_endpoint_t *ep, uint64_t now) {
    pthread_mutex_lock(&ep->connections_lock);
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) {
        wn_connection_t *conn = ep->connections[i];
        if (!conn) continue;
        conn_ctx_t cctx = { ep, conn };
        wn_conn_callbacks_t cb = make_callbacks(&cctx);
        wn_connection_tick(conn, now, &cb);
        /* Note: if wn_connection_tick disconnected this connection, its
         * on_disconnected callback already nulled ep->connections[i] and
         * freed conn -- we must not touch `conn` again after this call. */
    }
    pthread_mutex_unlock(&ep->connections_lock);
}

/* Standalone-ack pass after a recv drain: every packet just processed may
 * have set ack_dirty on a lane with no reverse traffic to piggyback on.
 * Without this, a one-way sender would only ever learn of delivery via
 * its own retransmissions (or the 1s keepalive cadence at best). */
static void flush_all_acks(wn_endpoint_t *ep, uint64_t now) {
    pthread_mutex_lock(&ep->connections_lock);
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) {
        wn_connection_t *conn = ep->connections[i];
        if (!conn) continue;
        conn_ctx_t cctx = { ep, conn };
        wn_conn_callbacks_t cb = make_callbacks(&cctx);
        wn_connection_flush_acks(conn, now, &cb);
    }
    pthread_mutex_unlock(&ep->connections_lock);
}

/* ---- I/O thread ---- */

/* Queue one frame on a link (takes ws_links_lock) and try to send it. */
static bool ws_queue_frame(wn_endpoint_t *ep, ws_link_t *l, uint8_t opcode,
                           const uint8_t *buf, size_t len, uint64_t now) {
    pthread_mutex_lock(&ep->ws_links_lock);
    bool ok = ws_link_send_locked(l, opcode, buf, len, now);
    pthread_mutex_unlock(&ep->ws_links_lock);
    return ok;
}

/* Deliver one complete WebSocket message (an WN packet, or a control
 * frame to answer). Returns false if the link should be torn down. */
static bool ws_handle_message(wn_endpoint_t *ep, ws_link_t *link, uint8_t opcode,
                              const uint8_t *msg, size_t len, uint64_t now) {
    if (opcode == WN_WS_OPCODE_PING) {
        uint8_t pong[128];
        size_t n = wn_ws_encode(WN_WS_OPCODE_PONG, msg, len, !ep->is_server, pong, sizeof(pong));
        if (n > 0) ws_queue_frame(ep, link, WN_WS_OPCODE_PONG, pong, n, now);
        return true;
    }
    if (opcode == WN_WS_OPCODE_PONG) return true;
    if (opcode == WN_WS_OPCODE_CLOSE) {
        /* Allow the largest legal close frame, including the client mask.
         * Serialize the best-effort echo with queue flushes and drop
         * the link without waiting for a peer that is not reading. */
        uint8_t cl[WN_WS_CLOSE_ECHO_MAX];
        size_t n = wn_ws_encode(WN_WS_OPCODE_CLOSE, msg, len, !ep->is_server, cl, sizeof(cl));
        if (n > 0) {
            pthread_mutex_lock(&ep->ws_links_lock);
            sock_send_best_effort(link->sock, cl, n);
            pthread_mutex_unlock(&ep->ws_links_lock);
        }
        return false;
    }
    if (opcode != WN_WS_OPCODE_BINARY && opcode != WN_WS_OPCODE_TEXT) return false;
    process_main_packet(ep, msg, len, &link->addr, link->addr_len, now, false);
    return true;
}

/* After TCP is readable on a WS link: complete HTTP upgrade if needed,
 * then decode frames and dispatch WN packets. Returns false if the link
 * should be closed. */
/* Max 2KB recv chunks one link may cost the IO thread per ready cycle.
 * The recv loop below otherwise drains the socket until EAGAIN, so a
 * peer that feeds its TCP connection as fast as we can decrypt would
 * monopolize the single IO thread and starve every other link and the
 * UDP socket for as long as it keeps sending. poll() is level-triggered,
 * so anything the peer sent beyond the cap is still picked up next
 * cycle. */
#define WN_WS_READ_CHUNKS_PER_CYCLE 32

static bool ws_read_link(wn_endpoint_t *ep, ws_link_t *link, uint64_t now) {
    uint8_t chunk[WN_WS_RECV_CHUNK];
    int chunks = 0;
    for (;;) {
        if (++chunks > WN_WS_READ_CHUNKS_PER_CYCLE) break; /* resumed next poll cycle */
        ssize_t n = recv(link->sock, chunk, sizeof(chunk), 0);
        if (n == 0) return false; /* orderly shutdown */
        if (n < 0) {
            int e = wn_sock_errno();
            if (e == EAGAIN || e == EWOULDBLOCK) return true;
            return false;
        }
        link->last_activity_ms = now;

        if (!link->upgraded) {
            if (link->http_len + (size_t)n > WN_WS_HTTP_MAX) return false;
            memcpy(link->http_buf + link->http_len, chunk, (size_t)n);
            link->http_len += (size_t)n;
            size_t hdr_end = 0;
            if (!wn_ws_http_header_complete(link->http_buf, link->http_len, &hdr_end))
                continue; /* need more HTTP bytes; poll again on this fd */

            if (link->is_server_side) {
                char resp[512];
                size_t resp_len = 0;
                if (!wn_ws_build_server_response(link->http_buf, hdr_end, resp, sizeof(resp), &resp_len))
                    return false;
                if (!ws_queue_frame(ep, link, WN_WS_OUT_RAW,
                                    (const uint8_t *)resp, resp_len, now))
                    return false;
                link->upgraded = true;
            } else {
                if (!link->client_sent_request ||
                    !wn_ws_check_server_response(link->http_buf, hdr_end, link->client_key))
                    return false;
                link->upgraded = true;
                /* Flush the CONNECT_REQUEST we held back until the
                 * upgrade completed (UDP would have sent it in wn_connect). */
                pthread_mutex_lock(&ep->pending_lock);
                pending_t *p = find_pending_by_addr_locked(ep, &link->addr, PENDING_CLIENT_AWAIT_CHALLENGE);
                uint8_t req[WN_CONNECT_REQUEST_SIZE];
                uint16_t req_len = 0;
                if (p && p->retry_packet_len) {
                    memcpy(req, p->retry_packet, p->retry_packet_len);
                    req_len = p->retry_packet_len;
                    p->last_retry_ms = now;
                }
                pthread_mutex_unlock(&ep->pending_lock);
                if (req_len > 0) {
                    uint8_t frame[16 + WN_WS_MAX_MESSAGE];
                    size_t fn = wn_ws_encode_binary(req, req_len, !ep->is_server, frame, sizeof(frame));
                    if (fn == 0 ||
                        !ws_queue_frame(ep, link, WN_WS_OPCODE_BINARY, frame, fn, now))
                        return false;
                }
            }

            /* Any bytes past the HTTP header are already-started frames. */
            size_t left = link->http_len - hdr_end;
            if (left > 0) {
                if (wn_ws_decoder_feed(&link->decoder, (const uint8_t *)link->http_buf + hdr_end, left) < 0)
                    return false;
            }
            link->http_len = 0;
        } else {
            if (wn_ws_decoder_feed(&link->decoder, chunk, (size_t)n) < 0) return false;
        }

        /* Drain any complete messages (both right after upgrade and on
         * subsequent reads). */
        for (;;) {
            uint8_t op = 0, msg[WN_WS_MAX_MESSAGE];
            size_t mlen = 0;
            int r = wn_ws_decoder_next(&link->decoder, &op, msg, sizeof(msg), &mlen);
            if (r == 0) break;
            if (r < 0) return false;
            if (!ws_handle_message(ep, link, op, msg, mlen, now)) return false;
        }
        /* Loop for more TCP data until EAGAIN or the per-cycle chunk cap
         * (fair share: see WN_WS_READ_CHUNKS_PER_CYCLE). */
    }
    return true;
}

/* Client-only: nonblocking TCP connect completed (POLLOUT). */
static bool ws_client_finish_connect(wn_endpoint_t *ep, ws_link_t *link) {
    int err = 0;
    socklen_t elen = sizeof(err);
    if (getsockopt(link->sock, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
        ws_link_drop_peer_state(ep, &link->addr);
        return false;
    }
    link->client_connecting = false;

    wn_address_t ha;
    sockaddr_to_wn_address(&link->addr, link->addr_len, &ha);
    size_t req_len = 0;
    if (!wn_ws_build_client_request(ha.host, ha.port, "/", link->http_buf, sizeof(link->http_buf),
                                    &req_len, link->client_key))
        return false;
    if (!ws_queue_frame(ep, link, WN_WS_OUT_RAW,
                        (const uint8_t *)link->http_buf, req_len, now_ms())) {
        ws_link_drop_peer_state(ep, &link->addr);
        return false;
    }
    link->http_len = 0;
    link->client_sent_request = true;
    link->last_activity_ms = now_ms();
    (void)ep;
    return true;
}

/* Accept one inbound TCP connection on a WebSocket server. */
static void ws_accept_one(wn_endpoint_t *ep) {
    struct sockaddr_storage addr;
    socklen_t alen = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    wn_socket_t s = accept(ep->listen_sock, (struct sockaddr *)&addr, &alen);
    if (s == WN_INVALID_SOCKET) return;

    pthread_mutex_lock(&ep->ws_links_lock);
    int live = 0;
    for (ws_link_t *l = ep->ws_links; l; l = l->next) live++;
    if (live >= WN_WS_LINK_MAX) {
        pthread_mutex_unlock(&ep->ws_links_lock);
        wn_close_socket(s);
        return;
    }
    pthread_mutex_unlock(&ep->ws_links_lock);

    ws_link_t *link = (ws_link_t *)calloc(1, sizeof(ws_link_t));
    if (!link) { wn_close_socket(s); return; }
    link->sock = s;
    link->addr = addr;
    link->addr_len = alen;
    link->is_server_side = true;
    link->created_ms = now_ms();
    link->last_activity_ms = link->created_ms;
    wn_ws_decoder_init(&link->decoder);
    wn_socket_set_nonblocking(s);

    pthread_mutex_lock(&ep->ws_links_lock);
    ws_add_link_locked(ep, link);
    pthread_mutex_unlock(&ep->ws_links_lock);
}

/* Retry every link with queued output and close the ones that have made
 * no progress for WN_WS_OUTBUF_STUCK_MS or hit a hard send error. Runs
 * once per IO cycle; POLLOUT wakes poll promptly when the queue drains.
 * Closing happens after the lock is dropped because ws_link_drop_peer_state
 * takes connections_lock (lock order: connections -> ws_links). */
static void ws_flush_links(wn_endpoint_t *ep, uint64_t now) {
    ws_link_t *victims[WN_WS_LINK_MAX];
    int n_victims = 0;

    pthread_mutex_lock(&ep->ws_links_lock);
    for (ws_link_t *l = ep->ws_links; l; l = l->next) {
        if (!l->out_head && !l->out_error) continue;
        if (!l->out_error) ws_link_flush_locked(l, now);
        bool stuck = l->out_error ||
                     (l->out_head && l->out_stuck_since_ms != 0 &&
                      now - l->out_stuck_since_ms >= WN_WS_OUTBUF_STUCK_MS);
        if (stuck && n_victims < WN_WS_LINK_MAX) victims[n_victims++] = l;
    }
    pthread_mutex_unlock(&ep->ws_links_lock);

    for (int i = 0; i < n_victims; i++) {
        struct sockaddr_storage a = victims[i]->addr;
        ws_close_link(ep, victims[i]);
        ws_link_drop_peer_state(ep, &a);
    }
}

static void *io_thread_main(void *arg) {
    wn_endpoint_t *ep = (wn_endpoint_t *)arg;
    uint8_t buf[WN_RECV_BUFFER_SIZE];

    /* poll slots: [optional udp main] [optional discovery] [optional listen]
     *             [ws links...] */
    enum { POLL_STATIC = 3 };
    struct pollfd fds[POLL_STATIC + WN_WS_LINK_MAX];
    ws_link_t *link_of[POLL_STATIC + WN_WS_LINK_MAX];

    while (atomic_load(&ep->running)) {
        int nfds = 0;
        int main_idx = -1, disc_idx = -1, listen_idx = -1;

        if (ep->sock != WN_INVALID_SOCKET) {
            main_idx = nfds;
            fds[nfds].fd = ep->sock; fds[nfds].events = POLLIN; fds[nfds].revents = 0; nfds++;
        }
        pthread_mutex_lock(&ep->discovery_lock);
        wn_socket_t dsock = ep->discovery_sock;
        pthread_mutex_unlock(&ep->discovery_lock);
        if (dsock != WN_INVALID_SOCKET) {
            disc_idx = nfds;
            fds[nfds].fd = dsock; fds[nfds].events = POLLIN; fds[nfds].revents = 0; nfds++;
        }
        if (ep->listen_sock != WN_INVALID_SOCKET) {
            listen_idx = nfds;
            fds[nfds].fd = ep->listen_sock; fds[nfds].events = POLLIN; fds[nfds].revents = 0; nfds++;
        }

        int wnlinks = 0;
        pthread_mutex_lock(&ep->ws_links_lock);
        for (ws_link_t *l = ep->ws_links; l && nfds < POLL_STATIC + WN_WS_LINK_MAX; l = l->next) {
            /* While the nonblocking connect is in flight the socket is
             * not readable for HTTP yet -- only watch for writability.
             * Once upgraded, also watch POLLOUT when frames are waiting
             * so the queue drains as soon as the peer accepts them. */
            short ev = l->client_connecting ? POLLOUT : POLLIN;
            if (l->out_head) ev |= POLLOUT;
            fds[nfds].fd = l->sock;
            fds[nfds].events = ev;
            fds[nfds].revents = 0;
            link_of[nfds] = l;
            nfds++;
            wnlinks++;
        }
        /* Snapshot pointers only; links can move to the dead list while
         * we poll, so re-validate membership before each use. We hold a
         * private pin: remove from consideration if already dead by
         * checking the pointer is still reachable from ws_links. */
        pthread_mutex_unlock(&ep->ws_links_lock);

        int rc = poll(fds, (nfds_t)nfds, WN_IO_POLL_INTERVAL_MS);
        bool got_packets = false;
        uint64_t now = now_ms();

        if (rc > 0) {
            if (main_idx >= 0 && (fds[main_idx].revents & POLLIN)) {
                for (int i = 0; i < WN_UDP_READ_MAX_PER_CYCLE; i++) {
                    struct sockaddr_storage from; socklen_t from_len = sizeof(from);
                    memset(&from, 0, sizeof(from));
                    ssize_t n = recvfrom(ep->sock, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len);
                    if (n <= 0) break;
                    process_main_packet(ep, buf, (size_t)n, &from, from_len, now, true);
                    got_packets = true;
                }
            }
            if (disc_idx >= 0 && (fds[disc_idx].revents & POLLIN)) {
                for (int i = 0; i < WN_UDP_READ_MAX_PER_CYCLE; i++) {
                    struct sockaddr_storage from; socklen_t from_len = sizeof(from);
                    memset(&from, 0, sizeof(from));
                    ssize_t n = recvfrom(dsock, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len);
                    if (n <= 0) break;
                    process_discovery_packet(ep, buf, (size_t)n, &from, from_len);
                }
            }
            if (listen_idx >= 0 && (fds[listen_idx].revents & POLLIN)) {
                for (;;) {
                    size_t before = 0;
                    pthread_mutex_lock(&ep->ws_links_lock);
                    for (ws_link_t *l = ep->ws_links; l; l = l->next) before++;
                    pthread_mutex_unlock(&ep->ws_links_lock);
                    ws_accept_one(ep);
                    size_t after = 0;
                    pthread_mutex_lock(&ep->ws_links_lock);
                    for (ws_link_t *l = ep->ws_links; l; l = l->next) after++;
                    pthread_mutex_unlock(&ep->ws_links_lock);
                    if (after <= before) break; /* accept would block / table full */
                }
            }

            /* WebSocket link events. Collect (link, revents) under the
             * list lock so we can check liveness, then process unlocked
             * (process_main_packet takes connections_lock; we must not
             * hold ws_links_lock across that). */
            typedef struct { ws_link_t *l; short revents; } ready_t;
            ready_t ready[WN_WS_LINK_MAX];
            int nready = 0;
            pthread_mutex_lock(&ep->ws_links_lock);
            for (int i = 0; i < nfds; i++) {
                ws_link_t *l = link_of[i];
                if (!l || !fds[i].revents) continue;
                /* still live? */
                bool live = false;
                for (ws_link_t *it = ep->ws_links; it; it = it->next)
                    if (it == l) { live = true; break; }
                if (live && nready < WN_WS_LINK_MAX) {
                    ready[nready].l = l;
                    ready[nready].revents = fds[i].revents;
                    nready++;
                }
            }
            pthread_mutex_unlock(&ep->ws_links_lock);

            for (int i = 0; i < nready; i++) {
                ws_link_t *l = ready[i].l;
                short re = ready[i].revents;
                bool drop = false;

                if (l->client_connecting && (re & (POLLOUT | POLLERR | POLLHUP))) {
                    if (!ws_client_finish_connect(ep, l)) drop = true;
                    re &= (short)~POLLOUT;
                }
                if (!drop && (re & (POLLERR | POLLHUP | POLLNVAL))) drop = true;
                if (!drop && (re & POLLIN)) {
                    if (!ws_read_link(ep, l, now)) drop = true;
                    else got_packets = true;
                }
                if (drop) {
                    struct sockaddr_storage a = l->addr;
                    ws_close_link(ep, l);
                    /* Tear down WN state for this peer (if any). Safe:
                     * we do not hold connections/pending locks. */
                    ws_link_drop_peer_state(ep, &a);
                }
            }
        }

        if (got_packets) flush_all_acks(ep, now_ms());

        now = now_ms();
        tick_all_connections(ep, now);
        retry_pending_handshakes(ep, now);
        expire_pending(ep, now);
        ws_flush_links(ep, now);
        ws_reap_links(ep, now);
        /* Free links closed this cycle (and any moved to dead by user
         * threads) only after we're done using their pointers. */
        ws_drain_dead(ep);
        (void)wnlinks;
    }
    /* Final drain after leaving the loop (running == false). */
    ws_drain_dead(ep);
    return NULL;
}

/* ---- endpoint construction ---- */

static wn_endpoint_t *endpoint_alloc(bool is_server, const wn_config_t *cfg) {
    wn_endpoint_t *ep = (wn_endpoint_t *)calloc(1, sizeof(wn_endpoint_t));
    if (!ep) return NULL;
    ep->is_server = is_server;
    ep->config = *cfg;
    if (ep->config.channel_count == 0) ep->config.channel_count = 4;
    if (ep->config.channel_count > WN_MAX_CHANNELS) ep->config.channel_count = WN_MAX_CHANNELS;
    if (ep->config.max_connections == 0) ep->config.max_connections = 64;
    /* Hard internal table is WN_MAX_CONNECTIONS_INTERNAL; a larger config
     * value would make REQUEST-time checks pass and then fail silently at
     * slot allocation. Clamp so discovery's advertised max matches reality. */
    if (ep->config.max_connections > WN_MAX_CONNECTIONS_INTERNAL)
        ep->config.max_connections = WN_MAX_CONNECTIONS_INTERNAL;
    if (ep->config.connection_timeout_ms == 0) ep->config.connection_timeout_ms = 10000;
    if (ep->config.keepalive_interval_ms == 0) ep->config.keepalive_interval_ms = 1000;
    if (ep->config.capabilities == 0) ep->config.capabilities = WN_CAP_DEFAULT;
    /* v2 DATA always carries rwnd: never allow the flow-control bit off. */
    ep->config.capabilities |= WN_CAP_FLOW_CONTROL;
    if (ep->config.recv_window_bytes > WN_RECV_WINDOW_MAX)
        ep->config.recv_window_bytes = WN_RECV_WINDOW_MAX;
    /* Resolve the event-queue byte cap: 0 (hand-rolled config) behaves as
     * the library default; the UNLIMITED sentinel restores 1.1.x behavior
     * explicitly. */
    ep->event_queue_cap = ep->config.event_queue_max_bytes
                              ? ep->config.event_queue_max_bytes
                              : WN_EVENT_QUEUE_MAX_BYTES_DEFAULT;
    ep->event_queue_bytes = 0;
    if (cfg->server_name) {
        strncpy(ep->server_name_buf, cfg->server_name, WN_SERVER_NAME_MAX - 1);
        ep->server_name_buf[WN_SERVER_NAME_MAX - 1] = '\0';
        ep->config.server_name = ep->server_name_buf;
    } else {
        ep->config.server_name = NULL;
    }
    ep->sock = WN_INVALID_SOCKET;
    ep->listen_sock = WN_INVALID_SOCKET;
    ep->discovery_sock = WN_INVALID_SOCKET;
    ep->shutdown = false;
    ep->active_pollers = 0;
    atomic_init(&ep->running, false);
    atomic_init(&ep->io_thread_started, false);
    wn_crypto_random(ep->server_secret, 32);
    pthread_mutex_init(&ep->pending_lock, NULL);
    pthread_mutex_init(&ep->connections_lock, NULL);
    pthread_mutex_init(&ep->queue_lock, NULL);
    pthread_mutex_init(&ep->discovery_lock, NULL);
    pthread_mutex_init(&ep->ws_links_lock, NULL);
    pthread_cond_init(&ep->queue_cond, NULL);
    return ep;
}

static wn_result_t start_io_thread(wn_endpoint_t *ep) {
    /* Both flags are published BEFORE pthread_create: the new thread reads
     * them on its first cycle (ws_drain_dead), and a store after the
     * create leaves a window where it observes them unset. */
    atomic_store(&ep->io_thread_started, true);
    atomic_store(&ep->running, true);
    if (pthread_create(&ep->io_thread, NULL, io_thread_main, ep) != 0) {
        atomic_store(&ep->running, false);
        atomic_store(&ep->io_thread_started, false);
        return WN_ERR_INTERNAL;
    }
    return WN_OK;
}

/* Free an endpoint that never started its IO thread (construction failure
 * path) or after destroy has joined it. Destroys mutexes/sockets/queue --
 * the previous bare free(ep) leaked all of those and left ASan noise. */
static void endpoint_free(wn_endpoint_t *ep) {
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) {
        if (ep->connections[i]) wn_connection_destroy(ep->connections[i]);
    }
    for (int i = 0; i < WN_MAX_PENDING; i++) {
        if (ep->pending[i].in_use) release_pending_locked(&ep->pending[i]);
    }

    event_node_t *n = ep->queue_head;
    while (n) { event_node_t *next = n->next; free(n->payload); free(n); n = next; }
    /* Any payload still borrowed by the app dies with the endpoint: its
     * window charge is moot now that the connections are gone. */
    while (ep->borrows) {
        borrow_node_t *b = ep->borrows;
        ep->borrows = b->next;
        free(b->data);
        free(b);
    }

    if (ep->sock != WN_INVALID_SOCKET) wn_close_socket(ep->sock);
    if (ep->listen_sock != WN_INVALID_SOCKET) wn_close_socket(ep->listen_sock);
    if (ep->discovery_sock != WN_INVALID_SOCKET) wn_close_socket(ep->discovery_sock);
    /* Reclaim any WebSocket links still on the live or dead lists. IO
     * thread has already joined (or never started), so nothing else
     * holds pointers into them. */
    ws_drain_dead(ep);

    pthread_mutex_destroy(&ep->pending_lock);
    pthread_mutex_destroy(&ep->connections_lock);
    pthread_mutex_destroy(&ep->queue_lock);
    pthread_mutex_destroy(&ep->discovery_lock);
    pthread_mutex_destroy(&ep->ws_links_lock);
    pthread_cond_destroy(&ep->queue_cond);

    wn_crypto_wipe(ep->server_secret, sizeof(ep->server_secret));
    free(ep);
}

wn_result_t wn_server_create(const wn_address_t *bind_addr, const wn_config_t *cfg, wn_endpoint_t **out_endpoint) {
    if (!bind_addr || !out_endpoint) return WN_ERR_INVALID_ARGUMENT;
    wn_sockets_global_init();
    wn_config_t local_cfg;
    if (cfg) local_cfg = *cfg; else wn_config_default(&local_cfg);

    if (local_cfg.transport != WN_TRANSPORT_UDP && local_cfg.transport != WN_TRANSPORT_WEBSOCKET)
        return WN_ERR_UNSUPPORTED;
    /* No cleartext mode: the handshake always X25519+HKDFs session keys and
     * every post-handshake packet is AEAD-encrypted. Reject at construction
     * rather than silently encrypting anyway or shipping a protocol hole. */
    if (!local_cfg.encryption_enabled) return WN_ERR_UNSUPPORTED;

    wn_endpoint_t *ep = endpoint_alloc(true, &local_cfg);
    if (!ep) return WN_ERR_OUT_OF_MEMORY;

    int socktype = (local_cfg.transport == WN_TRANSPORT_WEBSOCKET) ? SOCK_STREAM : SOCK_DGRAM;
    struct sockaddr_storage addr; socklen_t addr_len; int family;
    if (!resolve_address(bind_addr, true, socktype, &addr, &addr_len, &family)) {
        endpoint_free(ep);
        return WN_ERR_INVALID_ARGUMENT;
    }

    if (local_cfg.transport == WN_TRANSPORT_WEBSOCKET) {
        ep->listen_sock = socket(family, SOCK_STREAM, IPPROTO_TCP);
        if (ep->listen_sock == WN_INVALID_SOCKET) { endpoint_free(ep); return WN_ERR_SOCKET; }
        int reuse = 1;
        setsockopt(ep->listen_sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef IPV6_V6ONLY
        if (family == AF_INET6) {
            int v6only = 0;
            setsockopt(ep->listen_sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        }
#endif
        if (bind(ep->listen_sock, (struct sockaddr *)&addr, addr_len) != 0) {
            endpoint_free(ep);
            return WN_ERR_BIND_FAILED;
        }
        if (listen(ep->listen_sock, 128) != 0) {
            endpoint_free(ep);
            return WN_ERR_SOCKET;
        }
        wn_socket_set_nonblocking(ep->listen_sock);
    } else {
        ep->sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
        if (ep->sock == WN_INVALID_SOCKET) { endpoint_free(ep); return WN_ERR_SOCKET; }

        int reuse = 1;
        setsockopt(ep->sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef IPV6_V6ONLY
        if (family == AF_INET6) {
            int v6only = 0; /* best-effort dual-stack; ignore failure */
            setsockopt(ep->sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        }
#endif

        if (bind(ep->sock, (struct sockaddr *)&addr, addr_len) != 0) {
            endpoint_free(ep);
            return WN_ERR_BIND_FAILED;
        }
        wn_socket_set_nonblocking(ep->sock);
    }

    wn_result_t r = start_io_thread(ep);
    if (r != WN_OK) {
        endpoint_free(ep);
        return r;
    }

    *out_endpoint = ep;
    return WN_OK;
}

wn_result_t wn_client_create(const wn_config_t *cfg, wn_endpoint_t **out_endpoint) {
    if (!out_endpoint) return WN_ERR_INVALID_ARGUMENT;
    wn_sockets_global_init();
    wn_config_t local_cfg;
    if (cfg) local_cfg = *cfg; else wn_config_default(&local_cfg);
    if (local_cfg.transport != WN_TRANSPORT_UDP && local_cfg.transport != WN_TRANSPORT_WEBSOCKET)
        return WN_ERR_UNSUPPORTED;
    if (!local_cfg.encryption_enabled) return WN_ERR_UNSUPPORTED;

    wn_endpoint_t *ep = endpoint_alloc(false, &local_cfg);
    if (!ep) return WN_ERR_OUT_OF_MEMORY;

    if (local_cfg.transport == WN_TRANSPORT_UDP) {
        int family = (local_cfg.family == WN_AF_INET) ? AF_INET
                   : (local_cfg.family == WN_AF_INET6) ? AF_INET6
                   : AF_INET; /* default to IPv4 for the ephemeral client socket; connect() re-resolves per target */
        ep->sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
        if (ep->sock == WN_INVALID_SOCKET) { endpoint_free(ep); return WN_ERR_SOCKET; }
        wn_socket_set_nonblocking(ep->sock);
    }
    /* WebSocket clients open their TCP socket in wn_connect (one dial-out
     * link per server address); no UDP socket is needed. */

    wn_result_t r = start_io_thread(ep);
    if (r != WN_OK) {
        endpoint_free(ep);
        return r;
    }

    *out_endpoint = ep;
    return WN_OK;
}

wn_result_t wn_connect(wn_endpoint_t *ep, const wn_address_t *server_addr, wn_peer_id_t *out_peer) {
    if (!ep || !server_addr || !out_peer || ep->is_server) return WN_ERR_INVALID_ARGUMENT;
    /* Empty host never defaults to 127.0.0.1: the caller must name an address. */
    if (server_addr->host[0] == '\0') return WN_ERR_INVALID_ARGUMENT;

    int socktype = (ep->config.transport == WN_TRANSPORT_WEBSOCKET) ? SOCK_STREAM : SOCK_DGRAM;
    struct sockaddr_storage addr; socklen_t addr_len; int family;
    if (!resolve_address(server_addr, false, socktype, &addr, &addr_len, &family))
        return WN_ERR_INVALID_ARGUMENT;

    /* One in-flight (or established) handshake per server address: two
     * concurrent wn_connect()s to the same addr would collide on the
     * pending table's address-keyed lookups and cross-derive keys. */
    pthread_mutex_lock(&ep->connections_lock);
    bool already = false;
    for (int i = 0; i < WN_MAX_CONNECTIONS_INTERNAL; i++) {
        if (ep->connections[i] && addr_equal(&ep->connections[i]->addr, &addr)) { already = true; break; }
    }
    pthread_mutex_unlock(&ep->connections_lock);
    if (already) return WN_ERR_ALREADY_CONNECTED;

    wn_keypair_t *kp = wn_keypair_generate();
    if (!kp) return WN_ERR_CRYPTO;
    uint8_t pub[32];
    wn_keypair_public(kp, pub);
    uint8_t nonce[16];
    wn_crypto_random(nonce, 16);
    uint64_t connid;
    do {
        wn_crypto_random((uint8_t *)&connid, sizeof(connid));
    } while (connid == WN_INVALID_PEER);

    uint8_t out[WN_CONNECT_REQUEST_SIZE];
    size_t o = 0;
    out[o++] = WN_PKT_CONNECT_REQUEST;
    wn_put_u32(out + o, WN_MAGIC); o += 4;
    wn_put_u16(out + o, WN_PROTOCOL_VERSION); o += 2;
    out[o++] = ep->config.channel_count;
    wn_put_u64(out + o, connid); o += 8;
    memcpy(out + o, pub, 32); o += 32;
    memcpy(out + o, nonce, 16); o += 16;
    wn_put_u32(out + o, ep->config.capabilities); o += 4;

    pthread_mutex_lock(&ep->pending_lock);
    if (find_pending_by_addr_locked(ep, &addr, PENDING_CLIENT_AWAIT_CHALLENGE) ||
        find_pending_by_addr_locked(ep, &addr, PENDING_CLIENT_AWAIT_ACCEPTED)) {
        pthread_mutex_unlock(&ep->pending_lock);
        wn_keypair_free(kp);
        return WN_ERR_ALREADY_CONNECTED;
    }
    pending_t *p = acquire_pending_slot_locked(ep, now_ms());
    if (!p) { wn_keypair_free(kp); pthread_mutex_unlock(&ep->pending_lock); return WN_ERR_SERVER_FULL; }
    p->in_use = true;
    p->role = PENDING_CLIENT_AWAIT_CHALLENGE;
    memcpy(&p->addr, &addr, sizeof(addr));
    p->addr_len = addr_len;
    p->my_keypair = kp;
    memcpy(p->my_nonce, nonce, 16);
    p->connection_id = connid;
    p->channel_count = ep->config.channel_count;
    p->created_ms = now_ms();
    memcpy(p->retry_packet, out, o);
    p->retry_packet_len = (uint16_t)o;
    p->last_retry_ms = p->created_ms;

    if (ep->config.transport == WN_TRANSPORT_WEBSOCKET) {
        /* Open a nonblocking TCP dial-out; the HTTP upgrade and the
         * CONNECT_REQUEST are driven from the IO thread once the socket
         * is writable / the 101 response arrives. REQUEST stays in
         * pending->retry_packet until then (ep_send_wn refuses to send
         * on a not-yet-upgraded link). */
        wn_socket_t s = socket(family, SOCK_STREAM, IPPROTO_TCP);
        if (s == WN_INVALID_SOCKET) {
            release_pending_locked(p);
            pthread_mutex_unlock(&ep->pending_lock);
            return WN_ERR_SOCKET;
        }
        wn_socket_set_nonblocking(s);
        int crc = connect(s, (struct sockaddr *)&addr, addr_len);
        bool in_progress = (crc != 0 && (wn_sock_errno() == EINPROGRESS || wn_sock_errno() == EALREADY));
        if (crc != 0 && !in_progress) {
            wn_close_socket(s);
            release_pending_locked(p);
            pthread_mutex_unlock(&ep->pending_lock);
            return WN_ERR_SOCKET;
        }

        ws_link_t *link = (ws_link_t *)calloc(1, sizeof(ws_link_t));
        if (!link) {
            wn_close_socket(s);
            release_pending_locked(p);
            pthread_mutex_unlock(&ep->pending_lock);
            return WN_ERR_OUT_OF_MEMORY;
        }
        link->sock = s;
        link->addr = addr;
        link->addr_len = addr_len;
        link->is_server_side = false;
        link->client_connecting = in_progress;
        link->created_ms = now_ms();
        link->last_activity_ms = link->created_ms;
        wn_ws_decoder_init(&link->decoder);
        if (!in_progress) {
            /* Connected immediately (rare for nonblocking, but possible
             * on loopback): send the HTTP upgrade right away. */
            pthread_mutex_lock(&ep->ws_links_lock);
            ws_add_link_locked(ep, link);
            pthread_mutex_unlock(&ep->ws_links_lock);
            pthread_mutex_unlock(&ep->pending_lock);
            if (!ws_client_finish_connect(ep, link)) {
                ws_close_link(ep, link);
                /* finish_connect may have already dropped peer state (which
                 * releases the pending entry + pushes CONNECT_FAILED); if
                 * not (e.g. request-build failure), release it here so the
                 * slot doesn't leak until the 5s pending timeout. */
                release_pending_by_connid(ep, connid, PENDING_CLIENT_AWAIT_CHALLENGE);
                return WN_ERR_SOCKET;
            }
            *out_peer = connid;
            return WN_OK;
        }
        pthread_mutex_lock(&ep->ws_links_lock);
        ws_add_link_locked(ep, link);
        pthread_mutex_unlock(&ep->ws_links_lock);
        pthread_mutex_unlock(&ep->pending_lock);
        *out_peer = connid;
        return WN_OK;
    }

    /* UDP: send the REQUEST datagram while still holding pending_lock so
     * a failure can release the entry atomically with its creation (no
     * window where a concurrent retry_pending_handshakes could
     * retransmit a packet that never actually left the socket). */
    ssize_t sent = sendto(ep->sock, out, o, 0, (struct sockaddr *)&addr, addr_len);
    if (sent < 0) {
        release_pending_locked(p);
        pthread_mutex_unlock(&ep->pending_lock);
        return WN_ERR_SOCKET;
    }
    pthread_mutex_unlock(&ep->pending_lock);

    *out_peer = connid;
    return WN_OK;
}

wn_result_t wn_disconnect(wn_endpoint_t *ep, wn_peer_id_t peer) {
    if (!ep) return WN_ERR_INVALID_ARGUMENT;
    pthread_mutex_lock(&ep->connections_lock);
    wn_connection_t *conn = find_connection_locked(ep, peer);
    if (!conn) { pthread_mutex_unlock(&ep->connections_lock); return WN_ERR_PEER_NOT_FOUND; }
    conn_ctx_t cctx = { ep, conn };
    wn_conn_callbacks_t cb = make_callbacks(&cctx);
    wn_connection_send_disconnect(conn, now_ms(), &cb);
    int slot = find_connection_slot_by_ptr_locked(ep, conn);
    if (slot >= 0) ep->connections[slot] = NULL;
    if (ep->config.transport == WN_TRANSPORT_WEBSOCKET)
        ws_close_link_by_addr(ep, &conn->addr);
    wn_connection_destroy(conn);
    pthread_mutex_unlock(&ep->connections_lock);
    return WN_OK;
}

void wn_endpoint_destroy(wn_endpoint_t *ep) {
    if (!ep) return;
    /* Contract (see include/weft_net.h): no other thread may be inside any
     * wn_* call on `ep` when destroy is invoked, with one exception: a
     * thread already blocked in wn_poll_event at that moment is woken and
     * returned safely (it then re-checks its own loop condition before
     * calling in again). The steps below make that exception hold: set
     * shutdown under queue_lock and broadcast, so waiters leave instead of
     * blocking on a cond that is destroyed further down, and only free the
     * endpoint once every in-flight poller has fully exited (drain on
     * active_pollers == 0 below). Because each poller's decrement is its
     * last ep-touching operation (see poller_exit), drain completion means
     * no poller will touch ep again. */
    pthread_mutex_lock(&ep->queue_lock);
    ep->shutdown = true;
    pthread_cond_broadcast(&ep->queue_cond);
    pthread_mutex_unlock(&ep->queue_lock);
    atomic_store(&ep->running, false);
    /* pthread_join on a never-started thread is UB; construction-failure
     * paths free via endpoint_free without joining, and destroy only
     * reaches here after a successful start_io_thread. */
    if (atomic_load(&ep->io_thread_started)) pthread_join(ep->io_thread, NULL);
    /* Wait for blocked pollers to observe shutdown and exit: freeing
     * queue_cond/connections while a poller still touches them is UB. */
    for (;;) {
        pthread_mutex_lock(&ep->queue_lock);
        int n = ep->active_pollers;
        pthread_mutex_unlock(&ep->queue_lock);
        if (n <= 0) break;
        struct timespec ts = { 0, 1000000L }; /* 1ms */
        nanosleep(&ts, NULL);
    }
    endpoint_free(ep);
}

wn_result_t wn_send(wn_endpoint_t *ep, wn_peer_id_t peer, uint8_t channel, wn_delivery_t delivery,
                     const uint8_t *data, size_t len) {
    return wn_send_ex(ep, peer, channel, delivery, data, len, WN_PRIORITY_NORMAL);
}

wn_result_t wn_send_ex(wn_endpoint_t *ep, wn_peer_id_t peer, uint8_t channel, wn_delivery_t delivery,
                       const uint8_t *data, size_t len, uint8_t priority) {
    if (!ep || (len > 0 && !data)) return WN_ERR_INVALID_ARGUMENT;
    pthread_mutex_lock(&ep->connections_lock);
    wn_connection_t *conn = find_connection_locked(ep, peer);
    if (!conn) { pthread_mutex_unlock(&ep->connections_lock); return WN_ERR_PEER_NOT_FOUND; }
    conn_ctx_t cctx = { ep, conn };
    wn_conn_callbacks_t cb = make_callbacks(&cctx);
    wn_result_t r = wn_connection_send(conn, channel, delivery, data, len, priority, now_ms(), &cb);
    pthread_mutex_unlock(&ep->connections_lock);
    return r;
}

/* Release a thread's finished payload borrows: free the buffers and hand
 * back their receive-window charges. Must be called with queue_lock DROPPED
 * (it takes connections_lock, and the lock order is connections_lock ->
 * queue_lock, never the reverse). */
static void consume_window_for_borrows(wn_endpoint_t *ep, borrow_node_t *borrows) {
    while (borrows) {
        borrow_node_t *b = borrows;
        borrows = b->next;
        if (b->is_data && b->len > 0) {
            pthread_mutex_lock(&ep->connections_lock);
            wn_connection_t *c = find_connection_locked(ep, b->peer);
            if (c) wn_connection_consume_window(c, b->len);
            pthread_mutex_unlock(&ep->connections_lock);
        }
        free(b->data);
        free(b);
    }
}

/* Drop out of wn_poll_event: must be the LAST ep-touching operation on
 * every exit path. wn_endpoint_destroy drains on active_pollers == 0 and
 * then frees the endpoint, so any ep access after the decrement would race
 * a concurrent destroy (lock a destroyed mutex, read freed borrows); the
 * decrement therefore moves to here, after consume_window_for_borrows and
 * after the borrow booking. Takes only queue_lock, no nesting. */
static void poller_exit(wn_endpoint_t *ep) {
    pthread_mutex_lock(&ep->queue_lock);
    ep->active_pollers--;
    pthread_mutex_unlock(&ep->queue_lock);
}

bool wn_poll_event(wn_endpoint_t *ep, wn_event_t *out, int timeout_ms) {
    if (!ep || !out) return false;

    /* Up to a few of THIS thread's own previous borrows may still be
     * outstanding only if it polled and never polled again -- so exactly
     * one, but don't rely on that for the release accounting. */
    borrow_node_t *release = NULL, *release_tail = NULL;

    pthread_mutex_lock(&ep->queue_lock);
    ep->active_pollers++;
    {
        /* The app is done with whatever it borrowed from previous polls:
         * free it and release the connection's receive-window charge so the
         * peer can send more. Only entries owned by this thread -- another
         * thread's borrow is still live and its payload must not be freed
         * here. Defer the charge release until after queue_lock is dropped
         * to preserve lock order (connections_lock/conn->lock ->
         * queue_lock). */
        pthread_t self = pthread_self();
        borrow_node_t **pp = &ep->borrows;
        while (*pp) {
            borrow_node_t *b = *pp;
            if (!pthread_equal(b->owner, self)) { pp = &b->next; continue; }
            *pp = b->next;
            b->next = NULL;
            if (release_tail) release_tail->next = b; else release = b;
            release_tail = b;
        }
    }
    if (ep->shutdown) {
        pthread_cond_broadcast(&ep->queue_cond);
        pthread_mutex_unlock(&ep->queue_lock);
        consume_window_for_borrows(ep, release);
        poller_exit(ep); /* last ep touch */
        return false;
    }

    if (!ep->queue_head) {
        /* Whether we ended up with an event must be decided WHILE HOLDING
         * queue_lock, and remembered in a local. Re-reading ep->queue_head
         * after unlocking races the I/O thread's push_event(), which writes
         * that field under this same lock: TSan reported the unsynchronized
         * read here, and on a weakly ordered read the poller could miss an
         * event that was in fact queued (or see a torn head pointer). */
        bool got_event = false;
        if (timeout_ms == 0) {
            /* Nothing queued and we must not block. */
            pthread_mutex_unlock(&ep->queue_lock);
        } else if (timeout_ms < 0) {
            while (!ep->queue_head && !ep->shutdown) pthread_cond_wait(&ep->queue_cond, &ep->queue_lock);
            got_event = (ep->queue_head != NULL && !ep->shutdown); /* still holding queue_lock */
            if (!got_event) pthread_mutex_unlock(&ep->queue_lock);
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += timeout_ms / 1000;
            ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
            while (!ep->queue_head && !ep->shutdown) {
                if (pthread_cond_timedwait(&ep->queue_cond, &ep->queue_lock, &ts) != 0) break;
            }
            got_event = (ep->queue_head != NULL && !ep->shutdown); /* still holding queue_lock */
            if (!got_event) pthread_mutex_unlock(&ep->queue_lock);
        }

        if (!got_event) {
            /* Timed out / non-blocking empty / shutdown: still release this
             * thread's previous payload's window charge -- the app finished
             * with it by calling poll. connections_lock may nest under
             * nothing here (queue_lock already dropped). The decrement is
             * deferred to poller_exit so destroy cannot free the endpoint
             * while this consume still touches it. */
            consume_window_for_borrows(ep, release);
            poller_exit(ep); /* last ep touch */
            return false;
        }
        /* Event arrived while waiting: still hold queue_lock, dequeued below. */
    }

    event_node_t *node = ep->queue_head;
    ep->queue_head = node->next;
    if (!ep->queue_head) ep->queue_tail = NULL;
    ep->event_queue_bytes -= (uint64_t)node->payload_len;
    pthread_mutex_unlock(&ep->queue_lock);

    consume_window_for_borrows(ep, release);

    *out = node->pub;
    if (node->payload) {
        /* Book the borrow under queue_lock: a concurrent poll must not
         * observe a torn list. If the bookkeeping allocation fails, do NOT
         * hand out an untracked payload (it would leak and its window
         * charge would never be released): free it and report no event.
         * OOM-injection for this calloc is not feasible without a test
         * allocator, so this path is documented rather than unit-tested;
         * the normal path is covered by every DATA round-trip test. */
        borrow_node_t *b = (borrow_node_t *)calloc(1, sizeof(borrow_node_t));
        if (!b) {
            uint32_t plen = node->payload_len;
            wn_peer_id_t ppeer = node->pub.peer;
            bool is_data = (node->pub.event_type == WN_EVENT_DATA);
            free(node->payload);
            free(node);
            out->data = NULL;
            out->data_len = 0;
            /* The dropped event never reaches the app, so release its
             * receive-window charge now rather than leaking window. */
            if (is_data && plen > 0) {
                pthread_mutex_lock(&ep->connections_lock);
                wn_connection_t *c = find_connection_locked(ep, ppeer);
                if (c) wn_connection_consume_window(c, plen);
                pthread_mutex_unlock(&ep->connections_lock);
            }
            poller_exit(ep); /* last ep touch */
            return false;
        }
        out->data = node->payload;
        out->data_len = node->payload_len;
        b->data = node->payload;
        b->len = (uint32_t)node->payload_len;
        b->peer = node->pub.peer;
        b->is_data = (node->pub.event_type == WN_EVENT_DATA);
        b->owner = pthread_self();
        pthread_mutex_lock(&ep->queue_lock);
        b->next = ep->borrows;
        ep->borrows = b;
        /* poller_exit shares this critical section: the decrement is the
         * last ep touch, so destroy cannot start freeing while this poll
         * still registers its borrow. */
        ep->active_pollers--;
        pthread_mutex_unlock(&ep->queue_lock);
    } else {
        out->data = NULL;
        out->data_len = 0;
        poller_exit(ep);
    }
    free(node);
    return true;
}

wn_result_t wn_discovery_enable(wn_endpoint_t *ep, uint16_t discovery_port) {
    if (!ep || !ep->is_server) return WN_ERR_INVALID_ARGUMENT;
    /* Discovery is a UDP LAN broadcast protocol; a WebSocket endpoint has
     * no datagram socket to probe/reply on. */
    if (ep->config.transport == WN_TRANSPORT_WEBSOCKET) return WN_ERR_UNSUPPORTED;
    pthread_mutex_lock(&ep->discovery_lock);
    if (ep->discovery_sock != WN_INVALID_SOCKET) {
        pthread_mutex_unlock(&ep->discovery_lock);
        return WN_OK; /* already enabled */
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(discovery_port);

    wn_socket_t sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == WN_INVALID_SOCKET) {
        pthread_mutex_unlock(&ep->discovery_lock);
        return WN_ERR_SOCKET;
    }
    int reuse = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    int broadcast = 1;
    setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast));

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        wn_close_socket(sock);
        pthread_mutex_unlock(&ep->discovery_lock);
        return WN_ERR_BIND_FAILED;
    }
    wn_socket_set_nonblocking(sock);
    ep->discovery_sock = sock;
    ep->discovery_port = discovery_port;
    pthread_mutex_unlock(&ep->discovery_lock);
    return WN_OK;
}

wn_result_t wn_discovery_probe(wn_endpoint_t *ep, uint16_t discovery_port, int timeout_ms) {
    (void)timeout_ms; /* replies simply arrive as events over the following poll calls */
    if (!ep || ep->is_server) return WN_ERR_INVALID_ARGUMENT;
    if (ep->config.transport == WN_TRANSPORT_WEBSOCKET) return WN_ERR_UNSUPPORTED;

    pthread_mutex_lock(&ep->discovery_lock);

    wn_socket_t sock = ep->discovery_sock;
    if (sock == WN_INVALID_SOCKET) {
        sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock == WN_INVALID_SOCKET) {
            pthread_mutex_unlock(&ep->discovery_lock);
            return WN_ERR_SOCKET;
        }
        int broadcast = 1;
        setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast));
        wn_socket_set_nonblocking(sock);
        ep->discovery_sock = sock;
    }

    struct sockaddr_in bcast;
    memset(&bcast, 0, sizeof(bcast));
    bcast.sin_family = AF_INET;
    bcast.sin_port = htons(discovery_port);
    bcast.sin_addr.s_addr = INADDR_BROADCAST;

    /* Random nonce (never 0): matching it is required for a reply to be
     * accepted, so an off-path forger can't win by guessing a counter.
     * Written under discovery_lock -- the IO thread compares against it. */
    uint32_t nonce = 0;
    while (nonce == 0) wn_crypto_random((uint8_t *)&nonce, sizeof(nonce));
    ep->discovery_expected_nonce = nonce;
    /* Zero-padded to the size servers require (see process_discovery_packet). */
    uint8_t out[WN_DISCOVERY_REQUEST_PADDED_SIZE];
    memset(out, 0, sizeof(out));
    out[0] = WN_PKT_DISCOVERY_REQUEST;
    wn_put_u32(out + 1, WN_MAGIC);
    wn_put_u32(out + 5, nonce);

    /* Broadcast for real LAN servers, plus an unconditional loopback copy
     * so a local server is always reachable (broadcast can silently go
     * nowhere in restricted namespaces even when sendto succeeds, and
     * tests need a deterministic path to capture the probe's nonce). */
    sendto(sock, out, sizeof(out), 0, (struct sockaddr *)&bcast, sizeof(bcast));
    struct sockaddr_in local = bcast;
    local.sin_addr.s_addr = htonl(0x7F000001); /* INADDR_LOOPBACK is BSD-only under strict POSIX */
    ssize_t sent = sendto(sock, out, sizeof(out), 0, (struct sockaddr *)&local, sizeof(local));
    pthread_mutex_unlock(&ep->discovery_lock);
    if (sent < 0) return WN_ERR_SOCKET;
    return WN_OK;
}

bool wn_peer_address(wn_endpoint_t *ep, wn_peer_id_t peer, wn_address_t *out) {
    if (!ep || !out) return false;
    pthread_mutex_lock(&ep->connections_lock);
    wn_connection_t *conn = find_connection_locked(ep, peer);
    bool found = conn != NULL;
    if (found) sockaddr_to_wn_address(&conn->addr, conn->addr_len, out);
    pthread_mutex_unlock(&ep->connections_lock);
    return found;
}

uint32_t wn_peer_rtt_ms(wn_endpoint_t *ep, wn_peer_id_t peer) {
    if (!ep) return 0;
    pthread_mutex_lock(&ep->connections_lock);
    wn_connection_t *conn = find_connection_locked(ep, peer);
    uint32_t rtt = 0;
    if (conn) rtt = wn_connection_rtt_ms(conn);
    pthread_mutex_unlock(&ep->connections_lock);
    return rtt;
}

uint32_t wn_peer_count(wn_endpoint_t *ep) {
    if (!ep) return 0;
    pthread_mutex_lock(&ep->connections_lock);
    uint32_t n = count_active_connections_locked(ep);
    pthread_mutex_unlock(&ep->connections_lock);
    return n;
}

bool wn_peer_stats(wn_endpoint_t *ep, wn_peer_id_t peer, wn_peer_stats_t *out) {
    if (!ep || !out) return false;
    pthread_mutex_lock(&ep->connections_lock);
    wn_connection_t *conn = find_connection_locked(ep, peer);
    bool found = conn != NULL;
    if (found) {
        wn_connection_stats_t cstats;
        wn_connection_get_stats(conn, &cstats);
        out->packets_sent = cstats.packets_sent;
        out->packets_received = cstats.packets_received;
        out->bytes_sent = cstats.bytes_sent;
        out->bytes_received = cstats.bytes_received;
        out->retransmits = cstats.retransmits;
        out->duplicates_received = cstats.duplicates_received;
        out->rtt_ms = cstats.rtt_ms;
        out->rtt_var_ms = cstats.rtt_var_ms;
        out->rto_ms = cstats.rto_ms;
    }
    pthread_mutex_unlock(&ep->connections_lock);
    return found;
}

bool wn_peer_capabilities(wn_endpoint_t *ep, wn_peer_id_t peer, uint32_t *out_caps) {
    if (!ep || !out_caps) return false;
    pthread_mutex_lock(&ep->connections_lock);
    wn_connection_t *conn = find_connection_locked(ep, peer);
    bool found = conn != NULL;
    if (found) *out_caps = wn_connection_capabilities(conn);
    pthread_mutex_unlock(&ep->connections_lock);
    return found;
}
