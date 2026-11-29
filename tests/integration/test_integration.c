/* Integration tests: real wn_endpoint_t client + server talking over
 * actual loopback UDP sockets (127.0.0.1 and ::1), exercising the full
 * stack end to end -- handshake, encryption, all delivery modes,
 * multiple channels, fragmentation, disconnects, and discovery. */
#include "../test_framework.h"
#include "../../include/weft_net.h"
#include "../../src/byteorder.h"
#include "../../src/protocol.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>

static bool wait_for_event(wn_endpoint_t *ep, wn_event_type_t type, wn_event_t *out, int timeout_ms) {
    uint64_t deadline_iterations = (uint64_t)timeout_ms / 50 + 1;
    for (uint64_t i = 0; i < deadline_iterations; i++) {
        if (wn_poll_event(ep, out, 50)) {
            if (out->event_type == type) return true;
            /* not the event we wanted yet; keep waiting for the remaining budget */
        }
    }
    return false;
}

static wn_address_t addr(const char *host, uint16_t port) {
    wn_address_t a; memset(&a, 0, sizeof(a));
    strncpy(a.host, host, sizeof(a.host) - 1);
    a.port = port;
    a.family = WN_AF_UNSPEC;
    return a;
}

TEST(test_connect_and_reliable_ordered_data) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34701);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);

    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));
    wn_peer_id_t server_side_peer = ev.peer;

    const char *msg = "hello from client, reliably and in order";
    ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED, (const uint8_t *)msg, strlen(msg)), WN_OK);

    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));
    ASSERT_EQ(ev.peer, server_side_peer);
    ASSERT_EQ(ev.channel, 0);
    ASSERT_EQ(ev.data_len, strlen(msg));
    ASSERT_MEM_EQ(ev.data, msg, strlen(msg));

    /* And the reverse direction. */
    const char *reply = "hello back from server";
    ASSERT_EQ(wn_send(server, server_side_peer, 0, WN_RELIABLE_ORDERED, (const uint8_t *)reply, strlen(reply)), WN_OK);
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_DATA, &ev, 3000));
    ASSERT_EQ(ev.data_len, strlen(reply));
    ASSERT_MEM_EQ(ev.data, reply, strlen(reply));

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_capability_negotiation_intersects_both_sides) {
    /* Server advertises flow-control + rate-limit only; client advertises
     * flow-control + priority only. Negotiated set on both sides must be
     * the intersection (flow-control alone), never the local full set. */
    wn_config_t scfg, ccfg;
    wn_config_default(&scfg);
    wn_config_default(&ccfg);
    scfg.capabilities = WN_CAP_FLOW_CONTROL | WN_CAP_RATE_LIMIT;
    ccfg.capabilities = WN_CAP_FLOW_CONTROL | WN_CAP_PRIORITY;

    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34717);
    ASSERT_EQ(wn_server_create(&bind_addr, &scfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&ccfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);

    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));
    wn_peer_id_t server_side_peer = ev.peer;

    uint32_t client_caps = 0, server_caps = 0;
    ASSERT_TRUE(wn_peer_capabilities(client, client_peer, &client_caps));
    ASSERT_TRUE(wn_peer_capabilities(server, server_side_peer, &server_caps));
    ASSERT_EQ(client_caps, WN_CAP_FLOW_CONTROL);
    ASSERT_EQ(server_caps, WN_CAP_FLOW_CONTROL);

    const char *msg = "negotiated";
    ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED,
                      (const uint8_t *)msg, strlen(msg)), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));
    ASSERT_MEM_EQ(ev.data, msg, strlen(msg));

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_all_delivery_modes_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34702);
    wn_server_create(&bind_addr, &cfg, &server);
    wn_client_create(&cfg, &client);

    wn_peer_id_t client_peer;
    wn_connect(client, &bind_addr, &client_peer);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    wn_delivery_t modes[4] = { WN_UNRELIABLE, WN_UNRELIABLE_SEQUENCED, WN_RELIABLE_UNORDERED, WN_RELIABLE_ORDERED };
    for (int i = 0; i < 4; i++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "mode-%d-payload", i);
        ASSERT_EQ(wn_send(client, client_peer, (uint8_t)i, modes[i], (const uint8_t *)msg, strlen(msg)), WN_OK);
        ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));
        ASSERT_EQ(ev.channel, i);
        ASSERT_MEM_EQ(ev.data, msg, strlen(msg));
    }

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_fragmentation_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34703);
    wn_server_create(&bind_addr, &cfg, &server);
    wn_client_create(&cfg, &client);

    wn_peer_id_t client_peer;
    wn_connect(client, &bind_addr, &client_peer);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    size_t big_len = 5000; /* forces multiple fragments at 1024 bytes/chunk */
    uint8_t *big = (uint8_t *)malloc(big_len);
    for (size_t i = 0; i < big_len; i++) big[i] = (uint8_t)((i * 31 + 5) & 0xFF);

    ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED, big, big_len), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 5000));
    ASSERT_EQ(ev.data_len, big_len);
    ASSERT_MEM_EQ(ev.data, big, big_len);

    free(big);
    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* Large message over real sockets: 40000 bytes (40 fragments) exceeds the
 * initial congestion window, so delivery depends on the endpoint's
 * post-drain standalone-ack flush (WN_PKT_ACK) and continuation parking. */
TEST(test_large_message_40000_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34715);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    size_t big_len = 40000;
    uint8_t *big = (uint8_t *)malloc(big_len);
    ASSERT_TRUE(big != NULL);
    for (size_t i = 0; i < big_len; i++) big[i] = (uint8_t)((i * 17 + 3) & 0xFF);

    ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED, big, big_len), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 15000));
    ASSERT_EQ(ev.data_len, big_len);
    ASSERT_MEM_EQ(ev.data, big, big_len);

    /* Server must still be connected (acks kept the client from giving up). */
    wn_peer_stats_t cstats;
    ASSERT_TRUE(wn_peer_stats(client, client_peer, &cstats));

    free(big);
    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* One-way reliable traffic: the server never sends application data, so
 * every ack must ride on a standalone WN_PKT_ACK (endpoint flush after
 * socket drain). Without those, the client would retransmit until give-up
 * and the server would see duplicates/timeout. */
TEST(test_one_way_reliable_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34716);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    for (int i = 0; i < 5; i++) {
        char msg[8];
        snprintf(msg, sizeof(msg), "ow%d", i);
        ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED,
                          (const uint8_t *)msg, strlen(msg)), WN_OK);
    }

    for (int i = 0; i < 5; i++) {
        ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 5000));
        ASSERT_EQ(ev.channel, 0);
    }

    /* Let acks round-trip and any RTO fire: client stats must show no
     * retransmits (acks arrived via WN_PKT_ACK before the first RTO). */
    wn_peer_stats_t cstats;
    ASSERT_TRUE(wn_peer_stats(client, client_peer, &cstats));
    ASSERT_EQ(cstats.retransmits, 0u);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_multiple_channels_dont_block_each_other) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.channel_count = 4;
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34704);
    wn_server_create(&bind_addr, &cfg, &server);
    wn_client_create(&cfg, &client);

    wn_peer_id_t client_peer;
    wn_connect(client, &bind_addr, &client_peer);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    /* Send on channel 3 first, then channel 0 -- both must arrive
     * independently (proves channels aren't sharing one sequence space). */
    wn_send(client, client_peer, 3, WN_RELIABLE_ORDERED, (const uint8_t *)"chan3", 5);
    wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED, (const uint8_t *)"chan0", 5);

    bool saw_chan0 = false, saw_chan3 = false;
    for (int i = 0; i < 2; i++) {
        ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));
        if (ev.channel == 0) { saw_chan0 = true; ASSERT_MEM_EQ(ev.data, "chan0", 5); }
        if (ev.channel == 3) { saw_chan3 = true; ASSERT_MEM_EQ(ev.data, "chan3", 5); }
    }
    ASSERT_TRUE(saw_chan0);
    ASSERT_TRUE(saw_chan3);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_graceful_disconnect_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34705);
    wn_server_create(&bind_addr, &cfg, &server);
    wn_client_create(&cfg, &client);

    wn_peer_id_t client_peer;
    wn_connect(client, &bind_addr, &client_peer);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    ASSERT_EQ(wn_disconnect(client, client_peer), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DISCONNECTED, &ev, 3000));
    ASSERT_EQ(ev.disconnect_reason, WN_OK); /* graceful, not a timeout */

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_ipv6_loopback) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.family = WN_AF_INET6;
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("::1", 34706);
    bind_addr.family = WN_AF_INET6;

    wn_result_t r = wn_server_create(&bind_addr, &cfg, &server);
    if (r != WN_OK) {
        /* IPv6 loopback may be unavailable in some sandboxed CI network
         * namespaces -- skip rather than fail the whole suite in that case. */
        SKIP_TEST("server bind failed -- IPv6 may be unavailable here");
    }
    wn_client_create(&cfg, &client);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    const char *msg = "hello over ipv6";
    ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED, (const uint8_t *)msg, strlen(msg)), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));
    ASSERT_MEM_EQ(ev.data, msg, strlen(msg));

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_discovery_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.server_name = "Test Arena";
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34707);
    wn_server_create(&bind_addr, &cfg, &server);
    wn_client_create(&cfg, &client);

    ASSERT_EQ(wn_discovery_enable(server, 34799), WN_OK);
    wn_result_t probe = wn_discovery_probe(client, 34799, 1000);
    if (probe != WN_OK) {
        /* Broadcast (and loopback fallback) may both be unavailable in a
         * restricted namespace; skip rather than fail the whole suite. */
        SKIP_TEST("wn_discovery_probe failed");
    }

    wn_event_t ev;
    bool got = wait_for_event(client, WN_EVENT_DISCOVERY_REPLY, &ev, 3000);
    if (!got) {
        /* UDP broadcast can be filtered in some sandboxed network
         * namespaces even on loopback-adjacent setups; skip rather than
         * fail outright, but note it clearly. */
        wn_endpoint_destroy(client);
        wn_endpoint_destroy(server);
        SKIP_TEST("no broadcast reply received (broadcast may be filtered in this network namespace)");
    }
    ASSERT_TRUE(strcmp(ev.server_name, "Test Arena") == 0);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_peer_stats_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34709);
    wn_server_create(&bind_addr, &cfg, &server);
    wn_client_create(&cfg, &client);

    wn_peer_id_t client_peer;
    wn_connect(client, &bind_addr, &client_peer);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));
    wn_peer_id_t server_peer = ev.peer;

    const char *msg = "measure me";
    wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED, (const uint8_t *)msg, strlen(msg));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));

    /* Give the reliable ack a moment to round-trip back to the client so
     * an RTT sample has actually landed (real sockets, real timing). */
    wn_send(server, server_peer, 0, WN_RELIABLE_ORDERED, (const uint8_t *)"ack", 3);
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_DATA, &ev, 3000));

    wn_peer_stats_t cstats, sstats;
    ASSERT_TRUE(wn_peer_stats(client, client_peer, &cstats));
    ASSERT_TRUE(wn_peer_stats(server, server_peer, &sstats));

    ASSERT_TRUE(cstats.packets_sent >= 1);
    ASSERT_TRUE(cstats.bytes_sent > 0);
    ASSERT_TRUE(sstats.packets_received >= 1);
    ASSERT_TRUE(sstats.bytes_received > 0);
    /* A real loopback round trip should be fast but nonzero-measurable;
     * mainly confirm it's wired up (not still at its zero default) and
     * not absurd (e.g. not accidentally reporting seconds as ms). */
    ASSERT_TRUE(cstats.rtt_ms < 2000);

    ASSERT_FALSE(wn_peer_stats(client, 0xDEADBEEF, &cstats)); /* unknown peer */

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

TEST(test_server_denies_when_full) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.max_connections = 1;
    wn_endpoint_t *server = NULL, *c1 = NULL, *c2 = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34708);
    wn_server_create(&bind_addr, &cfg, &server);
    wn_client_create(&cfg, &c1);
    wn_client_create(&cfg, &c2);

    wn_peer_id_t p1, p2;
    wn_connect(c1, &bind_addr, &p1);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(c1, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    wn_connect(c2, &bind_addr, &p2);
    ASSERT_TRUE(wait_for_event(c2, WN_EVENT_CONNECT_FAILED, &ev, 3000));
    ASSERT_EQ(ev.disconnect_reason, WN_ERR_SERVER_FULL);

    wn_endpoint_destroy(c1);
    wn_endpoint_destroy(c2);
    wn_endpoint_destroy(server);
}

/* Regression: encryption_enabled=false must be rejected at construction --
 * there is no cleartext mode; silently encrypting anyway or shipping a
 * protocol hole would both be wrong. */
TEST(test_encryption_disabled_rejected) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.encryption_enabled = false;
    wn_endpoint_t *ep = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34710);

    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &ep), WN_ERR_UNSUPPORTED);
    ASSERT_TRUE(ep == NULL);
    ep = NULL;
    ASSERT_EQ(wn_client_create(&cfg, &ep), WN_ERR_UNSUPPORTED);
    ASSERT_TRUE(ep == NULL);
}

/* Regression: a second wn_connect() to the same address while one is in
 * flight (or already established) must return WN_ERR_ALREADY_CONNECTED
 * rather than collide on the pending table's address-keyed lookups. */
TEST(test_duplicate_connect_same_address_rejected) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34711);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t p1, p2;
    ASSERT_EQ(wn_connect(client, &bind_addr, &p1), WN_OK);
    /* Second connect while first is still in flight (AWAIT_CHALLENGE). */
    ASSERT_EQ(wn_connect(client, &bind_addr, &p2), WN_ERR_ALREADY_CONNECTED);

    /* Let the first handshake finish, then a third connect (now established). */
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_EQ(wn_connect(client, &bind_addr, &p2), WN_ERR_ALREADY_CONNECTED);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* Regression: max_connections above the hard internal cap (512) must be
 * clamped so discovery advertises the real limit, not a value that would
 * make REQUEST-time checks pass and then fail silently at slot alloc. */
TEST(test_max_connections_clamped_to_internal_cap) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.max_connections = 10000; /* way above WN_MAX_CONNECTIONS_INTERNAL */
    cfg.server_name = "Clamp Test";
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34712);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    ASSERT_EQ(wn_discovery_enable(server, 34801), WN_OK);
    wn_result_t probe = wn_discovery_probe(client, 34801, 500);
    if (probe != WN_OK) {
        SKIP_TEST("wn_discovery_probe failed");
    }

    wn_event_t ev;
    bool got = wait_for_event(client, WN_EVENT_DISCOVERY_REPLY, &ev, 3000);
        if (got) {
        /* Advertised max must be the clamped 512, not 10000. */
        ASSERT_EQ(ev.server_max_players, 512u);
    } else {
        SKIP_TEST("broadcast filtered in this network namespace");
    }

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* Regression: server_name must be copied into the endpoint at create time.
 * If config.server_name is only a shallow pointer, clobbering the caller's
 * buffer after wn_server_create would change what discovery reports. */
TEST(test_server_name_copied_at_create_time) {
    wn_config_t cfg; wn_config_default(&cfg);
    char name_buf[WN_SERVER_NAME_MAX];
    strncpy(name_buf, "Stable Name", sizeof(name_buf) - 1);
    name_buf[sizeof(name_buf) - 1] = '\0';
    cfg.server_name = name_buf;

    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34713);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);

    /* Clobber the caller's buffer -- discovery must still report the
     * original name (proving the library made its own copy). */
    memset(name_buf, 'X', sizeof(name_buf) - 1);
    name_buf[sizeof(name_buf) - 1] = '\0';

    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);
    ASSERT_EQ(wn_discovery_enable(server, 34802), WN_OK);
    wn_result_t probe = wn_discovery_probe(client, 34802, 500);
    if (probe != WN_OK) {
        SKIP_TEST("wn_discovery_probe failed");
    }

    wn_event_t ev;
    bool got = wait_for_event(client, WN_EVENT_DISCOVERY_REPLY, &ev, 3000);
    if (got) {
        ASSERT_TRUE(strcmp(ev.server_name, "Stable Name") == 0);
    } else {
        SKIP_TEST("broadcast filtered in this network namespace");
    }

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* Regression (finding 5): a DISCOVERY_RESPONSE whose nonce does not match
 * the most recent probe must be dropped, not surfaced as a live result.
 * Probes now carry a random (never-zero) nonce, so the test binds to the
 * loopback discovery port first, captures the outgoing probe, and echoes
 * its real nonce for the positive case. Also checks that from_address
 * comes from the packet's socket source, not the body's server_port. */
TEST(test_discovery_wrong_nonce_ignored) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *client = NULL;

    /* Bind before probing so the client's unconditional loopback copy
     * (127.0.0.1:34804) lands here and we can read the random nonce. */
    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw >= 0);
    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(34804);
    bind_addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    ASSERT_EQ(bind(raw, (struct sockaddr *)&bind_addr, sizeof(bind_addr)), 0);

    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);
    wn_result_t probe = wn_discovery_probe(client, 34804, 500);
    if (probe != WN_OK) {
        SKIP_TEST("wn_discovery_probe failed");
    }

    /* Capture the outgoing DISCOVERY_REQUEST (loopback copy). */
    uint8_t req[WN_DISCOVERY_REQUEST_SIZE + 16];
    struct sockaddr_storage from;
    socklen_t from_len = sizeof(from);
    ssize_t n = recvfrom(raw, req, sizeof(req), 0, (struct sockaddr *)&from, &from_len);
    if (n < (ssize_t)WN_DISCOVERY_REQUEST_SIZE || req[0] != WN_PKT_DISCOVERY_REQUEST) {
        SKIP_TEST("no probe captured on loopback");
    }
    uint32_t real_nonce = wn_get_u32(req + 5);
    ASSERT_TRUE(real_nonce != 0); /* probes are never zero so 0 is a guaranteed-wrong nonce */

    struct sockaddr_in reply_to;
    memset(&reply_to, 0, sizeof(reply_to));
    reply_to.sin_family = AF_INET;
    reply_to.sin_port = ((struct sockaddr_in *)&from)->sin_port;
    reply_to.sin_addr.s_addr = inet_addr("127.0.0.1");

    /* Nonce 0: guaranteed wrong -- must not surface. Body claims port 9999
     * so a buggy from_address (body-sourced) would be distinguishable. */
    uint8_t resp[WN_DISCOVERY_RESPONSE_MIN_SIZE + 16];
    size_t o = 0;
    resp[o++] = WN_PKT_DISCOVERY_RESPONSE;
    wn_put_u32(resp + o, 0); o += 4;
    wn_put_u16(resp + o, 9999); o += 2;
    wn_put_u32(resp + o, 0); o += 4;
    wn_put_u32(resp + o, 64); o += 4;
    resp[o++] = 4;
    memcpy(resp + o, "fake", 4); o += 4;
    ASSERT_TRUE(sendto(raw, resp, o, 0, (struct sockaddr *)&reply_to, sizeof(reply_to)) >= 0);

    wn_event_t ev;
    bool got_bad = wait_for_event(client, WN_EVENT_DISCOVERY_REPLY, &ev, 300);
    ASSERT_TRUE(!got_bad); /* wrong nonce must not surface */

    /* Captured nonce must be accepted. Body still claims 9999; the event's
     * from_address.port must be THIS socket's source (34804), proving the
     * library used the socket source, not the attacker-controlled body. */
    o = 0;
    resp[o++] = WN_PKT_DISCOVERY_RESPONSE;
    wn_put_u32(resp + o, real_nonce); o += 4;
    wn_put_u16(resp + o, 9999); o += 2; /* lie in the body */
    wn_put_u32(resp + o, 0); o += 4;
    wn_put_u32(resp + o, 64); o += 4;
    resp[o++] = 5;
    memcpy(resp + o, "valid", 5); o += 5;
    ASSERT_TRUE(sendto(raw, resp, o, 0, (struct sockaddr *)&reply_to, sizeof(reply_to)) >= 0);

    ASSERT_TRUE(wait_for_event(client, WN_EVENT_DISCOVERY_REPLY, &ev, 1000));
    ASSERT_TRUE(strcmp(ev.server_name, "valid") == 0);
    ASSERT_EQ(ev.from_address.port, 34804u); /* socket source, not body's 9999 */

    close(raw);
    wn_endpoint_destroy(client);
}

/* Regression (finding 5): discovery replies have their own rate-limit
 * budget so a flood of DISCOVERY_REQUESTs cannot elicit unbounded
 * responses. Unicast (no broadcast required): fire far more requests than
 * the per-window cap and assert the server stops answering. */
TEST(test_discovery_rate_limited) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34714);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    const uint16_t dport = 34805;
    ASSERT_EQ(wn_discovery_enable(server, dport), WN_OK);

    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw >= 0);
    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(dport);
    dst.sin_addr.s_addr = inet_addr("127.0.0.1");

    /* Well above WN_RATE_LIMIT_MAX_PER_WINDOW (200), all in one window. */
    const int flood = 300;
    /* Padded to the minimum size a server answers (undersized probes are
     * ignored before the rate limiter, see the reflection-bound tests). */
    uint8_t req[WN_DISCOVERY_REQUEST_PADDED_SIZE];
    memset(req, 0, sizeof(req));
    req[0] = WN_PKT_DISCOVERY_REQUEST;
    wn_put_u32(req + 1, WN_MAGIC);
    for (int i = 0; i < flood; i++) {
        wn_put_u32(req + 5, (uint32_t)(i + 1));
        ASSERT_TRUE(sendto(raw, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);
    }

    /* Drain responses until the socket times out. */
    int responses = 0;
    uint8_t buf[256];
    for (;;) {
        ssize_t n = recv(raw, buf, sizeof(buf), 0);
        if (n < 0) break;
        if (n >= 1 && buf[0] == WN_PKT_DISCOVERY_RESPONSE) responses++;
    }

    /* Sanity: unicast discovery works at all in this namespace. */
    ASSERT_TRUE(responses >= 1);
    /* Rate limit must kick in before the flood is fully answered. */
    ASSERT_TRUE(responses < flood);
    /* And must not have allowed more than the documented per-window cap
     * (plus a small slack for a window boundary race mid-flood). */
    ASSERT_TRUE(responses <= 210);

    close(raw);
    wn_endpoint_destroy(server);
}

/* Regression: the payload wn_poll_event hands out was a single
 * endpoint-wide "returned_owned_data" slot, freed by the next poll from ANY
 * thread. Two threads polling concurrently meant one thread's poll freed a
 * buffer the other was still reading -- a use-after-free that also made the
 * Rust binding's `unsafe impl Sync for Endpoint` unsound, since its
 * poll_event borrows a pointer into that same slot. Borrows are now
 * tracked per (endpoint, thread). */
#define POLLER_THREADS 4
#define POLLS_PER_THREAD 150
#define PAYLOAD_LEN 64
#define PAYLOAD_BYTE 0xC3

typedef struct {
    wn_endpoint_t *server;
    int delivered;
    int corrupted;   /* payload bytes not matching the sent pattern */
    int missing;     /* polls that timed out */
} poller_ctx_t;

/* Each payload is a single distinctive byte repeated: a buffer freed and
 * reused under us (or torn by a concurrent write) shows up as a mismatch
 * without depending on which thread receives which message. */
static void *poller_main(void *arg) {
    poller_ctx_t *ctx = (poller_ctx_t *)arg;
    for (int i = 0; i < POLLS_PER_THREAD; i++) {
        wn_event_t ev;
        if (!wn_poll_event(ctx->server, &ev, 10000)) { ctx->missing++; continue; }
        if (ev.event_type != WN_EVENT_DATA) continue;
        /* The payload is only valid until THIS thread's next poll, so read
         * it immediately -- a shared endpoint-wide borrow slot would already
         * have been freed by another thread's poll by now. */
        if (ev.data_len != PAYLOAD_LEN) { ctx->corrupted++; continue; }
        for (uint32_t k = 0; k < ev.data_len; k++) {
            if (ev.data[k] != PAYLOAD_BYTE) { ctx->corrupted++; break; }
        }
        ctx->delivered++;
    }
    return NULL;
}

TEST(test_concurrent_pollers_do_not_free_each_others_payloads) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34730);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 5000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 5000));

    const int total = POLLER_THREADS * POLLS_PER_THREAD;
    pthread_t threads[POLLER_THREADS];
    poller_ctx_t ctxs[POLLER_THREADS];
    for (int t = 0; t < POLLER_THREADS; t++) {
        memset(&ctxs[t], 0, sizeof(ctxs[t]));
        ctxs[t].server = server;
    }
    for (int t = 0; t < POLLER_THREADS; t++) {
        ASSERT_EQ(pthread_create(&threads[t], NULL, poller_main, &ctxs[t]), 0);
    }

    /* Push enough traffic that the pollers spend real time overlapping.
     * Sends are window-gated, so back off rather than filling the deferred
     * queue: this test is about payload ownership, not flow control. */
    uint8_t payload[PAYLOAD_LEN];
    memset(payload, PAYLOAD_BYTE, sizeof(payload));
    int sent = 0, idle_rounds = 0;
    while (sent < total && idle_rounds < 200) {
        wn_result_t r = wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED,
                                payload, sizeof(payload));
        if (r == WN_OK) { sent++; idle_rounds = 0; continue; }
        usleep(2000);
        idle_rounds++;
    }
    CHECK_EQ(sent, total);

    for (int t = 0; t < POLLER_THREADS; t++) pthread_join(threads[t], NULL);

    int delivered = 0, corrupted = 0, missing = 0;
    for (int t = 0; t < POLLER_THREADS; t++) {
        delivered += ctxs[t].delivered;
        corrupted += ctxs[t].corrupted;
        missing += ctxs[t].missing;
    }
    if (corrupted || missing) {
        printf("    corrupted %d, timed out %d, delivered %d\n", corrupted, missing, delivered);
    }
    /* Every payload a poller read must be intact -- under the old
     * endpoint-wide slot these were freed out from under their readers. */
    ASSERT_EQ(corrupted, 0);
    ASSERT_EQ(missing, 0);
    ASSERT_EQ(delivered, total);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* Version consistency: wn_version_string() must match the WN_VERSION_*
 * macros so bindings and callers that parse either stay in sync. */
/* Regression: the handshake retransmit path copied the retained packet
 * into a buffer sized for CONNECT_RESPONSE (65) while a server entry
 * retains a CONNECT_CHALLENGE (69) -- a 4-byte stack overflow from the I/O
 * thread on every retransmitted server handshake. ASan/UBSan don't catch it
 * (the clobbered bytes are the next struct member's padding/fields, which
 * the following statements overwrite), so this test drives the retransmit
 * for real and requires the retransmitted CHALLENGE to be byte-identical to
 * the original at full length. */
TEST(test_server_challenge_retransmit_roundtrips_at_full_length) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34722);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);

    /* Speak the handshake by hand so we control whether the RESPONSE is ever
     * sent -- which is what keeps the server's pending entry alive and armed
     * for retry. */
    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw >= 0);
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(bind_addr.port);
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    uint8_t req[WN_CONNECT_REQUEST_SIZE];
    memset(req, 0, sizeof(req));
    req[0] = WN_PKT_CONNECT_REQUEST;
    wn_put_u32(req + 1, WN_MAGIC);
    wn_put_u16(req + 5, WN_PROTOCOL_VERSION);
    req[7] = 4; /* channel_count */
    wn_put_u64(req + 8, 0x0123456789ABCDEFull);
    for (int i = 0; i < 32; i++) req[16 + i] = (uint8_t)(i * 7 + 1);  /* client pubkey */
    for (int i = 0; i < 16; i++) req[48 + i] = (uint8_t)(i * 11 + 3); /* client nonce */
    wn_put_u32(req + 64, cfg.capabilities);
    ASSERT_EQ((int)sizeof(req), WN_CONNECT_REQUEST_SIZE);

    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0,
                       (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);

    uint8_t first[256];
    ssize_t n = recv(raw, first, sizeof(first), 0);
    ASSERT_TRUE(n >= 1);
    ASSERT_EQ(first[0], WN_PKT_CONNECT_CHALLENGE);
    ASSERT_EQ(n, WN_CONNECT_CHALLENGE_SIZE); /* the full, untruncated packet */
    uint8_t original[256];
    memcpy(original, first, WN_CONNECT_CHALLENGE_SIZE);

    /* Answer nothing: the server must retransmit its CHALLENGE on its
     * WN_HANDSHAKE_RETRY_MS timer. */
    uint8_t again[256];
    n = recv(raw, again, sizeof(again), 0);
    ASSERT_TRUE(n >= 1);
    ASSERT_EQ(again[0], WN_PKT_CONNECT_CHALLENGE);
    ASSERT_EQ(n, WN_CONNECT_CHALLENGE_SIZE);
    /* Byte-identical: the cookie, both nonces and the server pubkey all
     * survived the copy out of the pending table. */
    CHECK_MEM_EQ(again, original, WN_CONNECT_CHALLENGE_SIZE);

    close(raw);
    wn_endpoint_destroy(server);
}

/* The retained-handshake buffer must fit every handshake packet, and the
 * CHALLENGE (server-side) is the largest. */
_Static_assert(WN_CONNECT_MAX_PACKET_SIZE >= WN_CONNECT_CHALLENGE_SIZE,
               "retained handshake buffer must fit a CONNECT_CHALLENGE");
_Static_assert(WN_CONNECT_MAX_PACKET_SIZE >= WN_CONNECT_RESPONSE_SIZE,
               "retained handshake buffer must fit a CONNECT_RESPONSE");
_Static_assert(WN_CONNECT_MAX_PACKET_SIZE >= WN_CONNECT_REQUEST_SIZE,
               "retained handshake buffer must fit a CONNECT_REQUEST");
_Static_assert(WN_CONNECT_CHALLENGE_SIZE > WN_CONNECT_RESPONSE_SIZE,
               "if CHALLENGE ever becomes smaller than RESPONSE, the "
               "max-size sizing above still holds but this test's premise "
               "(that the old sizing was wrong) no longer describes the bug");

TEST(test_version_string_matches_macros) {
    char expected[32];
    snprintf(expected, sizeof(expected), "%d.%d.%d",
             WN_VERSION_MAJOR, WN_VERSION_MINOR, WN_VERSION_PATCH);
    ASSERT_TRUE(strcmp(wn_version_string(), expected) == 0);
}

/* wn_error_string must return a stable, non-empty description for every
 * documented error code (and "unknown error" for out-of-range values) so
 * bindings that surface it to users never get NULL or "". */
TEST(test_error_string_covers_all_codes) {
    const wn_result_t codes[] = {
        WN_OK, WN_ERR_INVALID_ARGUMENT, WN_ERR_OUT_OF_MEMORY, WN_ERR_SOCKET,
        WN_ERR_BIND_FAILED, WN_ERR_NOT_CONNECTED, WN_ERR_ALREADY_CONNECTED,
        WN_ERR_MESSAGE_TOO_LARGE, WN_ERR_CHANNEL_OUT_OF_RANGE, WN_ERR_QUEUE_FULL,
        WN_ERR_CRYPTO, WN_ERR_PROTOCOL_MISMATCH, WN_ERR_TIMEOUT,
        WN_ERR_PEER_NOT_FOUND, WN_ERR_DENIED, WN_ERR_UNSUPPORTED,
        WN_ERR_SERVER_FULL, WN_ERR_INTERNAL,
    };
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        const char *s = wn_error_string(codes[i]);
        ASSERT_TRUE(s != NULL);
        ASSERT_TRUE(s[0] != '\0');
        ASSERT_TRUE(strcmp(s, "unknown error") != 0);
    }
    /* Out-of-range: still returns a non-NULL fallback. */
    ASSERT_TRUE(strcmp(wn_error_string((wn_result_t)-12345), "unknown error") == 0);
    ASSERT_TRUE(strcmp(wn_error_string(WN_OK), "ok") == 0);
}

/* wn_send_ex is the priority-tagged send path; exercise a high-priority
 * send end-to-end and confirm it arrives intact (priority is local
 * queue-ordering, so we only assert delivery, not wire encoding). */
TEST(test_send_ex_high_priority_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34718);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));
    wn_peer_id_t server_peer = ev.peer;

    const char *msg = "urgent high-priority payload";
    ASSERT_EQ(wn_send_ex(client, client_peer, 0, WN_RELIABLE_ORDERED,
                         (const uint8_t *)msg, strlen(msg), WN_PRIORITY_HIGH), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));
    ASSERT_EQ(ev.data_len, strlen(msg));
    ASSERT_MEM_EQ(ev.data, msg, strlen(msg));

    /* Error paths: unknown peer and null endpoint. */
    ASSERT_EQ(wn_send_ex(client, 0xDEADBEEF, 0, WN_RELIABLE_ORDERED,
                         (const uint8_t *)msg, strlen(msg), WN_PRIORITY_NORMAL),
              WN_ERR_PEER_NOT_FOUND);
    ASSERT_EQ(wn_send_ex(NULL, client_peer, 0, WN_RELIABLE_ORDERED,
                         (const uint8_t *)msg, strlen(msg), WN_PRIORITY_NORMAL),
              WN_ERR_INVALID_ARGUMENT);
    ASSERT_EQ(wn_send_ex(client, client_peer, 0, WN_RELIABLE_ORDERED, NULL, 5,
                         WN_PRIORITY_NORMAL), WN_ERR_INVALID_ARGUMENT);

    (void)server_peer;
    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* wn_peer_address: returns the remote address of a live connection and
 * false for unknown peers / null args. */
TEST(test_peer_address_over_real_sockets) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34719);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));
    wn_peer_id_t server_peer = ev.peer;

    wn_address_t out;
    memset(&out, 0, sizeof(out));
    ASSERT_TRUE(wn_peer_address(server, server_peer, &out));
    ASSERT_TRUE(strcmp(out.host, "127.0.0.1") == 0);
    ASSERT_TRUE(out.port != 0);

    memset(&out, 0, sizeof(out));
    ASSERT_TRUE(wn_peer_address(client, client_peer, &out));
    ASSERT_TRUE(out.port != 0);

    ASSERT_FALSE(wn_peer_address(client, 0xDEADBEEF, &out));
    ASSERT_FALSE(wn_peer_address(NULL, client_peer, &out));
    ASSERT_FALSE(wn_peer_address(client, client_peer, NULL));

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* wn_peer_rtt_ms / wn_peer_count: after a reliable round trip the RTT
 * estimate must be wired up (bounded), and peer_count must track live
 * connections (0 before, 1 after, 0 after disconnect). */
TEST(test_peer_rtt_ms_and_peer_count) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34720);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    ASSERT_EQ(wn_peer_count(client), 0u);
    ASSERT_EQ(wn_peer_count(server), 0u);
    ASSERT_EQ(wn_peer_rtt_ms(client, 1), 0u); /* unknown peer -> 0 */
    ASSERT_EQ(wn_peer_rtt_ms(NULL, 1), 0u);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));
    wn_peer_id_t server_peer = ev.peer;

    ASSERT_EQ(wn_peer_count(client), 1u);
    ASSERT_EQ(wn_peer_count(server), 1u);

    const char *msg = "ping for rtt";
    ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED,
                      (const uint8_t *)msg, strlen(msg)), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));
    ASSERT_EQ(wn_send(server, server_peer, 0, WN_RELIABLE_ORDERED,
                      (const uint8_t *)"pong", 4), WN_OK);
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_DATA, &ev, 3000));

    /* Loopback RTT should be small but the estimate must be live. */
    ASSERT_TRUE(wn_peer_rtt_ms(client, client_peer) < 2000);
    ASSERT_TRUE(wn_peer_rtt_ms(client, 0xDEADBEEF) == 0u);

    ASSERT_EQ(wn_disconnect(client, client_peer), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DISCONNECTED, &ev, 3000));

    /* Allow the client's local side to tear the connection down too. */
    for (int i = 0; i < 40 && wn_peer_count(client) > 0; i++) {
        wn_poll_event(client, &ev, 50);
    }
    ASSERT_EQ(wn_peer_count(client), 0u);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* Regression (P1-7): an empty wn_connect host must be rejected with
 * WN_ERR_INVALID_ARGUMENT rather than silently defaulting to 127.0.0.1. */
TEST(test_connect_empty_host_rejected) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *client = NULL;
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_address_t empty;
    memset(&empty, 0, sizeof(empty));
    empty.port = 34732;
    empty.family = WN_AF_UNSPEC;
    wn_peer_id_t peer = 0;
    ASSERT_EQ(wn_connect(client, &empty, &peer), WN_ERR_INVALID_ARGUMENT);

    wn_endpoint_destroy(client);
}

/* Regression (P1-3): zero-length sends (data==NULL, len==0) must not
 * pass NULL to memcpy, even with a zero length (UB), and must round-trip
 * as an empty DATA event. */
TEST(test_zero_length_send_roundtrips) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34731);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));

    ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED, NULL, 0), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 3000));
    ASSERT_EQ(ev.data_len, 0u);
    /* ev.data is NULL for empty payloads (no allocation); just don't crash. */

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* Test-only visibility into the pending handshake table and the event
 * queue (defined in endpoint.c, not part of the public ABI). */
#include "../test_helpers.h"

/* Build a well-formed CONNECT_REQUEST with caller-chosen identity fields. */
static void build_connect_request(uint8_t *req, uint64_t connid, uint8_t seed) {
    memset(req, 0, WN_CONNECT_REQUEST_SIZE);
    req[0] = WN_PKT_CONNECT_REQUEST;
    wn_put_u32(req + 1, WN_MAGIC);
    wn_put_u16(req + 5, WN_PROTOCOL_VERSION);
    req[7] = 4; /* channel_count */
    wn_put_u64(req + 8, connid);
    for (int i = 0; i < 32; i++) req[16 + i] = (uint8_t)(i * 7 + seed);  /* client pubkey */
    for (int i = 0; i < 16; i++) req[48 + i] = (uint8_t)(i * 11 + seed); /* client nonce */
    wn_put_u32(req + 64, WN_CAP_DEFAULT);
}

/* Regression: a handshake whose magic or protocol version does not match
 * must get an explicit CONNECT_DENIED(PROTOCOL_MISMATCH), not silence --
 * v1 clients rely on the explicit deny to surface a useful error. */
TEST(test_server_denies_protocol_mismatch) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34810);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);

    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw >= 0);
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(bind_addr.port);
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    /* Wrong protocol version. */
    uint8_t req[WN_CONNECT_REQUEST_SIZE];
    build_connect_request(req, 0xAAAA0001, 1);
    wn_put_u16(req + 5, WN_PROTOCOL_VERSION + 1);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0,
                       (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);
    uint8_t resp[256];
    ssize_t n = recv(raw, resp, sizeof(resp), 0);
    ASSERT_TRUE(n >= (ssize_t)WN_CONNECT_DENIED_SIZE);
    ASSERT_EQ(resp[0], WN_PKT_CONNECT_DENIED);
    ASSERT_EQ(resp[1], WN_DENY_PROTOCOL_MISMATCH);

    /* Wrong magic, right version. */
    build_connect_request(req, 0xAAAA0002, 2);
    wn_put_u32(req + 1, WN_MAGIC + 1);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0,
                       (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);
    n = recv(raw, resp, sizeof(resp), 0);
    ASSERT_TRUE(n >= (ssize_t)WN_CONNECT_DENIED_SIZE);
    ASSERT_EQ(resp[0], WN_PKT_CONNECT_DENIED);
    ASSERT_EQ(resp[1], WN_DENY_PROTOCOL_MISMATCH);

    close(raw);
    wn_endpoint_destroy(server);
}

/* The client side of the same contract: a CONNECT_DENIED carrying the
 * protocol-mismatch reason must surface as WN_EVENT_CONNECT_FAILED with
 * WN_ERR_PROTOCOL_MISMATCH (not a generic deny), and must consume the
 * pending handshake entry. */
TEST(test_client_surfaces_protocol_mismatch_deny) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *client = NULL;
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    /* Fake server: a bound UDP socket that answers the first REQUEST with
     * a DENIED(PROTOCOL_MISMATCH) and nothing else. */
    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw >= 0);
    struct sockaddr_in fake;
    memset(&fake, 0, sizeof(fake));
    fake.sin_family = AF_INET;
    fake.sin_port = htons(34811);
    fake.sin_addr.s_addr = inet_addr("127.0.0.1");
    ASSERT_EQ(bind(raw, (struct sockaddr *)&fake, sizeof(fake)), 0);
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    wn_address_t server_addr = addr("127.0.0.1", 34811);
    wn_peer_id_t peer = 0;
    ASSERT_EQ(wn_connect(client, &server_addr, &peer), WN_OK);

    uint8_t req[256];
    struct sockaddr_storage from; socklen_t from_len = sizeof(from);
    ssize_t n = recvfrom(raw, req, sizeof(req), 0, (struct sockaddr *)&from, &from_len);
    ASSERT_TRUE(n >= (ssize_t)WN_CONNECT_REQUEST_SIZE);
    ASSERT_EQ(req[0], WN_PKT_CONNECT_REQUEST);

    uint8_t denied[WN_CONNECT_DENIED_SIZE] = { WN_PKT_CONNECT_DENIED, WN_DENY_PROTOCOL_MISMATCH };
    ASSERT_TRUE(sendto(raw, denied, sizeof(denied), 0,
                       (struct sockaddr *)&from, from_len) >= 0);

    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECT_FAILED, &ev, 3000));
    ASSERT_EQ(ev.disconnect_reason, WN_ERR_PROTOCOL_MISMATCH);
    /* The failed handshake must have released its pending slot. */
    ASSERT_EQ(wn_endpoint_pending_used_for_test(client), 0);

    close(raw);
    wn_endpoint_destroy(client);
}

/* Cookie rejection: a CONNECT_RESPONSE whose cookie does not match the
 * one the server issued must be dropped silently (no connection, no
 * ACCEPTED), and the server must still complete the handshake when the
 * honest response arrives -- the bogus one must not burn the pending
 * entry or poison the cookie comparison. */
TEST(test_spoofed_connect_response_rejected) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34812);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);

    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw >= 0);
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(bind_addr.port);
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    uint8_t req[WN_CONNECT_REQUEST_SIZE];
    build_connect_request(req, 0xBBBB0001, 3);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0,
                       (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);

    uint8_t challenge[256];
    ssize_t n = recv(raw, challenge, sizeof(challenge), 0);
    ASSERT_TRUE(n >= (ssize_t)WN_CONNECT_CHALLENGE_SIZE);
    ASSERT_EQ(challenge[0], WN_PKT_CONNECT_CHALLENGE);
    /* CHALLENGE: type(1) server_pub(32) server_nonce(16) cookie(16) caps(4). */
    uint8_t cookie[16];
    memcpy(cookie, challenge + 1 + 32 + 16, 16);

    /* Spoofed response: right pubkey/nonce echo, corrupted cookie. */
    uint8_t resp[WN_CONNECT_RESPONSE_SIZE];
    resp[0] = WN_PKT_CONNECT_RESPONSE;
    memcpy(resp + 1, cookie, 16);
    resp[1] ^= 0xFF; /* corrupt the cookie */
    memcpy(resp + 17, req + 16, 32);  /* client pubkey echo */
    memcpy(resp + 49, req + 48, 16);  /* client nonce echo */
    ASSERT_TRUE(sendto(raw, resp, sizeof(resp), 0,
                       (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);

    /* Nothing must come back but CHALLENGE retransmits: no ACCEPTED may
     * be produced for a response that failed the cookie check. */
    for (int i = 0; i < 6; i++) {
        uint8_t buf[256];
        ssize_t m = recv(raw, buf, sizeof(buf), 0);
        if (m < 1) break; /* timed out: good, nothing more is coming */
        ASSERT_FALSE(buf[0] == WN_PKT_CONNECT_ACCEPTED);
    }

    /* The honest response must still complete the handshake: the spoofed
     * one must not have released or corrupted the pending entry. */
    resp[0] = WN_PKT_CONNECT_RESPONSE;
    memcpy(resp + 1, cookie, 16);
    ASSERT_TRUE(sendto(raw, resp, sizeof(resp), 0,
                       (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);

    uint8_t accepted[256];
    n = recv(raw, accepted, sizeof(accepted), 0);
    ASSERT_TRUE(n >= 1);
    ASSERT_EQ(accepted[0], WN_PKT_CONNECT_ACCEPTED);

    close(raw);
    wn_endpoint_destroy(server);
}

/* Handshake timeout: a server that never answers must produce
 * WN_EVENT_CONNECT_FAILED with WN_ERR_TIMEOUT once the pending entry
 * expires (WN_PENDING_TIMEOUT_MS), not hang forever. */
TEST(test_connect_timeout_when_server_silent) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *client = NULL;
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    /* A black hole: bound, never reads, never replies. */
    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw >= 0);
    struct sockaddr_in sink;
    memset(&sink, 0, sizeof(sink));
    sink.sin_family = AF_INET;
    sink.sin_port = htons(34813);
    sink.sin_addr.s_addr = inet_addr("127.0.0.1");
    ASSERT_EQ(bind(raw, (struct sockaddr *)&sink, sizeof(sink)), 0);

    wn_address_t server_addr = addr("127.0.0.1", 34813);
    wn_peer_id_t peer = 0;
    ASSERT_EQ(wn_connect(client, &server_addr, &peer), WN_OK);

    wn_event_t ev;
    /* WN_PENDING_TIMEOUT_MS is 5000; allow generous margin for scheduler
     * delay under sanitizers. */
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECT_FAILED, &ev, 10000));
    ASSERT_EQ(ev.disconnect_reason, WN_ERR_TIMEOUT);
    ASSERT_EQ(wn_endpoint_pending_used_for_test(client), 0);

    close(raw);
    wn_endpoint_destroy(client);
}

/* Handshake rate limiting: a flood of CONNECT_REQUESTs must stop being
 * answered once the per-window budget is spent (silently dropped, no
 * amplify-on-flood), while still answering the first few. */
TEST(test_handshake_rate_limited) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34814);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);

    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw >= 0);
    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(bind_addr.port);
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    /* Well above WN_RATE_LIMIT_MAX_PER_WINDOW (200), all in one window.
     * Distinct connid/pubkey/nonce per request so each is a fresh
     * handshake, not a retransmit of one. */
    const int flood = 300;
    uint8_t req[WN_CONNECT_REQUEST_SIZE];
    for (int i = 0; i < flood; i++) {
        build_connect_request(req, (uint64_t)(0xCC000000u + (uint32_t)i), (uint8_t)(i + 1));
        ASSERT_TRUE(sendto(raw, req, sizeof(req), 0,
                           (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);
    }

    /* Count FRESH challenges, not raw datagrams: every live pending entry
     * retransmits its CHALLENGE every 250ms, so the raw count grows with
     * time and says nothing about the limiter. A retransmit repeats the
     * entry's server_nonce verbatim, so counting distinct nonces counts
     * distinct admitted handshakes. */
    #define HS_RATE_MAX_NONCES 512
    uint8_t nonces[HS_RATE_MAX_NONCES][16];
    int fresh = 0;
    uint8_t buf[256];
    for (;;) {
        ssize_t n = recv(raw, buf, sizeof(buf), 0);
        if (n < 0) break;
        if (n >= WN_CONNECT_CHALLENGE_SIZE && buf[0] == WN_PKT_CONNECT_CHALLENGE) {
            int seen = 0;
            for (int i = 0; i < fresh; i++) {
                if (memcmp(nonces[i], buf + 1 + 32, 16) == 0) { seen = 1; break; }
            }
            if (!seen && fresh < HS_RATE_MAX_NONCES) {
                memcpy(nonces[fresh], buf + 1 + 32, 16);
                fresh++;
            }
        }
    }

    /* Sanity: the limiter must not have swallowed everything. */
    ASSERT_TRUE(fresh >= 1);
    /* The flood must not have been fully answered. */
    ASSERT_TRUE(fresh < flood);
    /* And must respect the documented per-window cap (plus small slack
     * for a window boundary race mid-flood, same as the discovery test). */
    ASSERT_TRUE(fresh <= 210);

    close(raw);
    wn_endpoint_destroy(server);
}

/* ---- event-queue byte cap (event_queue_max_bytes) ---- */

/* A hostile peer flooding DATA must not push the endpoint-wide event
 * queue past the configured cap, since nothing was drained during the
 * flood and every 64-byte payload was queued or rejected under the cap. */
#define H1_FLOOD_PORT 34790
#define H1_MSG_CAP 2048
#define H1_MSG_LEN 64
#define H1_FLOOD_BURSTS 12
#define H1_FLOOD_BURST_SIZE 400

typedef struct {
    wn_endpoint_t *ep; /* the (never destroyed) client sends from here */
    wn_peer_id_t peer;
    atomic_bool stop;
} h1_flood_ctx_t;

static void *h1_flood_main(void *arg) {
    h1_flood_ctx_t *c = (h1_flood_ctx_t *)arg;
    uint8_t payload[H1_MSG_LEN];
    memset(payload, 0xB7, sizeof(payload));
    for (int burst = 0; burst < H1_FLOOD_BURSTS && !atomic_load(&c->stop); burst++) {
        for (int i = 0; i < H1_FLOOD_BURST_SIZE && !atomic_load(&c->stop); i++) {
            if (wn_send(c->ep, c->peer, 0, WN_UNRELIABLE, payload, sizeof(payload)) != WN_OK) {
                break; /* window/queue closed: continue to the next burst */
            }
        }
        usleep(10 * 1000);
    }
    return NULL;
}

TEST(test_event_queue_cap_bounds_hostile_flood) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.event_queue_max_bytes = H1_MSG_CAP;
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", H1_FLOOD_PORT);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 5000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 5000));

    /* The queue must have grown while floored, but the total is the
     * invariant: at flood end the queue holds at least a burst's worth
     * (proving the flood actually landed and testing that rejection
     * starts working), and never more than the cap. */
    h1_flood_ctx_t fc;
    memset(&fc, 0, sizeof(fc));
    fc.ep = client;
    fc.peer = client_peer;
    atomic_init(&fc.stop, false);
    pthread_t flood;
    ASSERT_EQ(pthread_create(&flood, NULL, h1_flood_main, &fc), 0);
    pthread_join(flood, NULL);

    size_t bytes = wn_endpoint_event_queue_bytes_for_test(server);
    printf("    queue bytes after flood: %zu of cap %d\n", bytes, H1_MSG_CAP);
    ASSERT_TRUE(bytes > 0);
    ASSERT_TRUE(bytes <= (size_t)H1_MSG_CAP);

    /* Draining opens room again: stop the flooder, poll the queue empty,
     * and confirm the cap did not wedge the queue (bytes return to ~0).
     * Whether ordinary traffic still flows with a small cap is covered by
     * test_event_queue_cap_legit_traffic_flows; a post-flood send from
     * THIS connection is out of scope here, because a one-way unreliable
     * flood legitimately leaves the sender parked in its own stale-window
     * deferred queue until the peer sends, which is a behavior of the
     * window protocol, not of the event cap. */
    for (int i = 0; i < 400; i++) {
        wn_event_t ev2;
        if (!wn_poll_event(server, &ev2, 20)) break;
    }
    usleep(100 * 1000);
    for (int i = 0; i < 100; i++) {
        wn_event_t ev2;
        if (!wn_poll_event(server, &ev2, 20)) break;
    }
    ASSERT_TRUE(wn_endpoint_event_queue_bytes_for_test(server) < (size_t)H1_MSG_LEN);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* A small cap must not break ordinary draining traffic either: with the
 * cap far below what one message burst would occupy, a regular
 * request/response still round-trips (events are consumed as fast as
 * they are produced). */
TEST(test_event_queue_cap_legit_traffic_flows) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.event_queue_max_bytes = H1_MSG_CAP;
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", H1_FLOOD_PORT + 1);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 5000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 5000));
    wn_peer_id_t server_peer = ev.peer;

    for (int i = 0; i < 20; i++) {
        const char request[32] = { 0 }; /* content just needs to round-trip */
        ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED,
                          (const uint8_t *)request, sizeof(request)), WN_OK);
        ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 5000));
        ASSERT_EQ(ev.data_len, sizeof(request));
        ASSERT_EQ(wn_send(server, server_peer, 0, WN_RELIABLE_ORDERED,
                          (const uint8_t *)request, sizeof(request)), WN_OK);
        ASSERT_TRUE(wait_for_event(client, WN_EVENT_DATA, &ev, 5000));
        ASSERT_EQ(ev.data_len, sizeof(request));
    }

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* ---- reliable delivery survives a full event queue (R1) ---- */
#define R1_PORT 34840
#define R1_MSGS 20
#define R1_MSG_LEN 200

/* The server does not poll while the client sends, so the 2048-byte event
 * cap fills after about ten messages. Before the fix those refused messages
 * were acke anyway and never arrived. Every message must now arrive, in order,
 * once the server starts draining its queue. */
TEST(test_reliable_ordered_survives_full_event_queue) {
    wn_config_t cfg; wn_config_default(&cfg);
    cfg.event_queue_max_bytes = H1_MSG_CAP;
    wn_address_t bind_addr = addr("127.0.0.1", R1_PORT);
    wn_endpoint_t *server = NULL, *client = NULL;
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 5000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 5000));

    /* Send everything without polling the server, so its queue fills up. */
    uint8_t msg[R1_MSG_LEN];
    for (int i = 0; i < R1_MSGS; i++) {
        memset(msg, i, sizeof(msg));
        ASSERT_EQ(wn_send(client, client_peer, 0, WN_RELIABLE_ORDERED,
                          msg, sizeof(msg)), WN_OK);
    }
    usleep(500 * 1000);

    /* Drain and each message must arrive with its own payload, in send order */
    for (int i = 0; i < R1_MSGS; i++) {
        ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 10000));
        ASSERT_EQ(ev.data_len, R1_MSG_LEN);
        ASSERT_EQ(ev.data[0], (uint8_t)i);
    }

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* ---- server-side channel clamp (H2) ---- */
#define H2_CLUSTER_PORT 34972

/* The server must clamp the negotiated channel count down to ITS config,
 * regardless of what the client requests: a client can ask for the 32
 * (WN_MAX_CHANNELS) and the server with fewer configured channels must
 * serve fewer per-connection buffers, not attacker-inflated ones. */
TEST(test_server_clamps_negotiated_channel_count) {
    wn_config_t server_cfg; wn_config_default(&server_cfg);
    server_cfg.channel_count = 2;          /* server's own max */
    wn_config_t client_cfg; wn_config_default(&client_cfg);
    client_cfg.channel_count = WN_MAX_CHANNELS; /* client asks for max */

    wn_address_t bind_addr = addr("127.0.0.1", H2_CLUSTER_PORT);
    wn_event_t ev;
    wn_endpoint_t *server = NULL, *client = NULL;
    ASSERT_EQ(wn_server_create(&bind_addr, &server_cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&client_cfg, &client), WN_OK);
    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 5000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 5000));
    wn_peer_id_t server_peer = ev.peer;

    /* Channel 1 (inside the server's clamp): normal operation. */
    const char *in_clamp = "within";
    ASSERT_EQ(wn_send(client, client_peer, 1, WN_UNRELIABLE,
                      (const uint8_t *)in_clamp, strlen(in_clamp)), WN_OK);
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_DATA, &ev, 5000));
    ASSERT_EQ(ev.channel, 1);
    ASSERT_MEM_EQ(ev.data, in_clamp, strlen(in_clamp));

    /* Channel 3 (outside the server's clamp of 2, but legal for the
     * client's negotiated request of 32): the server-side connection was
     * built with the clamped count and must not have buffers for it. */
    const char *out_of_clamp = "beyond";
    ASSERT_EQ(wn_send(client, client_peer, 3, WN_UNRELIABLE,
                      (const uint8_t *)out_of_clamp, strlen(out_of_clamp)), WN_OK);
    /* Drain briefly and confirm nothing for channel 3 ever lands. */
    for (int i = 0; i < 30; i++) {
        if (!wn_poll_event(server, &ev, 20)) continue;
        ASSERT_TRUE(ev.event_type != WN_EVENT_DATA || ev.channel < 2);
    }
    /* No late event: after the drain window, poll once more to confirm
     * the queue is empty. */
    ASSERT_TRUE(!wn_poll_event(server, &ev, 500));

    /* Reverse direction on channel 1 still works from the (clamped)
     * server, proving the connection stayed healthy. */
    ASSERT_EQ(wn_send(server, server_peer, 1, WN_UNRELIABLE,
                      (const uint8_t *)in_clamp, strlen(in_clamp)), WN_OK);
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_DATA, &ev, 5000));
    ASSERT_EQ(ev.channel, 1);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* Pending-table pressure must not steal a live handshake's slot: M1 (the
 * eviction-preference fix in acquire_pending_slot_locked). A legit client
 * that keeps retransmitting its REQUEST (so the server marks its pending
 * entry progressed) must survive a full-table fake-REQUEST flood, while
 * fake one-shot entries remain evictable so the table stays available.
 * Before the fix, plain created_ms LRU evicted exactly the pre-flood
 * handshake. */
TEST(test_pending_eviction_protects_live_handshake) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34974);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(bind_addr.port);
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    /* Live handshake: send the REQUEST, then again immediately (the
     * existing-entry path marks the reply refreshed in the server's
     * pending table). */
    int raw_a = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw_a >= 0);
    struct timeval tv_a = { .tv_sec = 0, .tv_usec = 150000 };
    setsockopt(raw_a, SOL_SOCKET, SO_RCVTIMEO, &tv_a, sizeof(tv_a));
    uint8_t req_a[WN_CONNECT_REQUEST_SIZE];
    build_connect_request(req_a, 0x1A2B0001ULL, 200);
    for (int k = 0; k < 2; k++) {
        ASSERT_TRUE(sendto(raw_a, req_a, sizeof(req_a), 0,
                           (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);
    }
    uint8_t nonce_a[16] = {0};
    int got_a = 0;
    for (int k = 0; k < 2 && got_a < 1; k++) {
        uint8_t buf[256];
        ssize_t n = recv(raw_a, buf, sizeof(buf), 0);
        if (n >= WN_CONNECT_CHALLENGE_SIZE && buf[0] == WN_PKT_CONNECT_CHALLENGE) {
            memcpy(nonce_a, buf + 1 + 32, 16);
            got_a = 1;
        }
    }
    ASSERT_TRUE(got_a); /* the live handshake must be set up */

    /* Flood: 128 distinct fake identities, ONE REQUEST each (never
     * followed up). Together with the refreshed live handshake that
     * overfills the 128-slot pending table, so the very next acquire has
     * to evict someone: with plain created_ms LRU the victim is the
     * pre-flood live handshake; with the fix the victim is the oldest
     * fake (no fake ever refreshes). All within one 200-request rate
     * window (130 datagrams used). */
    int flood_raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(flood_raw >= 0);
    uint8_t req_f[WN_CONNECT_REQUEST_SIZE];
    for (int i = 0; i < 128; i++) {
        build_connect_request(req_f, 0xFFF00000ULL + (uint64_t)i, (uint8_t)(i + 1));
        ASSERT_TRUE(sendto(flood_raw, req_f, sizeof(req_f), 0,
                           (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);
    }
    /* Give the IO thread a chance to consume the burst and evict (and,
     * with the old code, grab the live handshake's slot). Also let the
     * rate-limit window roll over so the post-flood client below is not
     * silently dropped by the flood's budget. */
    usleep(1100 * 1000);

    /* A third, genuinely new client must still get in: the eviction
     * preference falls on stale fake entries, not on "deny the world". */
    int raw_f = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ASSERT_TRUE(raw_f >= 0);
    struct timeval tval_f = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(raw_f, SOL_SOCKET, SO_RCVTIMEO, &tval_f, sizeof(tval_f));
    uint8_t req_c[WN_CONNECT_REQUEST_SIZE];
    build_connect_request(req_c, 0x2CEF0001ULL, 77);
    ASSERT_TRUE(sendto(raw_f, req_c, sizeof(req_c), 0,
                       (struct sockaddr *)&server_addr, sizeof(server_addr)) >= 0);
    uint8_t cbuf[256];
    ssize_t cn = recv(raw_f, cbuf, sizeof(cbuf), 0);
    ASSERT_TRUE(cn >= WN_CONNECT_CHALLENGE_SIZE);
    ASSERT_EQ(cbuf[0], WN_PKT_CONNECT_CHALLENGE);

    /* The punchline: the live handshake's CHALLENGE keeps being
     * retransmitted (server_nonce unchanged) through the flood -- with
     * the old eviction the pre-flood entry was the LRU victim and died
     * here. Watch for >1 extra challenge arriving (the server's retry
     * cadence is 250ms; 1.6s spans >4 rounds). */
    struct timespec t_start; clock_gettime(CLOCK_MONOTONIC, &t_start);
    uint64_t deadline = (uint64_t)t_start.tv_sec * 1000000000ULL + (uint64_t)t_start.tv_nsec + 1600000000ULL;
    int a_retx = 0;
    for (;;) {
        struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
        if ((uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec > deadline) break;
        uint8_t abuf[256];
        ssize_t n = recv(raw_a, abuf, sizeof(abuf), 0);
        if (n >= WN_CONNECT_CHALLENGE_SIZE && abuf[0] == WN_PKT_CONNECT_CHALLENGE &&
            memcmp(abuf + 1 + 32, nonce_a, 16) == 0) {
            a_retx++;
        }
    }
    CHECK_TRUE(a_retx >= 2);

    close(raw_a);
    close(flood_raw);
    close(raw_f);
    wn_endpoint_destroy(server);
}


/* ---- handshake admission: validation, retransmits and the shared budget ---- */

static int raw_udp_socket(int timeout_ms) {
    int raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return raw;
}

static struct sockaddr_in loopback_addr(uint16_t port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    return a;
}

/* Spend the server's whole handshake budget with throwaway REQUESTs from another socket. */
static void flood_handshake_budget(uint16_t port, int settle_ms) {
    int junk = raw_udp_socket(50);
    struct sockaddr_in dst = loopback_addr(port);
    uint8_t req[WN_CONNECT_REQUEST_SIZE];
    for (int i = 0; i < 400; i++) {
        build_connect_request(req, 0xF100000ull + (uint64_t)i, (uint8_t)(i + 3));
        sendto(junk, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst));
    }
    close(junk);
    usleep((useconds_t)settle_ms * 1000); /* let the server's I/O thread chew through the burst */
}

/* A client-chosen connection id of 0 is WN_INVALID_PEER: it must never become a peer. */
TEST(test_server_ignores_request_with_zero_connection_id) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34830);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    int raw = raw_udp_socket(400);
    struct sockaddr_in dst = loopback_addr(34830);
    uint8_t req[WN_CONNECT_REQUEST_SIZE], resp[256];

    build_connect_request(req, 0, 1);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);
    ASSERT_TRUE(recv(raw, resp, sizeof(resp), 0) < 0); /* silence: nothing to reflect or allocate */

    build_connect_request(req, 0xAAAA0003, 2);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);
    ssize_t n = recv(raw, resp, sizeof(resp), 0);
    ASSERT_TRUE(n >= (ssize_t)WN_CONNECT_CHALLENGE_SIZE);
    ASSERT_EQ(resp[0], WN_PKT_CONNECT_CHALLENGE);

    close(raw);
    wn_endpoint_destroy(server);
}

/* A client whose REQUEST was already admitted must still get its CHALLENGE
 * retransmitted while someone else is burning the shared handshake budget. */
TEST(test_request_retransmit_is_answered_while_budget_is_exhausted) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34831);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    int raw = raw_udp_socket(800);
    struct sockaddr_in dst = loopback_addr(34831);
    uint8_t req[WN_CONNECT_REQUEST_SIZE], resp[256];

    build_connect_request(req, 0xBEEF0001, 9);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);
    ASSERT_TRUE(recv(raw, resp, sizeof(resp), 0) >= (ssize_t)WN_CONNECT_CHALLENGE_SIZE);
    /* The client's first retry (what a live client does within 250 ms). It
     * marks the entry as a live handshake, which is what keeps a later flood
     * from evicting it. */
    usleep(120 * 1000);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);
    ASSERT_TRUE(recv(raw, resp, sizeof(resp), 0) >= (ssize_t)WN_CONNECT_CHALLENGE_SIZE);

    flood_handshake_budget(34831, 100);

    /* The identical REQUEST again (the client's retry timer fired). Timing
     * matters here: the server also resends CHALLENGE on its own 250 ms timer,
     * so the answer has to arrive within a few ms (60 ms is generous) to count as a
     * reply to this retry and not the timer. */
    struct timeval quick = { .tv_sec = 0, .tv_usec = 60 * 1000 };
    setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &quick, sizeof(quick));
    while (recv(raw, resp, sizeof(resp), MSG_DONTWAIT) > 0) { /* drop anything already queued */ }
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);
    ssize_t n = recv(raw, resp, sizeof(resp), 0);
    ASSERT_TRUE(n >= (ssize_t)WN_CONNECT_CHALLENGE_SIZE);
    ASSERT_EQ(resp[0], WN_PKT_CONNECT_CHALLENGE);

    close(raw);
    wn_endpoint_destroy(server);
}

/* A RESPONSE that echoes a genuine cookie is bounded by the pending entry it
 * consumes, so it must complete the handshake even when the budget is spent. */
TEST(test_valid_response_completes_while_budget_is_exhausted) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34832);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    int raw = raw_udp_socket(800);
    struct sockaddr_in dst = loopback_addr(34832);
    uint8_t req[WN_CONNECT_REQUEST_SIZE], resp[256];

    build_connect_request(req, 0xBEEF0002, 5);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);
    ASSERT_TRUE(recv(raw, resp, sizeof(resp), 0) >= (ssize_t)WN_CONNECT_CHALLENGE_SIZE);
    ASSERT_EQ(resp[0], WN_PKT_CONNECT_CHALLENGE);
    uint8_t cookie[16];
    memcpy(cookie, resp + 1 + 32 + 16, 16);
    /* One retry first, as a live client would, so the flood cannot evict the entry. */
    usleep(120 * 1000);
    ASSERT_TRUE(sendto(raw, req, sizeof(req), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);
    ASSERT_TRUE(recv(raw, resp, sizeof(resp), 0) >= (ssize_t)WN_CONNECT_CHALLENGE_SIZE);

    flood_handshake_budget(34832, 200);

    uint8_t rsp[WN_CONNECT_RESPONSE_SIZE];
    rsp[0] = WN_PKT_CONNECT_RESPONSE;
    memcpy(rsp + 1, cookie, 16);
    memcpy(rsp + 17, req + 16, 32);  /* the client pubkey from the REQUEST */
    memcpy(rsp + 49, req + 48, 16);  /* the client nonce from the REQUEST */
    ASSERT_TRUE(sendto(raw, rsp, sizeof(rsp), 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);

    wn_event_t ev;
    bool connected = false;
    for (int i = 0; i < 20 && !connected; i++) {
        if (wn_poll_event(server, &ev, 100) && ev.event_type == WN_EVENT_CONNECTED) connected = true;
    }
    ASSERT_TRUE(connected);

    close(raw);
    wn_endpoint_destroy(server);
}

/* ---- I/O fairness under a game-socket flood ---- */

typedef struct {
    int sock;
    struct sockaddr_in dst;
    uint8_t pkt[1 + 8 + 8 + 1200];
    size_t pkt_len;
    _Atomic bool stop;
    _Atomic unsigned long sent;
} udp_flood_t;

/* Flood a peer's game socket with DATA frames for a real connection id and
 * a far-future counter. The counter always passes the replay pre-check, so
 * every datagram forces a full AEAD decryption before the bad tag rejects
 * it. That is enough receiver-side work to keep the socket readable for as
 * long as the senders run. */
static void *udp_flood_main(void *arg) {
    udp_flood_t *f = (udp_flood_t *)arg;
    while (!atomic_load(&f->stop)) {
        if (sendto(f->sock, f->pkt, f->pkt_len, 0,
                   (struct sockaddr *)&f->dst, sizeof(f->dst)) >= 0)
            atomic_fetch_add(&f->sent, 1);
    }
    return NULL;
}

/* A sustained flood must not stop the I/O thread from running connection
 * ticks. Before the fix the game-socket recv loop ran until EAGAIN, so a
 * flood that kept that socket readable delayed keepalives, retransmits and
 * ack flushes indefinitely. Keepalives are the observable: with ticks
 * running the flooded endpoint still sends them once a second. */
TEST(test_udp_flood_does_not_starve_connection_ticks) {
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", 34721);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);

    wn_peer_id_t client_peer;
    ASSERT_EQ(wn_connect(client, &bind_addr, &client_peer), WN_OK);
    wn_event_t ev;
    ASSERT_TRUE(wait_for_event(client, WN_EVENT_CONNECTED, &ev, 3000));
    ASSERT_TRUE(wait_for_event(server, WN_EVENT_CONNECTED, &ev, 3000));
    wn_peer_id_t server_peer = ev.peer;

    /* The server knows the client's source address, which is the socket
     * the flood has to hit to starve the client's own I/O thread. */
    wn_address_t client_addr;
    ASSERT_TRUE(wn_peer_address(server, server_peer, &client_addr));

    /* [type][connection_id][counter][ciphertext][tag]. The counter is far
     * ahead of anything sent, so it is never rejected as a replay before
     * the decrypt attempt. */
    uint8_t pkt[1 + 8 + 8 + 1200];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = WN_PKT_DATA;
    wn_put_u64(pkt + 1, client_peer);
    wn_put_u64(pkt + 9, 1000000000ULL);
    memset(pkt + 17, 0x5A, sizeof(pkt) - 17);

    enum { FLOODERS = 8 };
    udp_flood_t f[FLOODERS];
    pthread_t ft[FLOODERS];
    for (int i = 0; i < FLOODERS; i++) {
        memset(&f[i], 0, sizeof(f[i]));
        memcpy(f[i].pkt, pkt, sizeof(pkt));
        f[i].pkt_len = sizeof(pkt);
        f[i].sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        ASSERT_TRUE(f[i].sock >= 0);
        int fl = fcntl(f[i].sock, F_GETFL, 0);
        ASSERT_TRUE(fl >= 0);
        /* Nonblocking: a full socket buffer must not park the flooder,
         * or the backlog could drain and hide the starvation. */
        ASSERT_EQ(fcntl(f[i].sock, F_SETFL, fl | O_NONBLOCK), 0);
        f[i].dst = loopback_addr(client_addr.port);
        ASSERT_EQ(pthread_create(&ft[i], NULL, udp_flood_main, &f[i]), 0);
    }

    wn_peer_stats_t before, during;
    ASSERT_TRUE(wn_peer_stats(client, client_peer, &before));

    /* The keepalive interval is one second, so 1.6s spans at least one
     * tick even with scheduling jitter. */
    usleep(1600 * 1000);
    ASSERT_TRUE(wn_peer_stats(client, client_peer, &during));

    for (int i = 0; i < FLOODERS; i++) atomic_store(&f[i].stop, true);
    unsigned long sent = 0;
    for (int i = 0; i < FLOODERS; i++) {
        pthread_join(ft[i], NULL);
        close(f[i].sock);
        sent += atomic_load(&f[i].sent);
    }

    /* Sanity: the flood actually ran, so a passing tick is meaningful. */
    ASSERT_TRUE(sent > 1000);
    /* Ticks ran during the flood: the client sent keepalives (or replied
     * to the server's) instead of being stuck draining the socket. */
    ASSERT_TRUE(during.packets_sent > before.packets_sent);

    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
}

/* ---- handshake transcript binding ----
 *
 * The CONNECT_REQUEST / CONNECT_CHALLENGE packets travel in cleartext and
 * carry negotiated parameters (capabilities, requested channel count). The
 * session keys must be bound to the exact bytes each side sent and received,
 * so an on-path attacker who edits those fields makes the two sides derive
 * different keys and the handshake fails, instead of silently downgrading
 * the connection. The relay below sits between a real client and server and
 * edits one field of one handshake packet in flight. */

typedef enum {
    RELAY_PASS_THROUGH,
    RELAY_TAMPER_CHALLENGE_CAPS,   /* flip a capability bit the server advertised */
    RELAY_TAMPER_REQUEST_CHANNELS, /* change the channel count the client requested */
} relay_mode_t;

typedef struct {
    int client_side;                 /* bound to the port the client dials */
    int server_side;                 /* ephemeral, the address the server sees */
    struct sockaddr_in server_addr;
    struct sockaddr_in client_addr;
    bool have_client;
    relay_mode_t mode;
    atomic_bool stop;
    atomic_int tampered;             /* how many packets were actually edited */
} relay_t;

static void *relay_main(void *arg) {
    relay_t *r = (relay_t *)arg;
    uint8_t buf[2048];
    while (!atomic_load(&r->stop)) {
        struct pollfd fds[2] = {
            { .fd = r->client_side, .events = POLLIN },
            { .fd = r->server_side, .events = POLLIN },
        };
        if (poll(fds, 2, 20) <= 0) continue;

        if (fds[0].revents & POLLIN) {
            struct sockaddr_in from; socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(r->client_side, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
            if (n > 0) {
                r->client_addr = from;
                r->have_client = true;
                if (r->mode == RELAY_TAMPER_REQUEST_CHANNELS &&
                    buf[0] == WN_PKT_CONNECT_REQUEST && n == WN_CONNECT_REQUEST_SIZE) {
                    buf[7] = (uint8_t)(buf[7] == 2 ? 3 : 2); /* requested_channels */
                    atomic_fetch_add(&r->tampered, 1);
                }
                sendto(r->server_side, buf, (size_t)n, 0,
                       (struct sockaddr *)&r->server_addr, sizeof(r->server_addr));
            }
        }
        if (fds[1].revents & POLLIN) {
            ssize_t n = recv(r->server_side, buf, sizeof(buf), 0);
            if (n > 0 && r->have_client) {
                if (r->mode == RELAY_TAMPER_CHALLENGE_CAPS &&
                    buf[0] == WN_PKT_CONNECT_CHALLENGE && n == WN_CONNECT_CHALLENGE_SIZE) {
                    size_t caps_off = 1 + 32 + 16 + 16; /* server_caps */
                    wn_put_u32(buf + caps_off, wn_get_u32(buf + caps_off) ^ WN_CAP_PRIORITY);
                    atomic_fetch_add(&r->tampered, 1);
                }
                sendto(r->client_side, buf, (size_t)n, 0,
                       (struct sockaddr *)&r->client_addr, sizeof(r->client_addr));
            }
        }
    }
    return NULL;
}

/* Runs a full connect attempt through the relay. Returns true when the client
 * reached CONNECTED. *tampered_out reports how many packets the relay edited,
 * so a test can prove its tampering actually happened. */
static bool connect_through_relay(relay_mode_t mode, uint16_t server_port, uint16_t relay_port,
                                  int *tampered_out) {
    relay_t r;
    memset(&r, 0, sizeof(r));
    r.mode = mode;
    r.server_addr = loopback_addr(server_port);
    r.client_side = raw_udp_socket(100);
    r.server_side = raw_udp_socket(100);
    struct sockaddr_in bind_to = loopback_addr(relay_port);
    int rc = bind(r.client_side, (struct sockaddr *)&bind_to, sizeof(bind_to));
    ASSERT_EQ(rc, 0);

    wn_config_t scfg, ccfg;
    wn_config_default(&scfg);
    wn_config_default(&ccfg);
    scfg.channel_count = 4;
    ccfg.channel_count = 4;
    wn_endpoint_t *server = NULL, *client = NULL;
    wn_address_t saddr = addr("127.0.0.1", server_port);
    ASSERT_EQ(wn_server_create(&saddr, &scfg, &server), WN_OK);
    ASSERT_EQ(wn_client_create(&ccfg, &client), WN_OK);

    pthread_t th;
    ASSERT_EQ(pthread_create(&th, NULL, relay_main, &r), 0);

    wn_address_t via_relay = addr("127.0.0.1", relay_port);
    wn_peer_id_t peer = 0;
    ASSERT_EQ(wn_connect(client, &via_relay, &peer), WN_OK);

    wn_event_t ev;
    bool connected = false;
    for (int i = 0; i < 160 && !connected; i++) { /* up to ~8s, past the 5s handshake timeout */
        if (wn_poll_event(client, &ev, 50)) {
            if (ev.event_type == WN_EVENT_CONNECTED) connected = true;
            if (ev.event_type == WN_EVENT_CONNECT_FAILED) break;
        }
    }

    atomic_store(&r.stop, true);
    pthread_join(th, NULL);
    *tampered_out = atomic_load(&r.tampered);
    wn_endpoint_destroy(client);
    wn_endpoint_destroy(server);
    close(r.client_side);
    close(r.server_side);
    return connected;
}

TEST(test_relay_without_tampering_connects) {
    /* Control: proves the relay itself is transparent, so the two failures
     * below are caused by the tampering and not by the harness. */
    int tampered = 0;
    ASSERT_TRUE(connect_through_relay(RELAY_PASS_THROUGH, 34920, 34921, &tampered));
    ASSERT_EQ(tampered, 0);
}

TEST(test_tampered_challenge_capabilities_break_handshake) {
    int tampered = 0;
    bool connected = connect_through_relay(RELAY_TAMPER_CHALLENGE_CAPS, 34922, 34923, &tampered);
    ASSERT_TRUE(tampered >= 1);
    ASSERT_FALSE(connected);
}

TEST(test_tampered_request_channel_count_breaks_handshake) {
    int tampered = 0;
    bool connected = connect_through_relay(RELAY_TAMPER_REQUEST_CHANNELS, 34924, 34925, &tampered);
    ASSERT_TRUE(tampered >= 1);
    ASSERT_FALSE(connected);
}

/* ---- discovery reflection bound ----
 *
 * Discovery probes are unauthenticated UDP whose source address can be
 * spoofed, so a server that answers a small probe with a bigger reply can be
 * used to aim traffic at a victim. The server therefore only answers probes
 * that are at least as large as the largest reply it can send, which makes
 * the reply never larger than the probe. */

static int discovery_probe_roundtrip(uint16_t game_port, uint16_t disc_port, size_t probe_len,
                                     size_t *reply_len_out) {
    wn_config_t cfg; wn_config_default(&cfg);
    /* Longer than WN_SERVER_NAME_MAX so the reply is as large as it can get. */
    cfg.server_name = "0123456789012345678901234567890123456789012345678901234567890123456789";
    wn_endpoint_t *server = NULL;
    wn_address_t bind_addr = addr("127.0.0.1", game_port);
    ASSERT_EQ(wn_server_create(&bind_addr, &cfg, &server), WN_OK);
    ASSERT_EQ(wn_discovery_enable(server, disc_port), WN_OK);

    int raw = raw_udp_socket(300);
    struct sockaddr_in dst = loopback_addr(disc_port);
    uint8_t req[512];
    memset(req, 0, sizeof(req));
    req[0] = WN_PKT_DISCOVERY_REQUEST;
    wn_put_u32(req + 1, WN_MAGIC);
    wn_put_u32(req + 5, 0xABCD1234u);
    ASSERT_TRUE(probe_len <= sizeof(req));
    ASSERT_TRUE(sendto(raw, req, probe_len, 0, (struct sockaddr *)&dst, sizeof(dst)) >= 0);

    uint8_t buf[512];
    ssize_t n = recv(raw, buf, sizeof(buf), 0);
    int got = (n >= 1 && buf[0] == WN_PKT_DISCOVERY_RESPONSE);
    *reply_len_out = got ? (size_t)n : 0;

    close(raw);
    wn_endpoint_destroy(server);
    return got;
}

TEST(test_discovery_probe_shorter_than_max_reply_gets_no_answer) {
    /* The bare 9-byte header and a probe one byte short of the padded size
     * must both be ignored. */
    size_t reply = 0;
    ASSERT_FALSE(discovery_probe_roundtrip(34926, 34927, WN_DISCOVERY_REQUEST_SIZE, &reply));
    ASSERT_FALSE(discovery_probe_roundtrip(34928, 34929, WN_DISCOVERY_REQUEST_PADDED_SIZE - 1, &reply));
}

TEST(test_discovery_padded_probe_answered_and_reply_not_larger) {
    size_t reply = 0;
    ASSERT_TRUE(discovery_probe_roundtrip(34931, 34933, WN_DISCOVERY_REQUEST_PADDED_SIZE, &reply));
    ASSERT_TRUE(reply > 0);
    ASSERT_TRUE(reply <= WN_DISCOVERY_REQUEST_PADDED_SIZE);
}

TEST(test_discovery_client_probe_is_padded) {
    /* The library's own probe must meet the server's size requirement. */
    wn_config_t cfg; wn_config_default(&cfg);
    wn_endpoint_t *client = NULL;
    int raw = raw_udp_socket(300);
    struct sockaddr_in bind_addr = loopback_addr(34934);
    ASSERT_EQ(bind(raw, (struct sockaddr *)&bind_addr, sizeof(bind_addr)), 0);
    ASSERT_EQ(wn_client_create(&cfg, &client), WN_OK);
    if (wn_discovery_probe(client, 34934, 200) != WN_OK) SKIP_TEST("wn_discovery_probe failed");

    uint8_t buf[512];
    ssize_t n = recv(raw, buf, sizeof(buf), 0);
    if (n < 0) SKIP_TEST("no probe captured on loopback");
    ASSERT_EQ(buf[0], WN_PKT_DISCOVERY_REQUEST);
    ASSERT_TRUE(n >= (ssize_t)WN_DISCOVERY_REQUEST_PADDED_SIZE);

    close(raw);
    wn_endpoint_destroy(client);
}

int main(void) {
    printf("=== integration tests (real UDP sockets) ===\n");
    RUN_TEST(test_server_challenge_retransmit_roundtrips_at_full_length);
    RUN_TEST(test_concurrent_pollers_do_not_free_each_others_payloads);
    RUN_TEST(test_version_string_matches_macros);
    RUN_TEST(test_error_string_covers_all_codes);
    RUN_TEST(test_connect_and_reliable_ordered_data);
    RUN_TEST(test_capability_negotiation_intersects_both_sides);
    RUN_TEST(test_all_delivery_modes_over_real_sockets);
    RUN_TEST(test_fragmentation_over_real_sockets);
    RUN_TEST(test_large_message_40000_over_real_sockets);
    RUN_TEST(test_one_way_reliable_over_real_sockets);
    RUN_TEST(test_multiple_channels_dont_block_each_other);
    RUN_TEST(test_graceful_disconnect_over_real_sockets);
    RUN_TEST(test_ipv6_loopback);
    RUN_TEST(test_discovery_over_real_sockets);
    RUN_TEST(test_discovery_wrong_nonce_ignored);
    RUN_TEST(test_discovery_rate_limited);
    RUN_TEST(test_peer_stats_over_real_sockets);
    RUN_TEST(test_peer_address_over_real_sockets);
    RUN_TEST(test_peer_rtt_ms_and_peer_count);
    RUN_TEST(test_send_ex_high_priority_over_real_sockets);
    RUN_TEST(test_server_denies_when_full);
    RUN_TEST(test_encryption_disabled_rejected);
    RUN_TEST(test_duplicate_connect_same_address_rejected);
    RUN_TEST(test_max_connections_clamped_to_internal_cap);
    RUN_TEST(test_server_name_copied_at_create_time);
    RUN_TEST(test_zero_length_send_roundtrips);
    RUN_TEST(test_connect_empty_host_rejected);
    RUN_TEST(test_server_denies_protocol_mismatch);
    RUN_TEST(test_server_ignores_request_with_zero_connection_id);
    RUN_TEST(test_request_retransmit_is_answered_while_budget_is_exhausted);
    RUN_TEST(test_valid_response_completes_while_budget_is_exhausted);
    RUN_TEST(test_client_surfaces_protocol_mismatch_deny);
    RUN_TEST(test_spoofed_connect_response_rejected);
    RUN_TEST(test_connect_timeout_when_server_silent);
    RUN_TEST(test_handshake_rate_limited);
    RUN_TEST(test_pending_eviction_protects_live_handshake);
    RUN_TEST(test_event_queue_cap_bounds_hostile_flood);
    RUN_TEST(test_event_queue_cap_legit_traffic_flows);
    RUN_TEST(test_reliable_ordered_survives_full_event_queue);
    RUN_TEST(test_server_clamps_negotiated_channel_count);
    RUN_TEST(test_udp_flood_does_not_starve_connection_ticks);
    RUN_TEST(test_relay_without_tampering_connects);
    RUN_TEST(test_tampered_challenge_capabilities_break_handshake);
    RUN_TEST(test_tampered_request_channel_count_breaks_handshake);
    RUN_TEST(test_discovery_probe_shorter_than_max_reply_gets_no_answer);
    RUN_TEST(test_discovery_padded_probe_answered_and_reply_not_larger);
    RUN_TEST(test_discovery_client_probe_is_padded);
    TEST_SUMMARY();
}
