# weft-net

A lightweight, security-first network communication library for games and
general-purpose client/server applications. It gives you UDP's speed with
TCP's optional guarantees: choose reliability and ordering per message,
on independent channels, over an encrypted connection, with C/C++,
Python, Go, and Rust all speaking the same wire protocol.

```
 C / C++ client  |                                   | Go server
 Python client   |---  same wire protocol  ----------|
 Rust client     |    (UDP, X25519 + AES-256-GCM)    | Rust / C server
```

## Why one C core instead of a reimplementation per language

Netcode bugs are usually protocol bugs, and protocol bugs multiply when
the same handshake/reliability/encryption logic is written N times in N
languages that inevitably drift out of sync. weft-net implements the
protocol exactly once, in portable C11 (`src/`), and every language
binding (`bindings/`) is a thin wrapper over its stable C ABI
(`include/weft_net.h`). A Python client and a Go server are running the
literal same reliability and crypto code, not two independent
reimplementations that happen to agree today.

## Features

- **Reliable and unreliable packets, chosen per send.** Four delivery
  modes, picked per message: `UNRELIABLE`, `UNRELIABLE_SEQUENCED`
  (unreliable but stale/out-of-order packets are dropped so you only ever
  see newer data), `RELIABLE_UNORDERED`, `RELIABLE_ORDERED`.
- **In-order delivery** on any channel via `RELIABLE_ORDERED`, backed by a
  proper sliding-window ack/retransmit scheme with a reorder buffer.
- **Automatic fragmentation and reassembly** for messages up to 256 KB,
  with defensive bounds on every attacker-controlled field (fragment
  count, index, claimed size) so a malformed or hostile peer can't grow
  memory unboundedly.
- **Multiple independent channels** (up to 32) per connection -- each
  `(channel, delivery mode)` pair has its own sequence space, so a
  reliable channel stalled on a lost packet never head-of-line-blocks an
  unrelated channel.
- **Encryption by default:** X25519 ephemeral key exchange, HKDF-SHA256
  key derivation, AES-256-GCM authenticated encryption for every packet
  after the handshake, and a 64-wide sliding-window replay guard. See
  [Security model](#security-model) below.
- **A connect handshake resistant to trivial spoofing/flooding:** a
  server doesn't allocate full connection state until a client echoes
  back a server-issued cookie, proving it can receive at its claimed
  source address; handshake processing is additionally rate-limited.
- **WebSocket transport** (`WN_TRANSPORT_WEBSOCKET`): TCP + RFC6455
  framing for browser/interoperability use. The same encrypted weft-net
  handshake and reliability machinery rides inside binary WebSocket
  messages (one WN packet per frame); the opening HTTP upgrade is a
  standards-compliant `Sec-WebSocket-Key`/`Accept` exchange (SHA-1 via
  OpenSSL EVP). LAN discovery remains UDP-only and returns
  `WN_ERR_UNSUPPORTED` on WebSocket endpoints. Fixed path `/`.
- **Native thread safety.** The library runs its own background I/O
  thread; `wn_send()` and `wn_poll_event()` can be called from any thread,
  including concurrently from several, without external locking. A polled
  event's payload is borrowed to the calling thread only — other threads
  polling in the meantime never free it. Destroying the endpoint wakes a
  thread blocked in `wn_poll_event()` and that poll returns false.
- **IPv6 support**, dual-stack where the OS allows it (implemented and
  exercised in code review; see [Testing](#testing) for why it couldn't
  be run to completion in this project's own dev sandbox).
- **LAN server discovery** via UDP broadcast (probe/reply with server
  name and player count) -- handy for local multiplayer without a
  master server. UDP transport only. Probes are padded to the size of the
  largest possible reply and a server ignores smaller ones, so a reply is
  never bigger than the probe that caused it and a spoofed probe cannot be
  used to amplify traffic at a victim. Discovery also has its own reply rate
  limit (200 per second per endpoint).
- **C/C++, Python, Go, and Rust bindings** over one shared protocol
  implementation.
- **Real RTT measurement and adaptive retransmission timing.** Every
  clean (never-retransmitted) ack produces an RTT sample, smoothed via
  the Jacobson/Karels algorithm (RFC 6298 -- the same one TCP uses) into
  a retransmission timeout that adapts to actual path conditions instead
  of a fixed guess.
- **Fast retransmit.** When the ack bitmap shows a packet is missing
  while several newer ones have already arrived (the same signal behind
  TCP's "three duplicate acks"), the missing packet is retransmitted
  immediately rather than waiting for the RTO timer -- often shaving a
  full RTT or more off recovery latency.
- **Per-peer statistics** (`wn_peer_stats`): packets/bytes sent and
  received, retransmit count, duplicate/replayed packets rejected,
  smoothed RTT, RTT variance, and current RTO -- useful for in-game
  diagnostics or server-side monitoring.
- **Congestion control (packet-based Reno)** on reliable sends: a
  congestion window grows under acks (slow start, then congestion
  avoidance), collapses on loss (RTO or fast-retransmit signal), and
  parks further sends until budget reopens -- so multiple clients
  sharing a link don't all blast at once.
- **Flow control.** Every DATA header carries a u16 receive window; a
  sender defers when the peer's window is full and resumes as the peer
  consumes queued events (distinct from congestion control, which asks
  what the *network* can handle).
- **Per-connection rate limiting.** Optional token-bucket limit on
  payload bytes/second (`config.max_send_bytes_per_sec`); retransmits
  and keepalives are exempt so loss recovery is never starved.
- **Priority/QoS per send.** `wn_send_ex(..., priority)` parks messages
  when the send window is closed and flushes highest-priority first as
  budget opens (stable FIFO within a priority).
- **Protocol capability negotiation in the handshake.** Peers advertise
  an `WN_CAP_*` bitmask in REQUEST/CHALLENGE; the negotiated set is the
  intersection of both sides' sets (`wn_peer_capabilities`), so future
  optional features don't require moving every peer in lockstep.

### Deliberately not included (see [Roadmap](#roadmap--known-limitations))

- **WebRTC.** A correct, secure WebRTC implementation (ICE + DTLS + SCTP)
  is a large undertaking in its own right, and a half-correct one is a
  security liability. Not included; see the roadmap.

## Quick start

### C

```c
#include <weft_net.h>
#include <stdio.h>

wn_config_t cfg;
wn_config_default(&cfg);

wn_address_t addr = {0};
snprintf(addr.host, sizeof(addr.host), "%s", "0.0.0.0");
addr.port = 9000;

wn_endpoint_t *server;
wn_server_create(&addr, &cfg, &server);

while (1) {
    wn_event_t ev;
    if (!wn_poll_event(server, &ev, 100)) continue;
    if (ev.event_type == WN_EVENT_DATA) {
        if (wn_send(server, ev.peer, ev.channel, WN_RELIABLE_ORDERED,
                    ev.data, ev.data_len) != WN_OK) {
            fprintf(stderr, "echo send failed\n");
        }
    }
}
```

See `examples/echo_server.c` and `examples/echo_client.c` for complete,
runnable programs.

### WebSocket transport

Set `cfg.transport = WN_TRANSPORT_WEBSOCKET` on both ends. The server
listens on TCP and speaks the RFC6455 opening handshake; the client
dials out, upgrades, then runs the normal encrypted weft-net handshake.
One weft-net packet rides in each binary WebSocket message.

```c
wn_config_t cfg;
wn_config_default(&cfg);
cfg.transport = WN_TRANSPORT_WEBSOCKET;

wn_address_t addr = {0};
snprintf(addr.host, sizeof(addr.host), "%s", "0.0.0.0");
addr.port = 9001;

wn_endpoint_t *server;
wn_server_create(&addr, &cfg, &server);
/* ... same wn_poll_event / wn_send loop as UDP ... */
```

See `tests/integration/test_websocket_integration.c` for a full
client/server example. Path is fixed to `/`; LAN discovery is UDP-only
and returns `WN_ERR_UNSUPPORTED` on WebSocket endpoints.

### Python

```python
import weft_net

server = weft_net.Server("0.0.0.0", 9000)
for event in server.events(timeout=1.0):
    if event.type == weft_net.EventType.DATA:
        server.send(event.peer, event.channel, event.data)
```

See `bindings/python/README.md`.

### Go / Rust

```go
// see bindings/go/README.md
server, err := weftnet.NewServer("0.0.0.0", 9000, weftnet.NewConfig())
```

```rust
// see bindings/rust/README.md
let mut client = Client::new(Config::default())?;
let peer = client.connect("127.0.0.1", 9000)?;
```

Both are covered by real-socket tests (`make test-bindings`).

### All four client/server combinations

For step-by-step instructions on running C/C++ or Python clients against
Go or Rust servers (and vice versa), see
[CROSS_LANGUAGE_TESTING.md](CROSS_LANGUAGE_TESTING.md).

## Building

Requires a C11 compiler, pthreads, and OpenSSL's `libcrypto` (the only
external dependency -- no vendored crypto, no bundled dependencies).

```sh
# Most Linux distros, once libssl-dev (or equivalent) is installed and
# pkg-config knows about it:
make

# If pkg-config doesn't have a libcrypto.pc (as in this project's own dev
# sandbox), point at it explicitly:
make CRYPTO_CFLAGS="-I/path/to/openssl/include" CRYPTO_LIBS="-L/path/to/openssl/lib -lcrypto"

# macOS with Homebrew OpenSSL:
make CRYPTO_CFLAGS="-I$(brew --prefix openssl)/include" CRYPTO_LIBS="-L$(brew --prefix openssl)/lib -lcrypto"
```

This produces `build/libweft_net.a` (static) and `build/libweft_net.so`
(shared, for FFI bindings). `make test` builds and runs the full test
suite; `make examples` builds the example programs.

## Architecture

```
include/weft_net.h    Public C ABI -- every binding targets exactly this.
src/
  protocol.h          Wire format constants (packet types, header layout).
  byteorder.h          Alignment-safe big-endian read/write helpers.
  seqbuf.{h,c}          Sequence buffers: send-ring (retransmission),
                          recv-dedupe (ack bitfield), reorder-ring (ordering).
  fragment.{h,c}         Message fragmentation / reassembly with DoS bounds.
  crypto.{h,c}            X25519, HKDF-SHA256, AES-256-GCM, replay window
                           -- all via OpenSSL EVP, no hand-rolled primitives.
  websocket.{h,c}         RFC6455 framing + HTTP upgrade handshake (pure
                           logic, unit-tested; no sockets). Endpoint.c
                           drives it for WN_TRANSPORT_WEBSOCKET.
  channel.{h,c}            Per-(channel, delivery mode) "lane" state,
                            tying seqbuf + fragment together. Pure logic,
                            no sockets -- independently unit-testable by
                            feeding one instance's output into another's.
  connection.{h,c}          One established peer: encryption keys, the
                            channel array, and the mutex that makes
                            concurrent wn_send()/receive/tick safe.
  util.c                     Version string, error strings, and
                              wn_config_default -- the small public
                              surface with no better home.
  socket_compat.h             Winsock/POSIX socket shims (the _WIN32
                               branch is written but not CI-tested, see
                               the file header).
  endpoint.c                  Sockets, the background I/O thread, the
                               connect handshake state machine, the
                               connection table, and the event queue --
                               i.e. everything in include/weft_net.h.
```

### Delivery modes and channels

A `channel_id` (0-31) selects an independent lane with its own sequence
space; a `wn_delivery_t` chosen per `wn_send()` call selects the
guarantee for that specific message. The two compose freely: you might
send player input reliably-ordered on channel 0, chat messages
reliably-ordered on channel 1 (so a lost chat message never delays input,
or vice versa), and position updates unreliable-sequenced on channel 2.

### Security model

- **Handshake:** ephemeral X25519 key pairs are generated fresh for every
  connection (no long-term keys, so there's nothing to leak that would
  expose past sessions). The server issues a cookie
  (`HMAC-SHA256(server_secret, client_address || client_pubkey || nonces)`)
  in its challenge, and the client must echo it back before the server
  allocates full connection state (channels, buffers). The cookie is not
  stateless. For each admitted `CONNECT_REQUEST` the server generates an
  X25519 key pair (about 34 microseconds on a typical x86 core) and holds one
  slot in a small, capped pending-handshake table until the client answers or
  the entry expires. A spoofed-source flood is therefore bounded by three
  things: the handshake rate limiter (200 per second per endpoint by
  default, so roughly 7 ms of key generation per second), the pending table
  size, and the eviction rule that protects entries whose client has
  retried. It never reaches a full connection object.
  The session keys are derived with the full `CONNECT_REQUEST` and
  `CONNECT_CHALLENGE` bytes as HKDF info (a handshake transcript), so editing
  a cleartext handshake field in flight, such as the capability bits or the
  requested channel count, makes the two sides derive different keys and the
  connection fails instead of silently changing.
- **Encryption:** every packet after the handshake (`DATA`, `KEEPALIVE`,
  `DISCONNECT`, and the handshake-completion packet) is AES-256-GCM
  encrypted and authenticated. Header fields needed for routing
  (connection id, nonce counter) are sent as AEAD associated data --
  authenticated but not encrypted, and tampering with them is detected
  just like tampering with the ciphertext.
- **Nonces:** built as `per-direction-random-salt XOR packet-counter`,
  guaranteeing uniqueness for the life of a connection without needing to
  transmit a full 96-bit nonce per packet.
- **Replay protection:** a 64-wide sliding-window guard (the same
  approach IPsec/DTLS use) rejects replayed ciphertexts independent of
  which channel/delivery-mode they claim to belong to -- this matters
  specifically for `UNRELIABLE` traffic, which intentionally skips the
  channel-level dedupe that reliable modes get, and would otherwise be
  replayable. The window is only updated *after* successful
  authentication, so a forged packet can't "burn" a valid counter value
  and cause a legitimate later packet to be wrongly rejected (see
  `src/crypto.c`'s `wn_replay_window_would_accept` vs `_check` split).
- **Fragmentation bounds:** fragment count, index, and total reconstructed
  size are all validated against fixed maximums before any allocation;
  concurrent in-flight reassemblies are capped with oldest-eviction, and
  incomplete ones expire after 8 seconds -- an attacker sending bogus
  fragment headers can't grow memory without bound.
- **No peer authentication.** The key exchange is ephemeral and
  unauthenticated, so neither side can verify who it is talking to. An
  active on-path attacker, meaning one who can modify, drop or inject
  datagrams (a hostile Wi-Fi network or router, for example), can run a
  separate handshake with each side and then read and change all traffic.
  Encryption here protects against passive eavesdropping and against
  off-path attackers. It does not protect against an active
  man-in-the-middle. The handshake transcript binding above stops silent
  edits to the handshake itself, but it cannot tell a genuine server from an
  impersonator. If you need authentication today, do it in your
  application (for example, exchange a MAC or signature over the
  connection using a secret or key you already trust) or run weft-net inside
  a VPN or other authenticated tunnel.
- **What else this is not:** a substitute for validating application-level
  input, or a library that has been through a professional security audit.
  "Security first" here means the transport layer doesn't hand an
  attacker cheap wins (spoofing, replay, resource-exhaustion via malformed
  packets). Treat it accordingly for anything high-stakes, and see
  [Contributing](CONTRIBUTING.md) if you find a gap.

## Testing

This is the one section worth reading before trusting any of the above:
what's claimed here is exactly what was verified, not more.

**Built, run, and passing in this project's own development
environment** (a Linux container with a C toolchain, OpenSSL, Python, Go,
and Rust):

- 212 C test cases across unit tests (`tests/test_seqbuf.c`,
  `test_crypto.c`, `test_fragment.c`, `test_channel.c`,
  `test_connection.c`, `test_network_simulation.c`,
  `test_websocket.c`: 160 cases) and real-socket integration tests
  (`tests/integration/test_integration.c`: 36 cases,
  `tests/integration/test_websocket_integration.c`: 8 cases,
  `tests/integration/test_threading.c`: 8 cases), all clean
  under AddressSanitizer + UndefinedBehaviorSanitizer -- no leaks, no UB.
- **Concurrency tests under ThreadSanitizer** (`make test-tsan`, 8 cases
  in `tests/integration/test_threading.c` plus the integration suite).
  The main suite runs every test on one thread, which cannot reach a race
  between the endpoint's I/O thread and user threads -- so the concurrency
  claims below were previously untested. TSan also can't follow
  `setjmp`/`longjmp`, so the harness exits on first failure under
  `WN_TEST_NO_LONGJMP` instead.
- `test_network_simulation.c` specifically drives thousands of messages
  through a simulated bad network (configurable packet loss, jitter/
  reordering, duplication) and verifies `RELIABLE_ORDERED` delivery stays
  complete and correctly ordered throughout -- including at 20% loss and
  25% duplication -- rather than only ever being exercised over perfect
  localhost conditions. It **burst-sends** (up to 64 packets per tick,
  gated at the ack window) instead of one packet per tick: one-per-tick
  held in-flight around ~10 forever, which is precisely the regime where
  a too-narrow ack bitmap and a fast-retransmit storm cannot occur. Its
  `max_retries` is the real production bound (15) rather than an inflated
  one, so `ASSERT_FALSE(give_up)` is no longer close to vacuous. A
  scripted 12-consecutive-packet loss burst runs at a full window.
- The integration tests spin up **real client and server endpoints
  communicating over actual loopback UDP sockets**, covering: the full
  encrypted handshake, capability negotiation, all four delivery modes,
  fragmentation of a 5000-byte and 40000-byte messages (the latter
  exceeds the initial congestion window and exercises continuation
  parking + standalone acks), one-way reliable traffic (server never
  app-sends -- acks must ride on `WN_PKT_ACK`), multiple independent
  channels, graceful disconnect, LAN discovery (including random-nonce
  rejection and `from_address` taken from the socket source),
  server-full denial, and the previously untested introspection APIs
  (`wn_peer_address`, `wn_peer_rtt_ms`, `wn_peer_count`, `wn_send_ex`,
  `wn_error_string`).
- The **Python bindings** (11 tests), **Go bindings** (10 tests via
  `go test`), and **Rust bindings** (11 tests via `cargo test`), each
  exercised the same way: real `Server` + `Client` over real sockets,
  covering echo, all delivery modes, fragmentation, priority/`send_ex`,
  peer stats/capabilities/RTT/count, disconnect, and server-full denial.
  Run them all with `make test-bindings`.
- The **example C programs** (`echo_server`/`echo_client`), run as two
  independent OS processes exchanging messages across three channels and
  delivery modes. The Go and Rust example servers also build in CI.
- The **WebSocket transport** (`WN_TRANSPORT_WEBSOCKET`): HTTP upgrade +
  encrypted weft-net handshake + reliable/unordered/unreliable delivery
  and fragmentation over loopback TCP, exercised by
  `tests/integration/test_websocket_integration.c` (8 cases).

**Written but not compiled/run here, for lack of toolchain/platform:**

- **Windows** (`socket_compat.h`'s `_WIN32` branch uses documented Winsock
  APIs following the same logic as the POSIX path, but wasn't build-tested
  here).
- **IPv6**, at the integration-test level: the code path is implemented
  (dual-stack binding, `AF_INET6` throughout) and the test for it exists
  and runs, but if the host has no IPv6 support the test skips itself
  rather than reporting a false pass. If you run the test suite somewhere
  with IPv6 available, please check that it actually passes.

If you build and test any of the above in an environment that has the
missing pieces, a PR (or even just an issue reporting the result) is a
genuinely valuable contribution.

## Roadmap / known limitations

- **Coarse-grained connection locking.** A single mutex guards the whole
  connection table and is held for the duration of any operation on a
  connection found through it (see the comment at the top of
  `src/endpoint.c`). This is what makes connection lifetime safe without
  reference counting, but it means two unrelated connections can't send
  concurrently at full parallelism. Fine for the connection counts a
  typical game server or general-purpose service needs; a sharded lock
  or RCU-style scheme would remove the bottleneck for very high
  connection counts.
- **Connection migration applies to UDP only.** WebSocket connections are
  bound to their TCP link and do not migrate. After a migration the RTT
  estimate keeps its old-path samples until new ones arrive, and congestion
  state is not reset.
- **WebRTC** is not implemented (see Features). WebSocket transport is
  implemented but currently binds a fixed path (`/`) and does not
  advertise LAN discovery over the WebSocket endpoint.
- **Connection table lookup is O(n)** (linear scan, bounded at 512
  connections internally). Fine for small-to-medium deployments; a hash
  map would be a straightforward improvement for large ones.

### Future work

An external review of this project suggested a substantial list of
additions to move weft-net from "capable UDP library" toward something
closer to a full modern transport (an RPC layer,
built-in serialization, compression, and more -- plus infrastructure
like CMake, fuzzing, and multi-OS CI). It's good feedback and most of it
is a genuine gap, not a nitpick. Implementing all of it to the same
tested standard as the rest of this project is realistically a much
larger effort than one pass. RTT-based adaptive retransmission, fast
retransmit, per-peer stats, a randomized network-condition test harness
(see Testing above), and the core transport slice (congestion control,
flow control, per-connection rate limiting, priority/QoS, capability
negotiation) have been implemented and tested. What's left, roughly in
priority order:

1. **Expanded/range-based ACKs** -- the current 64-bit ack bitmap works
   well for the loss patterns tested above, but it also caps a connection
   at 64 reliable packets in flight, so explicit ranges would help on very
   high-latency/lossy links.
2. **An optional RPC layer** with request/response semantics, and
   **built-in (optional, separate-from-core) serialization**.
3. **Compression** (compress-then-encrypt, never the reverse).
4. Smaller infrastructure: a C++ RAII wrapper, CMake alongside the
   Makefile, fuzzing (libFuzzer/AFL++) on the
   packet-parsing paths, Windows CI (macOS, Go and Rust already run in
   CI), and benchmarks.

If you'd like to tackle any of these, see [CONTRIBUTING.md](CONTRIBUTING.md)
-- a PR for a single item, with its own tests, is much easier to review
(and much more likely to actually be correct) than one that tries to do
several at once.

## License

MIT -- see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).
