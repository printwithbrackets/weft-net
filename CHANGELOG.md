# Changelog

All notable changes to weft-net. Newest first.

## Unreleased

**Security**

- **Handshake transcript binding (wire change, `WN_PROTOCOL_VERSION` 5 to 6).** The session keys are now derived with the exact `CONNECT_REQUEST` and `CONNECT_CHALLENGE` bytes as HKDF info. Both packets are cleartext and carry the protocol version, requested channel count, both capability sets, both public keys and both nonces. Before this change an on-path attacker could edit those fields in flight, for example clearing capability bits in the challenge, and both peers would still derive matching keys and connect with the altered parameters. Now any edit makes the two sides derive different keys and the handshake fails with a connect timeout. Peers on version 5 are refused with an explicit protocol mismatch deny. Covered by `test_tampered_challenge_capabilities_break_handshake` and `test_tampered_request_channel_count_breaks_handshake`, which run a real client and server through a UDP relay that edits one handshake field.

**Fixed**

- **LAN discovery could be used as a traffic reflector.** A server answered a 9-byte `DISCOVERY_REQUEST` with a reply of up to 79 bytes to whatever source address the datagram claimed, and that address can be spoofed. Probes are now zero-padded to `WN_DISCOVERY_REQUEST_PADDED_SIZE` (80 bytes, the size of the largest reply) and a server silently ignores smaller ones, so a reply is never larger than its probe. The size check runs before the discovery rate limiter, so undersized junk no longer spends that budget. This is part of the same wire change as the handshake binding above, and `wn_discovery_probe` pads automatically. Probes sent by builds that predate this change are ignored by this server. Covered by `test_discovery_probe_shorter_than_max_reply_gets_no_answer`, `test_discovery_padded_probe_answered_and_reply_not_larger` and `test_discovery_client_probe_is_padded`.
- **The server generated an X25519 key pair while holding `pending_lock`.** Key generation took the lock for tens of microseconds per admitted `CONNECT_REQUEST`, stalling the I/O thread, the retry timer and the `CONNECT_RESPONSE` handler. The key pair is now generated before the lock is taken and freed if the request turns out to be a duplicate or the table is full.

**Docs**

- The README described the handshake cookie's cost as "a cheap HMAC". It now states what an admitted `CONNECT_REQUEST` actually costs (one key generation, one pending-table slot) and what bounds a flood.
- The README security model now states that the key exchange is unauthenticated, so an active on-path attacker can impersonate either side. It previously said the library did not defend against such an attacker "beyond what authenticated encryption provides", which understated the gap because encryption over an unauthenticated key exchange does not help against an active attacker.
- The changelog moved from `README.md` to this file, and the stale roadmap line that listed macOS, Go and Rust CI as future work was corrected.

## Unreleased (rename to weft-net)

- Renamed the project to weft-net. The C prefix is now `wn_` / `WN_`, the
  header is `include/weft_net.h`, and the library is `libweft_net.a` /
  `libweft_net.so`. The Python package is `weft_net` (distribution
  `weft-net-py`), the Go package is `weftnet`, and the Rust crate is
  `weft-net-rs` with library name `weft_net`. Environment variables are
  `WEFT_NET_LIBRARY_PATH` and `WEFT_NET_LIB_DIR`.
- Wire change. The packet magic is now `WNK1` and the HKDF labels are
  `weft-net v1 ...`, so builds from before the rename cannot connect to
  this one. Old peers are rejected at the magic check instead of failing
  later at decryption.

## 1.3.0 (2026-11-11)

**Fixed**

- **A reliable message could be lost when two large messages were in flight on `WN_RELIABLE_UNORDERED`.** A fragment was recorded in the receive window, and therefore acked, before reassembly decided whether it had room. If reassembly then refused it (byte budget or no free slot) the sender saw an ack and never retransmitted, so the message was gone for good. A new fragment that reassembly cannot take is now left unrecorded and unacked, so the normal retransmit path delivers it once an in-flight message completes. Reliable lanes also no longer evict or time out a partly reassembled message, because its fragments were already acked and would not be resent. Unreliable lanes keep both behaviors. New helpers: `wn_recv_dedupe_seen`, `wn_reassembly_tracker_set_reliable`, `wn_reassembly_would_accept`.
- **A one-way stream could stall after the receiving app drained its queue.** The receiver advertised a closed window in its last ack and never told the sender the window had reopened, because window updates only rode on acks and on DATA. The tick now sends a window-only ack (`ack_valid = 0`) once the window has grown by at least one fragment's worth since the last advertisement. `KEEPALIVE` now carries the local window as a 2-byte payload, so a lost update is repaired within one keepalive interval. Older peers ignore the keepalive payload and already accept window-only acks, so no protocol version bump is needed.
- **A burst of losses cut the congestion window once per detection.** Five separate losses inside one window of data took cwnd from 32 to 2. Fast-retransmit losses detected within one smoothed RTT of the previous reduction are now treated as one congestion event and cut the window once. An RTO still always applies.
- **The shared handshake budget could be spent to cancel handshakes already in progress.** One 200-per-second counter covered REQUEST and RESPONSE and was charged before anything was validated, so about 200 spoofed REQUESTs per second made the server drop every real retry and every RESPONSE. A retransmitted REQUEST for an entry that is already pending no longer draws on the budget (each pending entry is limited to one resend per 100 ms instead, and a throttled retry still marks the entry live so flood eviction spares it). A RESPONSE no longer draws on it either: the expensive work only runs for a genuine cookie and consumes the pending entry. New REQUESTs are still limited, so a spoofed flood can still keep new clients out. Closing that needs per-source limits and a stateless retry token.
- **The server accepted a client-chosen connection id of 0**, which is `WN_INVALID_PEER`. Such a REQUEST is now dropped silently.
- **Session keys were not wiped.** `memset` before `free` is a dead store and the optimizer removed it from `wn_connection_destroy`. Keys, the shared secret, and the server cookie secret now go through the new `wn_crypto_wipe` (`OPENSSL_cleanse`).
- **Priority could reorder a `WN_RELIABLE_ORDERED` stream.** A later high-priority message on a channel jumped ahead of an earlier low-priority one on the same channel while sends were parked, so the receiver saw them swapped. Priority still applies across channels and across unordered traffic, but never within one ordered stream.
- **AEAD finalize offset.** `wn_crypto_aead_encrypt` and `wn_crypto_aead_decrypt` reused the length reported by the AAD update as an output offset when the payload was empty. Harmless in practice, no behavior change.

**Changed**

- **Build hardening.** `-fvisibility=hidden` (the shared library now exports only the 18 `WN_API` functions, down from 99, so internal `wn_crypto_*`, `wn_channel_*` and `*_for_test` symbols are no longer ABI), `-D_FORTIFY_SOURCE=2`, and on Linux `-Wl,-z,relro,-z,now`.
- `WN_API` expands to nothing on compilers without the GNU attribute (MSVC building the static library).
- `examples/echo_client.c` measures its connect and echo deadlines from a fixed start instead of treating one quiet 500 ms poll as a timeout, and no longer waits forever for the unreliable-sequenced echo.
- **`make test-tsan` passes again.** `test_threading_destroy_wakes_poll_exit_racers` had a harness race: a racer could pass its `run` check, be preempted, and call `wn_poll_event` after `wn_endpoint_destroy` had finished, which breaks the API contract (no call may begin once destroy has started) and TSan reported it as a use of a destroyed mutex. Each racer now makes exactly one last blocking call that is already inside the library before destroy runs, so destroy only races calls that started earlier. That is the property it has to tolerate, and the test still delivers fresh events while destroy drains. Four consecutive runs and the full `make test-tsan` target are clean.
- Header and README: the protocol history now covers v4 and v5, the roadmap no longer lists the 32-bit ack bitmap or the pkg-config file, and the 1.2.0 entry notes that the ack window ended at 64 bits.

## 1.2.0 (2026-10-18)

**Added**

- **`make test-tsan`**, plus 8 multi-threaded tests in
  `tests/integration/test_threading.c`: concurrent pollers on one
  endpoint, 6 senders against one poller with a small receive window,
  send and poll on the same endpoint, a non-blocking poll spinning against
  a concurrent producer, endpoint destroy racing in-flight traffic, 5
  concurrent connects, and a blocked infinite poll woken by endpoint
  destroy. The existing suite runs every test on one thread
  and never under TSan, so it could not reach the races between the
  endpoint's I/O thread and user threads — which is how both the
  `wn_poll_event` use-after-free below and a queue-head data race
  survived. `tests/tsan.supp` suppresses only races wholly inside
  OpenSSL's own threading layer (it frees its lazily-allocated lock table
  as threads exit, concurrently with other threads' crypto work).

  That suppression file was itself a finding: its first version
  suppressed `race:libcrypto.so`, i.e. any report with a libcrypto frame
  anywhere in it. Because weft-net's I/O thread reaches libcrypto on every
  packet, that pattern was also swallowing a genuine `queue_lock` race in
  weft-net. It is now narrowed to OpenSSL's own symbols, with the reasoning
  and the weft-net frames that must *not* be added recorded inline.

- **Endpoint event-queue byte cap.** New `wn_config_t.event_queue_max_bytes`
  (default ~4 MB, `WN_EVENT_QUEUE_UNLIMITED` = 0xFFFFFFFFu to restore the
  1.1.x behavior): a hostile peer flooding DATA previously grew the
  endpoint-wide event queue without limit. When the queued payload bytes
  hit the cap, further events -- including connection and disconnect
  events, which carry no payload -- are rejected under `queue_lock`
  instead of queued, and the connection is not charged receive-window
  bytes for a payload no application ever sees, so a full queue cannot
  wedge a sender's flow control. Regression tests:
  `test_event_queue_cap_bounds_hostile_flood` (flood of 400-message
  bursts drains and reclaims) and
  `test_event_queue_cap_legit_traffic_flows` (bidirectional traffic with
  a 2048-byte cap), both asserting the byte counter through the
  test-only `wn_endpoint_event_queue_bytes_for_test`.
- **Server-side channel-count clamp.** A client's CONNECT_REQUEST named
  any channel count 1..32 and the server honored exactly that,
  allocating attacker-chosen per-connection channel/lane buffers
  unrelated to the server's own configuration. The handshake now
  negotiates `min(requested, server config.channel_count)` server-side
  (the client keeps its own count for its side; DATA on channels beyond
  the server's clamped side is dropped by the receiver's channel bounds
  check, same as protocol mismatches today). Regression test:
  `test_server_clamps_negotiated_channel_count`.
- **Per-connection reassembly byte budget.** Each connection's fragment
  trackers now carry `WN_REASSEMBLY_BYTE_BUDGET_DEFAULT` (one
  WN_MAX_MESSAGE_SIZE + slack): an incomplete message charges its full
  declared size at slot acquisition, and messages that would exceed the
  budget are rejected without displacing in-flight ones, so fragments
  spread across message ids cannot pin more than one maximum-size
  message. Tracker buffers are also allocated at the message's declared
  size (`fragment_count x WN_FRAGMENT_CHUNK_SIZE`) instead of a fixed
  256 KB, so the common small case costs kilobytes per tracker rather
  than always-max. Regression tests:
  `test_reassembly_byte_budget_rejects_overcommitted_spread`,
  `test_reassembly_byte_budget_rejects_single_oversized_message`,
  `test_reassembly_byte_budget_does_not_reject_max_size_message`.
- **WebSocket link lifetimes.** Links (either side) now have a connecting
  timeout (WN_WS_CONNECT_TIMEOUT_MS, 10s) and an idle timeout
  (WN_WS_IDLE_TIMEOUT_MS, 60s): a raw TCP peer that lands on a
  WebSocket port and never completes the upgrade previously held its
  socket + decoder memory forever. An active session keeps its link fed
  by keepalives, so healthy idle connections are untouched. Regression
  test: `test_ws_reaps_pre_upgrade_links`.
- **WebSocket read fairness.** One link's feed loop is capped at
  WN_WS_READ_CHUNKS_PER_CYCLE (32 x 2KB) recv chunks per ready cycle:
  a peer feeding its TCP connection as fast as packets could be
  decrypted otherwise monopolizes the single I/O thread. poll() is
  level-triggered so the rest resumes next cycle.
- **Pending-table eviction prefers unprogressed entries.** When the
  pending handshake table fills, the eviction victim is now the oldest
  entry that has never been progressed (no retransmitted-REQUEST
  refresh) instead of plain created_ms LRU: the LRU victim was exactly
  the pre-flood live handshake, so 200 fake REQUESTs/s turned the table
  over every ~0.6s and starved legit handshakes even with HMAC cookies.
  Regression test: `test_pending_eviction_protects_live_handshake`
  (expect a retx-armed handshake to keep receiving challenges across a
  full-table flood -- it fails against the old eviction, verified).

**Fixed**

- **Destroy could free the endpoint under a still-exiting poller.**
  In `wn_poll_event`, `active_pollers` was decremented and `queue_lock`
  dropped before the poller's last endpoint touches (the borrow-window
  release and borrow booking re-lock endpoint mutexes), so
  `wn_endpoint_destroy`'s drain loop (waiting only for
  `active_pollers == 0`) could free everything underneath a poller that
  was merely preempted in that window. The decrement now happens in a
  `poller_exit()` helper called as the last epoll-touching operation on
  every return path. Regression test:
  `test_threading_destroy_wakes_poll_exit_racers` under TSan (3
  consecutive clean runs; it reports the `pthread_mutex_destroy` vs
  `pthread_mutex_lock` race against the old code).
- **Deferred-queue byte bound changed mid-1.0.0.** The
  `WN_DEFERRED_MAX_BYTES` bound is `WN_MAX_MESSAGE_SIZE + 64 KB`
  (~320 KB) per connection, not the "64 KB" implied before (the bound
  was raised so a full maximum-size message can always fit in the
  deferred queue below the window). The `wn_send` docstring and the
  priority bounds above now state the real number.

- **An RTT sample could be computed from a backwards clock.** `now_ms` is
  supplied by the caller, so a cross-CPU timestamp or a wrapped clock source
  can have it precede a slot's `send_time_ms`. `now_ms - send_time_ms` then
  underflowed on `uint64_t` and the `uint32_t` truncation landed near 4
  billion ms — reported verbatim by `wn_peer_rtt_ms()` and folded into
  `srtt`, from which it never recovers. The sample is now discarded (the
  slot is still acked) rather than clamped, since clamping would still
  poison the estimator. Regression tests:
  `test_rtt_sample_discarded_when_now_goes_backwards` and, end to end
  through the public stats path,
  `test_backwards_now_does_not_poison_rtt_estimator`.
- **`wn_poll_event` read `ep->queue_head` without holding `queue_lock`.**
  The empty-queue paths (non-blocking poll, and a timed wait that expired)
  dropped the lock and then re-read the queue head to decide whether an
  event had arrived -- racing the I/O thread's `push_event`, which writes
  that field under the very same lock. Beyond the data race itself, a
  poller could miss an event that was in fact queued. The decision is now
  made while the lock is held and carried in a local. Found by TSan once
  the suppressions were narrowed (see below); regression test
  `test_threading_nonblocking_poll_against_producer`, which spins on
  non-blocking polls against a concurrent producer -- the shape that hits
  the unlock-then-recheck path, and which a blocking poll mostly hides.
- **`ep->io_thread_started` was a non-atomic `bool`** written by the
  creating thread after `pthread_create` and read by the I/O thread with
  no synchronisation edge between them. Now `atomic_bool`, like the
  adjacent `running`, and both flags are published *before*
  `pthread_create` — storing after the create left a window in which the
  new thread could observe them unset.
- **The 32-bit ack bitmap was narrower than the congestion window.** (The
  bitmap was widened to 64 bits later in this same release, see
  "Ack bitmap widened" below, so the final window is 64.) An
  ack can only name 32 sequences back from the receiver's newest one,
  while the congestion window allowed 256 packets in flight
  (`WN_SSTHRESH_INITIAL_PACKETS` was 64). More than 32 reliable packets
  in flight was therefore a normal steady state: once the receiver's
  horizon advanced past a still-unacked sequence, no future ack could
  name it again, even after the sender retransmitted it and the receiver
  had it. It burned all `WN_MAX_RETRIES` and the connection was torn
  down with `WN_ERR_TIMEOUT`. A loss burst of >=8 consecutive packets
  killed a healthy connection. `WN_CWND_MAX_PACKETS` and
  `WN_SSTHRESH_INITIAL_PACKETS` are now clamped to the ack window
  (32), enforced by `_Static_assert`, and congestion control gates on
  the *span* from each lane's oldest unacked sequence to its next
  sequence rather than the count of unacked slots -- counting
  understated the window exactly in the failing case (early packets
  lost, later ones acked). Regression tests:
  `test_burst_loss_at_cwnd_above_ack_window_no_teardown` (end to end,
  no teardown) and `test_oldest_unacked_tracks_span_not_count`.
- **`wn_poll_event`'s payload borrow was a single endpoint-wide slot.**
  `ep->returned_owned_data` was freed by the *next* poll from *any* thread,
  so two threads polling concurrently meant one thread's poll freed a buffer
  another was still reading — a use-after-free that also made the Rust
  binding's `unsafe impl Sync for Endpoint` unsound, since its `poll_event`
  copies out of that same slot. Borrows are now tracked per (endpoint,
  thread): each poll frees only the calling thread's own previous borrow,
  and `endpoint_free` reclaims whatever is still outstanding. The public
  header, the README's thread-safety note, and the Rust binding now state
  the per-thread borrow explicitly. Regression test (4 concurrent pollers
  over 600 messages): `test_concurrent_pollers_do_not_free_each_others_payloads`
  — ASan reports a heap-use-after-free against the old code.
- **Continuation sends reported the wrong fragment count when the send ring
  filled up.** `wn_channel_send_range`'s ring-full path set
  `*out_sent_frags = i`, but the loop counts from `start_frag`, so on a
  continuation send it over-reported by `start_frag` — claiming fragments
  it never emitted. `flush_deferred` turns that into a continuation parked at
  the wrong `frag_start`, silently skipping those fragments of a message the
  application expects whole. Now `(i - start_frag)`, matching the success
  path. Regression test: `test_partial_send_reports_fragments_actually_sent`.
- **A dropped reorder-ring insert was still acked.**
  `wn_reorder_ring_insert`'s return value was discarded, and the dedupe
  insert preceding it had already recorded the sequence — so a
  `RELIABLE_ORDERED` packet too far ahead of `next_expected` to buffer was
  marked as received and acked. The sender stopped retransmitting it,
  `next_expected` sat behind the gap forever, and every later message on
  that lane was withheld with it. `wn_channel_on_receive` now checks
  `wn_reorder_ring_reachable()` (new; extracted from the ring's own rule)
  *before* touching the dedupe, so an unreachable packet leaves no
  bookkeeping and no ack. Regression test:
  `test_packet_beyond_reorder_window_is_dropped_not_acked`.
- **Receive-window charging was clamped while the release was not.** The
  charge on delivery did `used += min(len, room)`, so for a burst larger
  than the window less was charged than queued; the release on
  `wn_poll_event` subtracted the full event length anyway. `recv_window_used`
  therefore drifted below the real outstanding bytes and the receiver kept
  advertising free window it didn't have — accepting more than it could
  buffer. The charge is now the full length (no clamp);
  `wn_connection_adv_window()` already reports 0 for `used >= size`, so an
  over-count self-limits to "window closed" rather than corrupting the
  arithmetic. Regression test: `test_receive_window_charges_full_length`.
- **`peer_rwnd_capacity` started at 32768, which the peer never
  advertised.** A peer running a smaller receive window
  (`cfg.recv_window_bytes < 32768`) made `send_window_frags()` park
  forever: `rem_bytes <= peer_rwnd_capacity` was true, so the send waited
  for a window that could never grow that big, and any message larger than
  the peer's real window was delivered never, with no error. It now
  starts at 0 ("nothing advertised yet"), which routes sends down the
  stream-fragment-by-fragment path until a real advertisement arrives.
  Regression test: `test_small_peer_window_does_not_park_large_message`
  (4096-byte peer window, 20000-byte message, must arrive).
- **4-byte stack buffer overflow in the handshake retransmit path.**
  `retry_pending_handshakes` copied a pending entry's retained handshake
  packet into a `pkt[WN_CONNECT_RESPONSE_SIZE]` (65-byte) array, but a
  server-side entry retains a `CONNECT_CHALLENGE`, which is 69 bytes.
  Every server handshake whose CHALLENGE was retransmitted (i.e. the
  normal retransmit path, >250 ms) overflowed the I/O thread's stack by
  four bytes. ASan/UBSan don't catch it because the clobbered bytes are
  the following struct member's fields, which the next two statements
  overwrite. `WN_CONNECT_MAX_PACKET_SIZE` (the max over all four
  handshake packet sizes) is now the single source of truth for both
  `pending_t.retry_packet` and the copy-out array, with `_Static_assert`s
  covering every handshake packet so a future size change is a compile
  error rather than a latent overflow. The dead `last_retry_ms` pointer
  (written to `&p->last_retry_ms` then immediately set to NULL) is
  gone. Regression test:
  `test_server_challenge_retransmit_roundtrips_at_full_length` (a real
  retransmitted CHALLENGE must be byte-identical to the original).
- **Fast retransmit had no cooldown and consumed the RTO give-up
  budget.** Every inbound packet whose ack horizon was >=3 sequences
  newer re-fired a retransmit for the same hole, and each of those bumped
  `retry_count` -- the counter `wn_channel_tick` compares against
  `max_retries`. About 18 acks within a second therefore drove
  `retry_count` past `WN_MAX_RETRIES` and destroyed an otherwise healthy
  connection. Slots now carry a `fast_retx_done` flag: set on the
  fast-retransmit path, cleared in `ack_one()`, and skipped while set, so
  each hole is fast-retransmitted at most once per flight. Fast retransmit
  refreshes `send_time_ms` (so the RTO scan doesn't immediately re-fire)
  but no longer touches `retry_count`, which is reserved for RTO retries.
  The comment at `seqbuf.h`'s `wn_send_ring_fast_retransmit` claiming the
  `send_time_ms`/`retry_count` bookkeeping prevented re-flagging was the
  source of the bug; it now describes the actual mechanism. Regression
  tests: `test_fast_retransmit_fires_once_per_hole`,
  `test_fast_retransmit_cooldown_clears_on_ack`.
- **Ack bitmap widened from 32 to 64 bits** (`WN_ACK_WINDOW_BITS`),
  completing the fix above: a 32-bit bitmap against a 64-packet
  congestion window leaves the oldest packet of a full-window burst
  exactly at the edge of reach. The receiver already tracked 256
  sequences (`WN_SEQ_RING_SIZE`) -- only the encoder refused to
  express them. Regression tests:
  `test_ack_bitmap_window_covers_cwnd_in_flight` and
  `test_ack_bitmap_covers_burst_loss_at_full_cwnd` (both fail against a
  32-bit bitmap).
- **"No ack yet" was indistinguishable from "I have sequence 0."** A
  reliable lane that had received nothing still stamped `ack=0,
  ack_bits=0` into its outgoing DATA header -- a valid on-the-wire
  encoding of "I have sequence 0." The receiver applies acks
  unconditionally for reliable lanes, so a peer whose sequence 0 was
  lost had it silently marked acked by that packet: it never
  retransmitted, its reorder ring waited forever, and the same event
  produced a bogus RTT sample and bogus congestion-window growth. DATA
  headers and standalone ACK payloads now carry a 1-bit `ack_valid`
  flag (0 = "this packet carries no ack"), set only once the lane's
  receive dedupe has actually seen something; a clear `ack_valid` makes
  the receiver skip ack application entirely. Regression test:
  `test_no_ack_from_empty_lane_does_not_ack_peer_seq_zero`.
- **Destroying an endpoint left threads blocked in
  `wn_poll_event(timeout = -1)` hanging.** The wait loop woke only on a
  queued event. A blocked poller never returned, and destroy went on to
  free `queue_cond` underneath it. Destroy now sets a shutdown flag and
  broadcasts under `queue_lock`, the wait loops check that flag alongside
  the queue head, and destroy waits for in-flight pollers to drain before
  freeing. A blocked poll returns false once shutdown is observed.
  Regression test: `test_threading_destroy_wakes_blocked_poll`.
- **`wn_connect` silently dialed 127.0.0.1 when `server_addr.host` was
  empty.** The resolve helper fell back to that literal for client
  sockets, hiding caller bugs. An empty host is now
  `WN_ERR_INVALID_ARGUMENT` (a server bind still accepts an empty host
  as "any address"). Regression test:
  `test_connect_empty_host_rejected`.
- **A zero-length send passed NULL to `memcpy`.** `wn_send(..., NULL, 0)`
  reached the fragment encoder, where `memcpy(dst, NULL, 0)` is undefined
  behavior even at length zero. The copy is now guarded, and an empty
  payload round-trips as a zero-length DATA event. Regression test:
  `test_zero_length_send_roundtrips`.
- **A DATA packet with a malformed delivery value corrupted the peer's
  receive window.** The packet was dropped without setting a result. The
  zero-initialized out-param then overwrote `peer_rwnd`, and the sender
  saw a closed window no later advertisement would reopen. Malformed
  delivery now returns `WN_ERR_PROTOCOL_MISMATCH` before any window
  bookkeeping. Regression test:
  `test_malformed_delivery_does_not_clobber_peer_window`.
- **`wn_ws_encode` accepted reserved opcodes.** The old check only
  rejected opcodes above 0xF, but RFC 6455 reserves 0x3-0x7 and 0xB-0xF
  and a peer must drop frames that use them. Encoding is now an allowlist
  of the six defined opcodes. Regression test:
  `test_frame_encode_rejects_reserved_opcodes`.
- **A WebSocket connect that failed synchronously leaked its
  pending-handshake slot.** The immediate-connect path released the entry
  only if `ws_client_finish_connect` dropped peer state. A request-build
  failure held the slot until the 5 s pending expiry. The failure path
  now releases it explicitly. Regression test:
  `test_ws_failed_connect_does_not_leak_pending`.
- **`wn_poll_event` handed out an untracked payload when borrow
  bookkeeping ran out of memory.** The old fallback returned the event
  and leaked the buffer. Its receive-window charge was then never
  released. The event is now dropped (poll returns false, payload freed,
  charge released) rather than handing out a buffer no later poll can
  reclaim.
- **`wn_version_string()` was a hardcoded literal.** It is now expanded
  from `WN_VERSION_MAJOR/MINOR/PATCH`. The string can no longer drift
  from the header. `test_version_string_matches_macros` covers it.

**Added**

- **ABI guards.** The Python and Rust bindings declare their own copies of
  the C structs (ctypes / `#[repr(C)]`) rather than including the header,
  so a field added on the C side and forgotten on a binding side compiles
  cleanly in both languages and only corrupts memory at runtime — exactly
  what happened in 1.0.0, where three `wn_config_t` fields were missing
  from both mirrors. `include/weft_net.h` now has `WN_ABI_ASSERT`
  `_Static_assert`s pinning the 64-bit sizes of `wn_config_t` (56),
  `wn_event_t` (192), `wn_peer_stats_t` (64), and `wn_address_t` (72),
  and the Python test suite asserts the same numbers against the real
  library plus reads `wn_config_default()` back through the mirror (which
  also catches field *order* drift, where sizes agree but offsets don't).

**Changed**

- Wire format, two steps: DATA header `WN_DATA_HEADER_SIZE` 13 → 14
  (new `u8 ack_valid` between `ack_bits` and `rwnd`) and ACK payload
  `WN_ACK_PAYLOAD_SIZE` 10 → 11, then `ack_bits` widened from `u32` to
  `u64` (`WN_DATA_HEADER_SIZE` 14 → 18, `WN_ACK_PAYLOAD_SIZE` 11 → 15).
  **`WN_PROTOCOL_VERSION` bumped 3 → 5.**
- CI now checks Go (`gofmt -l`) and Rust (`cargo fmt --check`) formatting,
  and `make test-bindings` runs the Python suite under pytest first with
  the plain-script runner as a fallback. `CFLAGS`/`LDFLAGS` supplied on
  the command line or in the environment are appended to the required
  defaults instead of replacing them. The C examples validate their port
  argument, reject oversized hostnames instead of truncating silently,
  and check `wn_send`'s return value.

## 1.1.1 (2026-09-25)

**Fixed**

- `gofmt` violations in the Go binding (`weftnet.go`) and the Go
  example (`examples/echo_server/main.go`) that made editors' Go
  linters (e.g. nvim-lint) report a parser error. Formatting only --
  no behavior change; `go vet` and `go test` still pass.
- `.gitignore` pattern for the Go example build output narrowed to the
  binary path so the `examples/echo_server/` directory stays tracked.

**Changed**

- `Makefile` dist/pkg-config targets now read a single `VERSION`
  variable instead of hardcoding the release string.

## 1.1.0 (2026-09-25)

**Added**

- WebSocket transport (`WN_TRANSPORT_WEBSOCKET`): TCP + RFC6455 framing
  with a real HTTP upgrade handshake (`Sec-WebSocket-Key`/`Accept`,
  SHA-1 via OpenSSL EVP) and the existing encrypted weft-net protocol
  inside binary frames (one WN packet per frame). 18 unit tests in
  `tests/test_websocket.c`; 5 loopback integration tests in
  `tests/integration/test_websocket_integration.c`. Path fixed to `/`;
  LAN discovery is UDP-only and returns `WN_ERR_UNSUPPORTED` on
  WebSocket endpoints.
- Integration tests for the previously untested public C APIs:
  `wn_peer_address`, `wn_peer_rtt_ms`, `wn_peer_count`, `wn_send_ex`
  (priority + error paths), and `wn_error_string` (all codes).
- Go binding tests (`bindings/go/weftnet_test.go`, 10 real-socket
  tests): echo, all delivery modes, fragmentation, `SendEx` priority,
  peer stats/capabilities/RTT/count, disconnect, server-full denial,
  duplicate-connect rejection, error formatting.
- Rust binding tests (`bindings/rust/tests/integration.rs`, 11
  real-socket tests + doctest) covering the same surface as Go.
- Python binding tests for `peer_rtt_ms`, `peer_count`, and
  `wn_error_string` (9 tests total, runnable without pytest).
- `make test-bindings` target: runs Python + Go + Rust binding tests
  against the freshly built library.

**Changed**

- Go and Rust bindings built, vetted, and passing tests for the first
  time; both can be exercised with `make test-bindings`.
- CI: `go-bindings` and `rust-bindings` jobs are no longer
  `continue-on-error`; they run `go test` / `cargo test` (plus example
  builds) and fail the build on regressions.
- cgo link flags now embed an rpath to `build/`, so `go test` finds
  `libweft_net.so` without extra environment variables.
- README, CONTRIBUTING, and `CROSS_LANGUAGE_TESTING.md` updated to
  reflect the verified Go/Rust status and new test counts.

## 1.0.0 (2026-09-24)

First stable release. Library version is **1.0.0**
(`WN_VERSION_MAJOR/MINOR/PATCH`, `wn_version_string()`, Python
`__version__` / `version()`, `Cargo.toml`, `pyproject.toml`). Wire
protocol is **`WN_PROTOCOL_VERSION` 3**.

Code review pass over the 0.1.0 core; all findings fixed with regression
tests (`make` warning-free, `make test` green under ASan/UBSan). Wire
format changed: **`WN_PROTOCOL_VERSION` bumped to 3** (see below).

Second review pass (same day): fixed one-way-reliable delivery (no
standalone acks -- receiver had nothing to piggyback on), peer-rwnd
accounting for in-flight bytes, send-ring overwrite of unacked slots,
backoff overflow on long give-up paths, discovery random nonces +
`from_address` provenance, handshake/discovery flood rate limits, and
several smaller correctness/docs gaps. Protocol bumped **2 → 3**. New
regression tests: large reliable messages (40 KB / 100 KB), continuation
parking under ring pressure, one-way reliable over simulated and real
sockets, send-ring overwrite refusal, discovery nonce capture over a
real loopback probe, and Python `send_ex`/peer-stats coverage.

Core transport slice: congestion control, flow control, per-connection
rate limiting, priority/QoS per send, and handshake capability
negotiation -- each with regression tests.

- **Congestion control (packet-based Reno).** Reliable sends are gated
  by a congestion window (initial 10 packets) that grows on acks and
  collapses on loss (RTO → cwnd=1; fast-retransmit → cwnd=ssthresh).
  Sends that exceed the window park in the deferred queue and flush when
  budget reopens.
- **Flow control.** DATA headers now carry a u16 receive window (wire
  format: `WN_DATA_HEADER_SIZE` 11 → 13). A sender defers when
  `peer_rwnd` is exhausted; the receiver releases the charge as the
  application consumes events via `wn_poll_event`. `wn_channel_*` and
  `wn_send_ring_ack` gained out-params for the newly-acked count and
  advertised window.
- **Per-connection rate limiting.** `config.max_send_bytes_per_sec`
  (0 = unlimited) drives a token bucket with a 1 s burst cap; failed
  window checks never steal tokens; retransmits/keepalives bypass the
  limiter.
- **Priority/QoS.** New `wn_send_ex(..., priority)` (and
  `WN_PRIORITY_*` constants). Deferred messages are sorted descending by
  priority (stable FIFO within a priority) and flushed highest-first as
  window/rate budget opens. Bounds: 128 messages /
  (WN_MAX_MESSAGE_SIZE + 64 KB) payload bytes per connection; overflow
  returns `WN_ERR_QUEUE_FULL`.
- **Capability negotiation.** REQUEST and CHALLENGE carry a u32
  `WN_CAP_*` bitmask (`WN_CAP_FLOW_CONTROL`, `WN_CAP_PRIORITY`,
  `WN_CAP_RATE_LIMIT`); both sides store the intersection and expose it
  via `wn_peer_capabilities`. `WN_CAP_FLOW_CONTROL` is always forced on.
  Wire sizes: REQUEST 64 → 68 bytes, CHALLENGE 67 → 69.
- **Connection migration (`WN_CAP_MIGRATION`).** When a peer's source address
  changes mid-session (a NAT rebind, or a switch from Wi-Fi to cellular), the
  connection follows the new address without reconnecting. The new address is
  validated before any traffic moves. The server sends an encrypted
  `WN_PKT_PATH_CHALLENGE` to the new address, and the peer has to echo the
  token back in a `WN_PKT_PATH_RESPONSE` sent from that address. Until then,
  data continues to the old address. Bytes sent to an unvalidated address are
  capped at 3x the bytes received from it, so a forged source address cannot
  direct traffic at a third party. A new address only starts validation after
  an authenticated packet arrives from it, so an attacker without the session
  key cannot trigger a move. The challenge is retransmitted every 500 ms and
  abandoned after 5 s without a reply. Both peers must advertise the bit for
  migration to run, so a peer that does not support it never sees the new
  packets. The feature is on by default. Clear `WN_CAP_MIGRATION` in
  `wn_config_t.capabilities` to turn it off. The packet types are new codes
  rather than a protocol version bump.
- **Standalone ACKs (protocol v3).** New encrypted `WN_PKT_ACK` packet so
  reliable traffic flowing one way (client → server with no reverse
  application data) still gets acks without waiting for a piggyback
  opportunity. Discovery probe nonces are now random (never zero) rather
  than a counter, so an off-path guesser can't forge a valid reply.
  **`WN_PROTOCOL_VERSION` bumped 2 → 3** for these wire changes.
- **Handshake retransmission.** `CONNECT_REQUEST`, `CONNECT_CHALLENGE`,
  and `CONNECT_ACCEPTED` are now retried on a 250 ms timer with a finite
  budget (`WN_ACCEPT_RETRIES` for the final accept), instead of a single
  fire-and-forget send that left a lost packet stalling until idle
  timeout. Duplicate in-flight `REQUEST`s re-send the cached `CHALLENGE`
  rather than colliding on the pending table; `DENY` tears down a
  half-open client connection cleanly.
- **`UNRELIABLE_SEQUENCED` + fragmentation.** The stale-drop gate was
  applied per fragment sequence number, so a reordered earlier fragment
  was dropped and the message never reassembled. The gate now runs once
  per complete message (against that message's highest fragment seq);
  every fragment reaches reassembly first.
- **Reassembly expiry on every tick.** `wn_channel_tick` now calls
  `wn_reassembly_expire` on each lane, so incomplete messages are
  reclaimed after `WN_REASSEMBLY_TIMEOUT_MS` (8 s) instead of only under
  slot-eviction pressure.
- **`encryption_enabled = false` rejected.** There is no cleartext mode;
  `wn_server_create`/`wn_client_create` return `WN_ERR_UNSUPPORTED`
  rather than silently encrypting (or shipping a protocol hole).
- **Discovery hardening.** Replies must echo the most recent probe's
  random nonce (delayed/forged replies are dropped); the event's
  `from_address` comes from the packet's socket source, not the
  attacker-controlled body. Discovery has its own rate-limit budget
  (200/s/endpoint), separate from the handshake limiter, so a flood of
  probes can't starve connect attempts. Handshake and discovery
  processing are rate-limited so response floods can't spin the I/O
  thread.
- **`max_connections` clamped** to the hard internal cap (512) at
  endpoint create, so discovery advertises the real limit instead of a
  value that would pass REQUEST-time checks and then fail silently at
  slot allocation.
- **Duplicate `wn_connect` rejected.** A second connect to the same
  address while one is in flight or established returns
  `WN_ERR_ALREADY_CONNECTED` instead of colliding on pending-table
  lookups.
- **`server_name` copied at create.** The endpoint owns a copy of
  `config.server_name`; clobbering the caller's buffer after
  `wn_server_create` no longer changes what discovery reports.
- **Endpoint failure cleanup.** All create failure paths (resolve,
  socket, bind, I/O thread) free via `endpoint_free` — sockets, pending
  entries, connection table, queue, mutexes, and the server secret —
  instead of leaking a partial endpoint.
- **Dead pending state removed.** `PENDING_CLIENT_AWAIT_ACCEPTED` is now
  released/teardown correctly on confirm, deny, and expiry (including
  destroying half-open client connections so `CONNECT_FAILED` is not
  delivered twice).
- **Binding ABI fix.** Python's `_Config` and Rust's `wn_config_t`
  mirror were missing the three new `wn_config_t` fields added above,
  so `wn_config_default` wrote past the end of the binding's struct
  (stack corruption / SIGSEGV at teardown in the Python CI job). Both
  mirrors now match C's layout (56 bytes); Go uses the real C header
  via cgo and was unaffected.
- **Regression tests** for the above: version string matching
  `WN_VERSION_*`, sequenced out-of-order fragments,
  channel-tick reassembly expiry, ACCEPTED retransmit budget,
  `encryption_enabled` rejection, duplicate connect, discovery wrong
  nonce + rate limit (raw-socket injection, works without broadcast),
  `max_connections` clamp, `server_name` copy, congestion-window gating
  and loss collapse, peer-window park/resume, rwnd wire round-trip,
  rate-limit defer + recovery, priority flush order, deferred-queue
  full, capability store, and handshake capability intersection
  (integration, real sockets).
