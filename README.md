# beacon

A **Nostr relay in pure Common Lisp**: no FFI, no foreign libraries, no
LMDB/RocksDB/SQLite underneath. Built to stay **low-latency under heavy load
with millions of stored events**, and measured doing it (below).

Siblings: [cl-nostr](../cl-nostr) is the client (and this relay's independent
test oracle); [secp256k1-fast](../secp256k1-fast) supplies the BIP340 curve
arithmetic; [json-simple](../json-simple) is the JSON reader.

## ⚠️ Status

New, unaudited research software. The protocol surface is NIP-01, 09, 11, 40
and 45; there is no NIP-42 AUTH, no NIP-50 search, no permessage-deflate, and
no TLS (put it behind a reverse proxy for `wss://`). No warranty (see
[LICENSE](LICENSE)).

## Run it

```sh
bin/beacon --port 7777 --dir ./beacon-data --name "my relay"
bin/beacon compact --dir ./beacon-data   # offline: drop replaced/deleted/expired events
bin/beacon --help                        # every option
bin/test                                 # the test suite (offline; about 15 seconds)
```

Both are Lisp files that run on `$LISP` (default `sbcl`): `LISP=modus bin/test`. In a
running image, `(beacon:main '("--port" "7777"))` is the same command without a process.
On SBCL, `bin/beacon` gives the relay a 16 GB heap (`BEACON_HEAP`; about 250 bytes an
event) by starting `$LISP` again with it.

Options (`src/main.lisp`): `--host`, `--port`, `--dir`, `--io-threads`,
`--verify-threads`, `--query-threads`, `--fanout-threads`,
`--fsync always|interval|never`, `--fsync-interval-ms`, `--events-per-second`,
`--event-burst`, `--reqs-per-second`, `--req-burst`, `--max-connections`,
`--name`, `--description`, `--pubkey`, `--contact`, `--log-level`, `--udp-port`,
`--udp-secret` (UDP subscriptions: `make-config :udp-max-subscriptions`,
`:udp-subscription-max-ttl`).
`GET /stats` returns counters, latency percentiles and GC pauses as JSON.

## UDP ingest (single-datagram events)

`--udp-port N` (or `make-config :udp-port`) also listens for events on UDP,
on the same host as the WebSocket listener. One datagram carries one signed
event in the NIP-01 JSON form, and that is the whole exchange: no handshake, no
connection, no reply. Whatever is wrong with a datagram (not JSON, a bad
signature, longer than `udp-max-datagram`, which defaults to the 1472 bytes that
fit one unfragmented Ethernet frame) it is dropped in silence, so a sender learns
nothing from the relay, not even that it was refused. Accepted events take the
same path as WebSocket EVENTs (duplicate check, policy, verification, group
commit, live fanout), and share `events-per-second` / `event-burst` through a
token bucket of their own.

```sh
bin/beacon --port 7777 --udp-port 7778
nak event -k 1 -c "hello" --sec $(nak key generate) | nc -u -w1 127.0.0.1 7778
```

The design is from laantungir's "UDP nostr" (github.com/laantungir/udp_nostr,
`README.md`): the event's own signature takes the place of a handshake, so a
probe sees a silent UDP port.

**Encrypted datagrams (NIP-44 v2).** With `--udp-secret HEX` (64 hex digits; or
the `BEACON_UDP_SECRET` environment variable, which keeps it out of the process
list), the relay also accepts events sealed to its public key, which it logs at
startup. An encrypted datagram is the sender's ephemeral x-only pubkey (32 bytes)
followed by a NIP-44 v2 payload. Plaintext and encrypted datagrams share the
port: a datagram opening with `{` is tried as JSON first, then as encrypted
framing, so an encrypted datagram whose ephemeral key begins with `{` still
opens. Decryption costs one constant-time curve multiply, and it sits behind the
rate limit, so a flood of encrypted garbage is bounded the same as a flood of
plaintext. The primitives (ChaCha20 per RFC 8439, HMAC and HKDF on the relay's
SHA-256) are in `src/nip44.lisp`, validated against the official NIP-44 vectors
in `test/nip44.vectors.json` (paulmillr/nip44).

```sh
bin/beacon --port 7777 --udp-port 7778 --udp-secret "$(cat relay.hex)"
```

`test/network.lisp` (`run-udp-tests`) covers it end to end: valid, duplicate,
forged, garbage and oversize datagrams, a live WebSocket subscriber, and silence
back to the sender; then, through cl-nostr's sealed sender, an encrypted datagram
opened and stored, one sealed to another key and one altered, both refused, and
one whose ephemeral key begins with `{`.

## UDP subscriptions (live events back, one datagram each)

The same port also carries events *out*, so a client with no WebSocket or TCP
stack (a microcontroller, a PDA on a serial IP link) can read as well as publish.
The exchange (`src/udp-sub.lisp`):

1. **Request.** The client sends an event of kind **20444** signed by the key it
   wants deliveries sealed to. Its `content` is a JSON array of NIP-01 filters; a
   `["ttl","<seconds>"]` tag sets the lifetime (default 300, at most
   `udp-subscription-max-ttl`, 3600; `0` cancels). It may go in the clear or sealed
   to the relay, like any datagram. The relay never stores or fans out this kind.
2. **Challenge.** A datagram's source address proves nothing, so the relay sends
   nothing to an address that has not answered it. A request without the right
   `["challenge","<hex>"]` tag draws one datagram back, `["CHALLENGE","<hex>"]`,
   and nothing else. The reply is sealed to the request's key and is smaller than
   the request, so the port cannot be used to amplify traffic at a forged
   address. The value is an HMAC of the key, the address and a five-minute window
   under a per-process secret. The relay keeps no state for an unanswered request.
3. **Live.** The client sends the request again with the challenge echoed. The
   relay installs it (one subscription per key; a new request replaces the old)
   and answers `["SUBSCRIBED",<ttl>]`. From then on, every new event that matches
   arrives as `["EVENT",<event>]`, whether it came in by WebSocket or UDP. Live
   events only: no stored events and no EOSE. An event too large for one datagram
   is skipped.
4. **Renew.** The client sends the request again before the TTL runs out, which
   also keeps a NAT mapping open. A challenge stays valid for one window past its
   own, so a client that renews at least every five minutes keeps its value; a
   stale one gets a fresh CHALLENGE.

Every relay-to-client datagram is a 32-byte ephemeral x-only pubkey followed by a
NIP-44 v2 payload sealed to the subscriber, the same framing the relay accepts.
Each subscription keeps one ephemeral key from install to expiry, so a delivery
costs one ChaCha20 and one HMAC rather than a curve multiply. A sealed datagram
shows only that its sender knew the subscriber's public key, so clients should
check each delivered event's signature. `udp-max-subscriptions` (default 1024,
`0` refuses all) bounds the table, and `GET /stats` reports `udp_subscriptions`.
No `--udp-secret` is needed: only sealing requests *to* the relay needs one.

cl-nostr's `udp-subscribe` / `udp-next-event` / `udp-unsubscribe`
(`cl-nostr.udp`) are a client. `test/network.lisp`
(`run-udp-subscription-tests`) covers the exchange from a plain socket (an unsigned
request draws nothing; the challenge is smaller than the request and only the
requester can open it; nothing is delivered before the echo; deliveries after it;
`ttl 0` cancels) and end to end through cl-nostr, with requests sealed to the relay,
a WebSocket event delivered by UDP, and an oversize event skipped.

Two hooks, available from Lisp (`make-config`), not the command line:
`:event-policy` (a function of each parsed EVENT: accept, refuse with a
reason, or accept now and ingest N seconds later; for test networks and
operator policy) and `:retain-ephemeral` / `:ephemeral-ttl` (keep matching
ephemeral events in memory for a while and return them to REQ filters that
set `since`, for clients that poll for replies instead of subscribing first).

## Design

```
I/O threads ──EVENT──▶ verify pool ──▶ writer (group commit) ──▶ fanout shards
     │                                     │ OK                    │ live EVENTs
     └──REQ/COUNT──▶ query pool ──stored EVENTs, EOSE──────────────┘
```

**Storage is an append-only log plus in-memory indexes.** The log
(`events.log`) is the only persistent state: CRC-framed records, each a small
binary header (created_at, kind, id, pubkey, d-tag hash, tag key hashes)
followed by the event's JSON exactly as it is sent to clients. A query result
is a copy of stored bytes, never a re-serialization. Startup replays the
headers without parsing any JSON, assigns serials in `created_at` order and
rebuilds the indexes, so every posting list starts out sorted.

**The indexes contain no per-event heap object.** SBCL's collector stops every
thread, and its cost scales with the live boxed objects it has to copy. So
events are columns of unboxed integers, short posting lists are nodes in shared
unboxed arrays, and long ones are three objects each. With 5 million events the
heap is about 1.1 GB, and a *full* collection takes ~80 ms. The ones that
happen while serving are mostly nursery collections, and the longest seen
under the load below was 20–35 ms.

**No single step is proportional to the size of the store.** Big vectors are
chunked (appending never copies data) and hash tables resize incrementally (old
and new tables coexist; each insert migrates a few slots). Before this, one
doubling at 5M events stalled the writer for most of a second.

**One writer, lock-free readers.** The writer thread publishes a serial count
after everything mentioning the event is written; readers take the count first
and never look past it. Queries run on their own pool against that snapshot,
concurrently with ingest.

**Signature verification runs in parallel and is cheap per author.** Most of
`schnorr-verify`'s cost was lifting the x-only pubkey to a curve point (a
bignum `mod-expt`, ~175 KB of garbage). beacon caches the lifted point per
author and calls the double-scalar multiply directly.

**Group commit with an explicit durability policy.** The writer takes
everything waiting and appends it in one write. `--fsync interval` (the
default) acknowledges after `write(2)` and fsyncs every 50 ms. A *process* crash
loses nothing; a *machine* crash can lose up to one interval. `--fsync always`
acknowledges only after fsync; `never` leaves it to the kernel.

**Queries pick one candidate source** — ids; replaceable slots (so
`{"authors":[…],"kinds":[0]}` is a hash lookup); the smallest of the authors /
one `#tag` / kinds posting lists; or everything — and keep the `limit` newest
in a bounded heap. Long lists are scanned backwards a block of 64 at a time.
Each block carries its min/max `created_at` and a running max, so the scan
stops as soon as nothing older can make the cut.

**Live delivery is indexed and sharded.** A new event is matched only against
subscriptions registered under its id, author, tag keys or kind (plus filters
with none of those), not against every subscription. Each fanout shard
exclusively owns the subscriptions of its connections, so there is no lock: an
earlier version had one, and a watchdog backtrace caught I/O threads waiting on
it for three seconds. Subscriptions are **gap-free**: a query runs against the
snapshot its shard reported when it registered the subscription, matches that
arrive meanwhile are parked, and they are delivered after `EOSE`.

**Sending allocates nothing in the common case.** Frames are built in a
per-thread scratch buffer and written straight to the non-blocking socket;
only bytes the kernel refuses are copied into the connection's queue. A
connection whose queue passes 32 MB is dropped as a slow consumer.

**Platform seam.** Everything OS-specific is in `src/platform.lisp`: SBCL's own
sb-bsd-sockets for the listener, sb-unix for `poll(2)` / `read` / `write` on
raw descriptors, sb-posix for fsync. A modus port replaces that file.

## Measured

On a shared 2×64-core EPYC 7C13 box (about 2.1 GHz under its frequency
scaling, other jobs running). The store held **5 million events** (a skewed
synthetic mix: notes, replies, reactions, zaps, contact lists, long-form). The
load generator runs in a separate process, publishes **open-loop** (latency
counted from the *scheduled* send time, so a stall is not hidden), signs every
event for real, and reports its own GC so client pauses are not blamed on the
relay. `--fsync interval`.

| load | publish → OK p50 / p99 / max | live delivery p50 / p99 / max | REQ → EOSE p50 / p99 / max |
|---|---|---|---|
| 2,000 events/s · 50 listeners · 16 queriers | 0.64 / 11 / 36 ms | 1.7 / 17 / 55 ms (51k deliveries/s) | 0.9 / 14 / 53 ms (7,600 queries/s) |
| 16,000 events/s · 10 listeners · 8 queriers | 0.70 / 18 / 44 ms | 0.8 / 20 / 51 ms (81k deliveries/s) | 0.5 / 14 / 40 ms (4,100 queries/s) |
| 2,000 events/s · 500 listeners · 16 queriers | 0.70 / 17 / 37 ms | 0.9 / 18 / 38 ms (25k deliveries/s) | 0.4 / 12 / 47 ms (9,800 queries/s) |

The query mix: profile and contact-list fetches, author feeds, 300-author home
feeds, threads (`#e`), notifications (`#p`), hashtags and the global feed.
Single-query latencies with no load, 5M events (`bench/store-bench.lisp`,
including reading every result's JSON): profile 10 µs, thread 7 µs, hashtag
143 µs, global feed 100 µs, notifications 260 µs, 300-author home feed ~2–6 ms.

Other numbers: bulk insert into the store ~200k events/s (writer alone);
restart replays 5M events in ~27 s; ~220 bytes of RAM per event.

With `--fsync always` on this (busy, shared) disk, publish p99 is dominated by
fsync spikes from other tenants; the relay-side stages are unchanged.

## Testing

`bin/test` runs:

- the primitives against published vectors (SHA-256, SHA-1, SipHash, CRC32,
  BIP340), and the JSON reader on hostile input;
- the chunked vectors and incrementally-resized tables across 64K-chunk and
  resize boundaries, checking lookups *during* migration;
- the store against a **brute-force reference model** — random events, random
  filters, the same answers before and after a restart, at 3k and 100k events;
- replay of a log through 4 KB chunks (hundreds of refills, records straddling
  every boundary);
- the relay over real sockets, driven by **cl-nostr**: publish, duplicate, bad
  signature, unicode round trip, live delivery, a subscriber that joins
  mid-stream and must see every one of 300 events exactly once, COUNT, CLOSED,
  NOTICE, NIP-11, and durability across a restart;
- `bin/beacon`'s arguments and usage, in the image (`test/cli-test.lisp`).

Each structural test has been shown to fail with the bug it targets put back
(the model test with `until` ignored, the replay test with the original
`read-sequence` bug, the table test with lookups that skip the old table).

## Benchmarks

```sh
QL='(load (merge-pathnames "quicklisp/setup.lisp" (user-homedir-pathname)))'

LISP=${LISP:-sbcl}
# store only: load 5M synthetic events, restart, measure GC and query latency
$LISP --dynamic-space-size 32GB --eval "$QL" --eval '(require :beacon)' \
     --load bench/gen.lisp --load bench/store-bench.lisp \
     --eval '(beacon.bench::store-bench :n 5000000 :dir "/tmp/beacon-bench/")' --quit

# a relay over that store …
$LISP --dynamic-space-size 32GB --load bench/serve.lisp \
     --eval '(beacon.bench::serve :dir "/tmp/beacon-bench/" :port 47777)'

# … and, in another process, the load
$LISP --dynamic-space-size 32GB --eval "$QL" --eval '(require :beacon/test)' \
     --load bench/gen.lisp --load bench/load.lisp \
     --eval '(beacon.bench::load-run :port 47777 :publishers 16 :publish-rate 1000 :listeners 10 :queriers 8 :seconds 15)'
```

- `bench/gen.lisp` — the synthetic event mix
- `bench/store-bench.lisp` — bulk load, restart time, GC cost, query latency
- `bench/serve.lisp` — a relay for load tests, with a watchdog that prints an
  I/O thread's backtrace when an iteration runs over 200 ms, and an on-demand
  profiler (`touch /tmp/beacon-prof-alloc` or `-cpu`)
- `bench/load.lisp` — the network load generator described above

## License

MIT — see [LICENSE](LICENSE).
