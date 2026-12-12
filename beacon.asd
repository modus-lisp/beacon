;;;; beacon.asd

(defsystem "beacon"
  :description "A Nostr relay in pure Common Lisp: an append-only event log,
                in-memory unboxed indexes, a parallel signature-verify pool,
                a single group-commit writer, and indexed live fanout."
  :version "0.1.0"
  :author "ynniv"
  :license "MIT"
  :depends-on ("secp256k1-fast"      ; BIP340 Schnorr (the curve multiply)
               "natrium"             ; SHA-256 (with a midstate), SHA-1
               "cram"                ; CRC-32 of every log record
               "json-simple"         ; the JSON reader
               "sb-bsd-sockets"      ; listening socket (SBCL contrib)
               "sb-posix")           ; fsync, pipe (SBCL contrib)
  :serial t
  :components
  ((:module "src"
    :serial t
    :components
    ((:file "packages")
     (:file "util")       ; octet buffers, hex, utf-8, time, logging
     (:file "hash")       ; SHA-256 (midstate), SHA-1, CRC32 from natrium/cram; base64, SipHash-2-4
     (:file "json")       ; JSON reader (json-simple) + NIP-01 writer
     (:file "event")      ; parse / validate / canonical id / stored form
     (:file "verify")     ; BIP340 verify with a decoded-pubkey cache
     (:file "nip44")      ; NIP-44 v2 decryption for encrypted UDP datagrams
     (:file "filter")     ; NIP-01 filters: parse, match
     (:file "log")        ; the append-only event log on disk
     (:file "index")      ; in-memory unboxed indexes (single writer, lock-free readers)
     (:file "store")      ; open/replay, insert (replaceable, deletion, expiry)
     (:file "query")      ; planner + top-k executor over the indexes
     (:file "platform")   ; sockets, poll(2), nonblocking read/write
     (:file "websocket")  ; HTTP upgrade, frames, NIP-11
     (:file "server" :if-feature (:not :modus))   ; I/O threads, connections, write queues
     (:file "server-modus" :if-feature :modus)    ; modus: connections of one owner thread
     (:file "relay")      ; the Nostr protocol: EVENT REQ CLOSE COUNT, fanout
     (:file "udp-sub")    ; UDP subscriptions: challenge, sealed delivery
     (:file "relay-modus" :if-feature :modus)     ; modus: the relay as one event loop
     (:file "main"))))    ; the beacon command (bin/beacon): MAIN returns an exit code
  :in-order-to ((test-op (test-op "beacon/test"))))

(defsystem "beacon/test"
  :depends-on ("beacon" "cl-nostr" "json-simple")   ; cl-nostr: an independent client to test against
  :components ((:module "test" :serial t
                :components ((:file "test")
                             (:file "network")
                             (:file "cli-test"))))   ; bin/beacon's arguments, in the image
  ;; RUN returns NIL on a failure, and test-op ignores what PERFORM returns: signal.
  :perform (test-op (o c)
             (unless (uiop:symbol-call '#:beacon.test '#:run) (error "beacon: test failures"))
             (uiop:symbol-call '#:beacon.cli-test '#:run)))
