;;;; src/relay.lisp — the Nostr protocol, and the pipeline behind it.
;;;;
;;;;   I/O threads ──EVENT──▶ verify pool ──▶ writer (group commit) ──▶ fanout
;;;;        │                                     │ OK                    │ live EVENTs
;;;;        └──REQ/COUNT──▶ query pool ──stored EVENTs, EOSE──────────────┘
;;;;
;;;; Every stage is a thread (or pool) with a bounded queue in front of it, so a
;;;; burst of one kind of work cannot starve another: a flood of EVENTs saturates
;;;; the verify pool while queries keep running on theirs, and an expensive
;;;; query occupies one query worker, not an I/O thread.  When a queue is full
;;;; the client is told "rate-limited:" at once rather than made to wait.
;;;;
;;;; THE FANOUT THREAD OWNS THE SUBSCRIPTION INDEX.  Nothing else reads or writes
;;;; it, so it needs no lock.  (It had one; under load the fanout thread held it
;;;; while writing each live event to every matching socket, and I/O threads
;;;; handling CLOSE queued behind it for up to three seconds — measured, with a
;;;; watchdog backtrace.)  Other threads send it messages on its own queue,
;;;; interleaved with the events: :REGISTER, :LIVE and :UNREGISTER.  An I/O
;;;; thread therefore never waits for fanout; it flags a closed subscription and
;;;; posts :UNREGISTER.
;;;;
;;;; GAP-FREE SUBSCRIPTIONS.  A REQ must deliver every matching event exactly
;;;; once: stored ones, EOSE, then live ones.  The fanout thread processes stored
;;;; events in serial order and FANNED is the first serial it has not processed.
;;;; A query worker posts :REGISTER and waits for the fanout thread to index the
;;;; subscription and answer with FANNED at that instant; it then queries the
;;;; snapshot BELOW FANNED, and everything at or above it comes through fanout.
;;;; While the query runs, fanout parks matches in the subscription's PENDING
;;;; list; after EOSE the worker posts :LIVE and fanout flushes PENDING behind the
;;;; EOSE and delivers directly from then on.
;;;;
;;;; ON MODUS the pipeline is different (relay-modus.lisp): modus threads share no
;;;; heap, so one owner thread holds every structure here and runs the protocol
;;;; below as an event loop; only signature checks go to other threads.  The
;;;; definitions marked #-modus are the threaded pipeline's and have modus
;;;; counterparts there.

(in-package #:beacon)

;;; ---- configuration ------------------------------------------------------------------

(defstruct (config (:constructor make-config
                       (&key (host "127.0.0.1") (port 7777) (dir "./beacon-data/")
                             (io-threads 4) (verify-threads 4) (query-threads 4) (fanout-threads 2)
                             (sync :interval) (fsync-interval-ms 50) (max-message (* 512 1024)) (max-subscriptions 50)
                             (max-filters 20) (max-connections 20000)
                             (events-per-second 50) (event-burst 200)
                             (reqs-per-second 50) (req-burst 200)
                             (verify-queue 4096) (query-queue 4096)
                             (name "beacon") (description "A Nostr relay in pure Common Lisp.")
                             (pubkey nil) (contact nil)
                             (event-policy nil) (retain-ephemeral nil) (ephemeral-ttl 600)
                             (udp-port nil) (udp-max-datagram 1472) (udp-secret nil)
                             (udp-max-subscriptions 1024) (udp-subscription-max-ttl 3600))))
  host port dir io-threads verify-threads query-threads fanout-threads sync fsync-interval-ms max-message max-subscriptions
  max-filters max-connections events-per-second event-burst reqs-per-second req-burst
  verify-queue query-queue name description pubkey contact
  ;; UDP-PORT: NIL, or a port to ingest signed events from as single datagrams (on
  ;; HOST, same as the WebSocket listener).  The events share EVENTS-PER-SECOND and
  ;; EVENT-BURST, through a bucket of their own.  UDP-MAX-DATAGRAM: larger datagrams
  ;; are dropped unread, since they would have been fragmented on the way.
  udp-port udp-max-datagram
  ;; UDP-SECRET: NIL, or the relay's secret key as 64 hex digits.  With it set, a UDP
  ;; datagram may instead be NIP-44 v2 encrypted to the relay's public key (logged at
  ;; startup), so a passive observer cannot read the event.  Plaintext still works.
  udp-secret
  ;; UDP-MAX-SUBSCRIPTIONS: how many keys may hold a UDP subscription at once (one
  ;; each; see udp-sub.lisp), 0 to refuse them all.  UDP-SUBSCRIPTION-MAX-TTL: the
  ;; longest a subscription lives without renewal, in seconds.
  udp-max-subscriptions udp-subscription-max-ttl
  ;; EVENT-POLICY: NIL, or a function of a parsed (not yet verified) EVENT, called on
  ;; an I/O thread.  It returns NIL to accept, :DROP or (:DROP "reason") to refuse
  ;; with OK false "blocked: reason", a positive number of seconds to accept now
  ;; (OK true) and ingest that much later, or (:DUP SECONDS) to ingest it now and
  ;; deliver it to live subscribers a second time SECONDS later (a duplicate
  ;; delivery: the store still holds it once).  For test networks and operator policy.
  event-policy
  ;; RETAIN-EPHEMERAL: NIL, or a predicate on an ephemeral event.  Events it accepts
  ;; are kept in memory for EPHEMERAL-TTL seconds and returned, after the stored
  ;; results, to REQ filters that set "since".  Off the NIP-01 path: for clients
  ;; that poll for replies instead of subscribing before they ask.
  retain-ephemeral ephemeral-ttl)

;;; ---- statistics ----------------------------------------------------------------------

(defconstant +hist-buckets+ 32)   ; bucket i: latency in [2^i, 2^(i+1)) microseconds

(defstruct (stats (:constructor make-stats))
  (received 0 :type sb-ext:word) (stored 0 :type sb-ext:word) (duplicates 0 :type sb-ext:word)
  (rejected 0 :type sb-ext:word) (invalid 0 :type sb-ext:word) (busy 0 :type sb-ext:word)
  (reqs 0 :type sb-ext:word) (counts 0 :type sb-ext:word) (delivered 0 :type sb-ext:word)
  (udp 0 :type sb-ext:word)                ; datagrams read from the UDP port
  (udp-subscriptions 0 :type sb-ext:word)  ; live UDP subscriptions (a gauge; udp-sub.lisp)
  (ingest-hist (make-array +hist-buckets+ :element-type 'sb-ext:word :initial-element 0)
   :type (simple-array sb-ext:word (*)))
  (query-hist (make-array +hist-buckets+ :element-type 'sb-ext:word :initial-element 0)
   :type (simple-array sb-ext:word (*)))
  ;; where ingest time goes: queued for verify, verifying, queued for the writer, committing
  (stage-hists (loop repeat 4 collect (make-array +hist-buckets+ :element-type 'sb-ext:word :initial-element 0))))

(defun record-latency (hist t0)
  (let ((us (max 1 (- (now-us) t0))))
    (sb-ext:atomic-incf (aref hist (min (1- +hist-buckets+) (1- (integer-length us)))))))

(defun hist-percentile (hist p)
  "Upper bound (us) of the bucket holding the P-th percentile."
  (let* ((total (reduce #'+ hist)) (want (* p total)) (acc 0))
    (if (zerop total) 0
        (dotimes (i +hist-buckets+ (ash 1 +hist-buckets+))
          (incf acc (aref hist i))
          (when (>= acc want) (return (ash 1 (1+ i))))))))

;;; ---- GC pauses ------------------------------------------------------------------------
;;; SBCL's collector stops every thread, so a pause is latency paid by every
;;; request in flight.  The relay reports them rather than leaving it a guess.

(defvar *gc-count* 0)
(defvar *gc-max-ms* 0)
(defvar *gc-total-ms* 0)
(defvar *gc-last-run-time* 0)
(defvar *gc-pauses* (make-array 32 :element-type 'sb-ext:word :initial-element 0)
  "Histogram of pause lengths: bucket i is [2^i, 2^(i+1)) microseconds.")

(defun note-gc ()
  (let* ((now sb-ext:*gc-run-time*)
         (us (round (* 1000000 (- now *gc-last-run-time*)) internal-time-units-per-second)))
    (setf *gc-last-run-time* now)
    (incf *gc-count*)
    (incf *gc-total-ms* (round us 1000))
    (setf *gc-max-ms* (max *gc-max-ms* (round us 1000)))
    (incf (aref *gc-pauses* (min 31 (integer-length (max 1 us)))))))

(defun install-gc-monitor ()
  (setf *gc-last-run-time* sb-ext:*gc-run-time*)
  (pushnew 'note-gc sb-ext:*after-gc-hooks*))

;;; ---- the relay -------------------------------------------------------------------------

(defstruct (relay (:constructor %make-relay))
  config store server
  (stats (make-stats))
  verify-q writer-q query-q
  (threads '())
  (retained '())                          ; (arrival-us . event), newest first
  (retained-lock (sb-thread:make-mutex :name "retained"))
  (running t)
  (fanouts #() :type simple-vector)       ; the fanout shards
  (udp nil)                               ; the UDP ingest socket, when UDP-PORT is set
  (udp-limit nil)                         ; its token bucket (a CSTATE), made with it
  (udp-key nil)                           ; the relay's secret scalar, when UDP-SECRET is set
  (udp-subs '())                          ; live UDP subscriptions (USUBs), replaced whole, never mutated
  (udp-mac nil)                           ; 32 random octets keying the return-routability challenge
  (udp-out nil))                          ; events for the UDP delivery thread (not on modus)

;;; A FANOUT shard owns the live subscriptions of the connections assigned to
;;; it (by connection id) and sees EVERY stored event, in serial order.  Each
;;; shard therefore has its own FANNED, and a subscription's snapshot comes from
;;; its own shard.  Sharding by connection keeps each connection's events in
;;; order while matching and socket writes run on several threads.
(defstruct (fanout (:constructor %make-fanout))
  (q (make-bqueue))
  (by-id (make-hash-table :test 'eql))
  (by-author (make-hash-table :test 'eql))
  (by-tag (make-hash-table :test 'eql))
  (by-kind (make-array 65536 :initial-element nil))
  (wildcard '())
  (fanned 0 :type fixnum)
  (seq 0 :type fixnum))

(defun sub-fanout (relay sub)
  (let ((fos (relay-fanouts relay)))
    (svref fos (mod (conn-id (sub-conn sub)) (length fos)))))

(defstruct (cstate (:constructor make-cstate))
  (subs (make-hash-table :test 'equal))
  (event-tokens 0.0d0 :type double-float)
  (req-tokens 0.0d0 :type double-float)
  (refilled 0 :type fixnum))               ; microseconds

(defstruct (sub (:constructor %make-sub))
  conn id id-json filters
  (state :querying)                        ; :querying :live — written by fanout only
  (closed nil)                             ; set by the I/O thread; read by everyone
  (snapshot nil)                           ; FANNED when fanout registered it
  (registered #-modus (sb-thread:make-semaphore) #+modus nil) ; signalled by fanout after :REGISTER
  (pending '())
  (npending 0 :type fixnum)
  (regs '())                               ; (table-or-:kind key entry) for unregistering
  (seen 0 :type fixnum)                    ; last fanout sequence delivered (dedupe)
  (t0 0))

(defvar *max-pending* 10000 "Live events buffered for one subscription while its query runs.")

;;; ---- framing ------------------------------------------------------------------------------

(defun msg-frame (fn)
  "A text frame whose payload FN writes into an obuf."
  (let ((b (make-obuf 128)))
    (funcall fn b)
    (ws-text-frame-from-obuf b)))

(defun send-notice (c text)
  (conn-send c (msg-frame (lambda (b) (obuf-ascii b "[\"NOTICE\",") (obuf-json-string b text) (obuf-byte b 93)))))

(defun send-ok (c id-hex ok message)
  ;; C is NIL for an event whose OK was already sent (a delayed one)
  (when c (conn-send c (msg-frame (lambda (b)
                            (obuf-ascii b "[\"OK\",") (obuf-json-string b id-hex)
                            (obuf-ascii b (if ok ",true," ",false,"))
                            (obuf-json-string b message) (obuf-byte b 93))))))

(defun send-closed (c sub-id message)
  (conn-send c (msg-frame (lambda (b)
                            (obuf-ascii b "[\"CLOSED\",") (obuf-json-string b sub-id)
                            (obuf-byte b 44) (obuf-json-string b message) (obuf-byte b 93)))))

(defun eose-frame (sub)
  (msg-frame (lambda (b) (obuf-ascii b "[\"EOSE\",") (obuf-octets b (sub-id-json sub)) (obuf-byte b 93))))

(defun write-event-frame (b sub-id-json json start end)
  "Fill obuf B with the frame [\"EVENT\",<sub>,<json>] and return B.  Senders
reuse B, so delivering an event allocates nothing unless the socket is full."
  (declare (type octets sub-id-json json) (type ufix start end))
  (let* ((plen (+ 9 (length sub-id-json) 1 (- end start) 1)))
    (obuf-reset b)
    (obuf-ensure b (+ (ws-frame-header-length plen) plen))
    (setf (obuf-fill b) (write-ws-frame-header (obuf-data b) 0 +op-text+ plen))
    (obuf-octets b #.(ascii-octets "[\"EVENT\","))
    (obuf-octets b sub-id-json)
    (obuf-byte b 44)
    (obuf-octets b json start end)
    (obuf-byte b 93)
    b))

(defun event-frame (sub-id-json json start end)
  "A fresh copy of the frame (for buffering)."
  (obuf-copy (write-event-frame (make-obuf 256) sub-id-json json start end)))

;;; ---- rate limiting -------------------------------------------------------------------------

(defun take-token (relay cs kind)
  "Token buckets per connection.  KIND is :event or :req."
  (let* ((cfg (relay-config relay))
         (now (now-us))
         (dt (/ (- now (cstate-refilled cs)) 1d6)))
    (setf (cstate-refilled cs) now)
    (flet ((refill (tokens rate burst) (min (float burst 1d0) (+ tokens (* dt rate)))))
      (setf (cstate-event-tokens cs) (refill (cstate-event-tokens cs) (config-events-per-second cfg) (config-event-burst cfg))
            (cstate-req-tokens cs) (refill (cstate-req-tokens cs) (config-reqs-per-second cfg) (config-req-burst cfg))))
    (ecase kind
      (:event (when (>= (cstate-event-tokens cs) 1d0) (decf (cstate-event-tokens cs) 1d0) t))
      (:req (when (>= (cstate-req-tokens cs) 1d0) (decf (cstate-req-tokens cs) 1d0) t)))))

;;; ---- the subscription index ----------------------------------------------------------------

(declaim (inline hkey))
(defun hkey (h) h)                      ; hashes are already fixnums

(defun register-sub (fo sub)
  "Index SUB's filters for fanout.  Fanout thread only."
  (dolist (f (sub-filters sub))
    (unless (filter-impossible f)
      (let ((entry (cons f sub)))
        (flet ((add (table key)
                 (push entry (gethash key table))
                 (push (list table key entry) (sub-regs sub))))
          (cond
            ((filter-ids f) (dolist (id (filter-ids f)) (add (fanout-by-id fo) (hkey (keyed-hash id)))))
            ((filter-tags f) (loop for h across (cdr (first (filter-tags f))) do (add (fanout-by-tag fo) (hkey h))))
            ((filter-authors f) (dolist (a (filter-authors f)) (add (fanout-by-author fo) (hkey (keyed-hash a)))))
            ((filter-kinds f)
             (dolist (k (filter-kinds f))
               (push entry (svref (fanout-by-kind fo) k))
               (push (list :kind k entry) (sub-regs sub))))
            (t (push entry (fanout-wildcard fo))
               (push (list :wildcard nil entry) (sub-regs sub)))))))))

(defun unregister-sub (fo sub)
  "Fanout thread only."
  (loop for (table key entry) in (sub-regs sub) do
    (case table
      (:kind (setf (svref (fanout-by-kind fo) key) (delete entry (svref (fanout-by-kind fo) key) :test #'eq)))
      (:wildcard (setf (fanout-wildcard fo) (delete entry (fanout-wildcard fo) :test #'eq)))
      (t (let ((rest (delete entry (gethash key table) :test #'eq)))
           (if rest (setf (gethash key table) rest) (remhash key table))))))
  (setf (sub-regs sub) '() (sub-pending sub) '() (sub-npending sub) 0))

(defun matching-subs (fo e)
  "Open subscriptions with a filter matching E, each once.  Fanout thread only."
  (let ((seq (incf (fanout-seq fo))) (out '()))
    (flet ((try (entries)
             (dolist (entry entries)
               (let ((sub (cdr entry)))
                 (when (and (/= (sub-seen sub) seq) (not (sub-closed sub))
                            (filter-matches-event-p (car entry) e))
                   (setf (sub-seen sub) seq)
                   (push sub out))))))
      (try (gethash (hkey (keyed-hash (event-id e))) (fanout-by-id fo)))
      (try (gethash (hkey (keyed-hash (event-pubkey e))) (fanout-by-author fo)))
      (loop for h across (event-tag-hashes e) do (try (gethash (hkey h) (fanout-by-tag fo))))
      (try (svref (fanout-by-kind fo) (event-kind e)))
      (try (fanout-wildcard fo)))
    out))

;;; ---- protocol: the I/O-thread side --------------------------------------------------------

#-modus
(defun retire-sub (relay sub)
  "Close SUB from any thread: flag it (fanout and the query worker stop at once)
and let the fanout thread take it out of the index."
  (setf (sub-closed sub) t)
  (bqueue-push (fanout-q (sub-fanout relay sub)) (list :unregister sub)))

(defun close-sub (relay c sub-id)
  (let* ((cs (conn-user c)) (sub (gethash sub-id (cstate-subs cs))))
    (when sub
      (remhash sub-id (cstate-subs cs))
      (retire-sub relay sub))))

(defun handle-event-msg (relay c msg)
  (let ((st (relay-stats relay)) (t0 (now-us)))
    (sb-ext:atomic-incf (stats-received st))
    (let* ((raw (and (> (length msg) 1) (svref msg 1)))
           (raw-id (or (and (listp raw) (let ((v (json-get raw "id"))) (and (stringp v) v))) "")))
      (unless (take-token relay (conn-user c) :event)
        (sb-ext:atomic-incf (stats-busy st))
        (return-from handle-event-msg (send-ok c raw-id nil "rate-limited: slow down")))
      (let ((e (handler-case (parse-event raw)
                 (invalid-event (err)
                   (sb-ext:atomic-incf (stats-invalid st))
                   (return-from handle-event-msg
                     (send-ok c raw-id nil (format nil "invalid: ~a" (invalid-event-reason err))))))))
        (admit-event relay c e raw-id t0)))))

#-modus
(defun admit-event (relay c e raw-id t0)
  "What happens to a parsed event after its JSON checked out, shared by the
WebSocket and UDP paths.  C is the connection to answer, or NIL for an event that
arrived in a datagram: every OK below is then a no-op, so nothing is sent back."
  (let ((st (relay-stats relay)))
    ;; cheap early answer for the commonest case: we already have it
    (let* ((idx (store-index (relay-store relay))) (s (index-find-id idx (event-id e))))
      (when (and s (not (serial-deleted-p (index-columns idx) s)))
        (sb-ext:atomic-incf (stats-duplicates st))
        (return-from admit-event (send-ok c raw-id t "duplicate: already have this event"))))
    (let* ((policy (config-event-policy (relay-config relay)))
           (verdict (and policy (handler-case (funcall policy e)
                                  (error (err) (log-msg 0 "event policy: ~a" err) nil)))))
      (cond ((null verdict))
            ((or (eq verdict :drop) (and (consp verdict) (eq (car verdict) :drop)))
             (sb-ext:atomic-incf (stats-rejected st))
             (return-from admit-event
               (send-ok c raw-id nil (format nil "blocked: ~a" (if (consp verdict) (second verdict) "policy")))))
            ((and (realp verdict) (plusp verdict))
             (let ((q (relay-verify-q relay)))
               (sb-ext:schedule-timer (sb-ext:make-timer (lambda () (bqueue-push q (list nil e (now-us))))
                                                         :thread t :name "beacon-delay")
                                      verdict))
             (return-from admit-event (send-ok c raw-id t "")))
            ((and (consp verdict) (eq (car verdict) :dup) (realp (second verdict)))
             ;; ingest as usual below; the second delivery goes straight to the fan-outs
             (sb-ext:schedule-timer
              (sb-ext:make-timer (lambda ()
                                   (loop for fo across (relay-fanouts relay)
                                         do (bqueue-push (fanout-q fo) (list :event e nil))))
                                 :thread t :name "beacon-dup")
              (max 0 (second verdict))))))
    (unless (bqueue-push (relay-verify-q relay) (list c e t0))
      (sb-ext:atomic-incf (stats-busy st))
      (send-ok c raw-id nil "rate-limited: relay is busy, try again"))))

;;; ---- UDP ingest -----------------------------------------------------------------------
;;; One signed event per datagram, no handshake and no reply on any path (see
;;; README, "UDP ingest").  The datagram carries its own proof of authorship, so
;;; nothing about the sender is kept.  A single thread reads the socket, so the
;;; rate limit for the whole port is one token bucket with no lock.

(defconstant +udp-sub-kind+ 20444
  "The kind of a UDP subscription request (udp-sub.lisp).  Ephemeral, and consumed by
the relay: never stored, never fanned out.")

(defun udp-secret-key (hex)
  "The relay's secret key from its 64 hex digits, as a fixed 32-byte buffer (natrium's
gossamer); the decoded heap bytes are wiped.  Signals unless it is in [1, n)."
  (secp:secp-init)
  (let* ((heap (hex-decode hex 32))
         (key (prog1 (gossamer:pooled-copy heap) (fill heap 0))))
    (unless (secp:seckey-valid-p key)
      (gossamer:free key)
      (error "udp secret is not a valid secp256k1 scalar"))
    key))

(defun udp-parse (relay buf n)
  "The event in the N bytes at the front of BUF, or NIL.  A datagram that opens with
'{' is plaintext JSON.  Otherwise, when the relay has a secret, it is NIP-44 encrypted
to the relay (its first byte may itself be '{', so the framing is tried after the
plaintext parse fails).  A bad signature is not caught here: it parses, and the verify
pool refuses it."
  (or (and (= (aref buf 0) 123)
           (ignore-errors (parse-event-json (subseq buf 0 n))))
      (let ((secret (relay-udp-key relay)))
        (and secret (<= 131 n) (= (aref buf 32) 2)
             (ignore-errors (parse-event-json (nip44-open-datagram secret buf n)))))))

(defun udp-datagram (relay buf n peer)
  "Handle the N bytes at the front of BUF, one datagram.  Whatever is wrong with
it -- too long, rate-limited, not an event, a bad signature -- the sender is told
nothing, so the port looks the same to a prober as a port with nothing on it.  The
rate limit comes before any decryption, which costs a curve multiply."
  (let ((st (relay-stats relay)) (t0 (now-us)))
    (sb-ext:atomic-incf (stats-received st))
    (when (> n (config-udp-max-datagram (relay-config relay)))
      (sb-ext:atomic-incf (stats-invalid st))
      (return-from udp-datagram nil))
    (unless (take-token relay (relay-udp-limit relay) :event)
      (sb-ext:atomic-incf (stats-busy st))
      (return-from udp-datagram nil))
    (let ((e (udp-parse relay buf n)))
      (cond ((null e) (sb-ext:atomic-incf (stats-invalid st)))
            ((= (event-kind e) +udp-sub-kind+) (udp-subscribe relay e peer n))
            (t (admit-event relay nil e (event-id-hex e) t0))))))

(defun udp-loop (relay)
  (let* ((sock (relay-udp relay)) (fd (socket-fd sock))
         (buf (make-octets 65536)) (ps (make-pollset)))
    (loop while (relay-running relay) do
      (pollset-clear ps)
      (pollset-add ps fd +pollin+)
      ;; the timeout is how often a stopping relay notices (RELAY-RUNNING)
      (when (plusp (pollset-wait ps 500))
        (multiple-value-bind (n peer) (fd-recvfrom fd buf)
          (when (and n (plusp n))
            (sb-ext:atomic-incf (stats-udp (relay-stats relay)))
            (udp-datagram relay buf n peer)))))))

(defun valid-sub-id-p (x) (and (stringp x) (<= 1 (length x) 64)))

(defun handle-req-msg (relay c msg count-p)
  (let ((cfg (relay-config relay)) (cs (conn-user c)) (t0 (now-us)))
    (let ((sub-id (and (> (length msg) 1) (svref msg 1))))
      (unless (valid-sub-id-p sub-id)
        (return-from handle-req-msg (send-notice c "invalid: subscription id must be a string of 1-64 characters")))
      (let ((filters (handler-case
                         (progn
                           (when (< (length msg) 3) (bad-filter "at least one filter is required"))
                           (when (> (- (length msg) 2) (config-max-filters cfg)) (bad-filter "too many filters"))
                           (loop for i from 2 below (length msg) collect (parse-filter (svref msg i))))
                       (invalid-filter (err)
                         (return-from handle-req-msg
                           (send-closed c sub-id (format nil "invalid: ~a" (invalid-filter-reason err))))))))
        (unless (take-token relay cs :req)
          (return-from handle-req-msg (send-closed c sub-id "rate-limited: slow down")))
        (close-sub relay c sub-id)
        (when (and (not count-p) (>= (hash-table-count (cstate-subs cs)) (config-max-subscriptions cfg)))
          (return-from handle-req-msg (send-closed c sub-id "rate-limited: too many open subscriptions")))
        (let ((b (make-obuf 80)))
          (obuf-json-string b sub-id)
          (let ((sub (%make-sub :conn c :id sub-id :id-json (obuf-copy b) :filters filters :t0 t0)))
            (unless count-p (setf (gethash sub-id (cstate-subs cs)) sub))
            (unless (bqueue-push (relay-query-q relay) (list (if count-p :count :req) sub))
              (unless count-p (remhash sub-id (cstate-subs cs)))
              (send-closed c sub-id "rate-limited: relay is busy, try again"))))))))

(defun relay-on-message (relay c buf start end)
  (let ((msg (handler-case (json-parse buf start end)
               (json-error (e) (return-from relay-on-message
                                 (send-notice c (format nil "invalid: ~a" (json-error-message e))))))))
    (unless (and (simple-vector-p msg) (plusp (length msg)) (stringp (svref msg 0)))
      (return-from relay-on-message (send-notice c "invalid: expected a JSON array starting with a message type")))
    (let ((type (svref msg 0)))
      (cond ((string= type "EVENT") (handle-event-msg relay c msg))
            ((string= type "REQ") (handle-req-msg relay c msg nil))
            ((string= type "COUNT") (handle-req-msg relay c msg t))
            ((string= type "CLOSE")
             (when (and (> (length msg) 1) (stringp (svref msg 1))) (close-sub relay c (svref msg 1))))
            (t (send-notice c (format nil "unsupported: message type ~a" type)))))))

(defun relay-on-open (relay c)
  (let ((cfg (relay-config relay)))
    (setf (conn-user c) (make-cstate :event-tokens (float (config-event-burst cfg) 1d0)
                                     :req-tokens (float (config-req-burst cfg) 1d0)
                                     :refilled (now-us)))))

(defun relay-on-close (relay c)
  (let ((cs (conn-user c)))
    (when cs
      (loop for sub being the hash-values of (cstate-subs cs) do (retire-sub relay sub))
      (clrhash (cstate-subs cs)))))

;;; ---- HTTP: NIP-11 and stats ------------------------------------------------------------------

(defun relay-info-json (relay)
  (let ((cfg (relay-config relay)) (b (make-obuf 512)))
    (flet ((kv (k v &optional (comma t))
             (obuf-json-string b k) (obuf-byte b 58)
             (etypecase v
               (string (obuf-json-string b v))
               (integer (obuf-int b v))
               ((member t) (obuf-ascii b "true"))
               ((member :false) (obuf-ascii b "false")))
             (when comma (obuf-byte b 44))))
      (obuf-byte b 123)
      (kv "name" (config-name cfg))
      (kv "description" (config-description cfg))
      (when (config-pubkey cfg) (kv "pubkey" (config-pubkey cfg)))
      (when (config-contact cfg) (kv "contact" (config-contact cfg)))
      (obuf-ascii b "\"supported_nips\":[1,9,11,40,45],")
      (kv "software" "https://github.com/modus-lisp/beacon")
      (kv "version" "0.1.0")
      (obuf-ascii b "\"limitation\":{")
      (kv "max_message_length" (config-max-message cfg))
      (kv "max_subscriptions" (config-max-subscriptions cfg))
      (kv "max_filters" (config-max-filters cfg))
      (kv "max_limit" *max-limit*)
      (kv "default_limit" *default-limit*)
      (kv "max_subid_length" 64)
      (kv "max_event_tags" *max-tags*)
      (kv "max_content_length" *max-content-chars*)
      (kv "created_at_upper_limit" *future-slack*)
      (kv "auth_required" :false)
      (kv "payment_required" :false nil)
      (obuf-ascii b "}}"))
    (obuf-copy b)))

#-modus
(defun relay-stats-json (relay)
  (let ((st (relay-stats relay)) (store (relay-store relay)))
    (string-utf8
     (format nil "{\"events\":~d,\"received\":~d,\"stored\":~d,\"duplicates\":~d,\"rejected\":~d,\"invalid\":~d,\"busy\":~d,\"reqs\":~d,\"counts\":~d,\"delivered\":~d,\"udp_datagrams\":~d,\"udp_subscriptions\":~d,\"connections\":~d,\"verify_queue\":~d,\"query_queue\":~d,\"ingest_p50_us\":~d,\"ingest_p99_us\":~d,\"query_p50_us\":~d,\"query_p99_us\":~d,\"point_cache_hits\":~d,\"point_cache_misses\":~d,\"gc_count\":~d,\"gc_total_ms\":~d,\"gc_max_ms\":~d,\"gc_p99_ms\":~d,\"heap_mb\":~d,\"stage_p99_us\":[~{~d~^,~}],\"stage_max_us\":[~{~d~^,~}],\"io_busy_p99_us\":~d,\"io_busy_max_us\":~d}"
             (store-event-count store) (stats-received st) (stats-stored st) (stats-duplicates st)
             (stats-rejected st) (stats-invalid st) (stats-busy st) (stats-reqs st) (stats-counts st)
             (stats-delivered st) (stats-udp st) (stats-udp-subscriptions st) (server-connections (relay-server relay))
             (bqueue-count (relay-verify-q relay)) (bqueue-count (relay-query-q relay))
             (hist-percentile (stats-ingest-hist st) 0.5) (hist-percentile (stats-ingest-hist st) 0.99)
             (hist-percentile (stats-query-hist st) 0.5) (hist-percentile (stats-query-hist st) 0.99)
             *point-cache-hits* *point-cache-misses*
             *gc-count* *gc-total-ms* *gc-max-ms* (round (hist-percentile *gc-pauses* 0.99) 1000)
             (round (sb-kernel:dynamic-usage) 1048576)
             (mapcar (lambda (h) (hist-percentile h 0.99)) (stats-stage-hists st))
             (mapcar (lambda (h) (hist-percentile h 1.0)) (stats-stage-hists st))
             (let ((h (make-array +hist-buckets+ :element-type 'sb-ext:word :initial-element 0)))
               (loop for io across (server-iothreads (relay-server relay))
                     do (dotimes (i +hist-buckets+) (incf (aref h i) (aref (iothread-busy-hist io) i))))
               (hist-percentile h 0.99))
             (loop for io across (server-iothreads (relay-server relay)) maximize (iothread-busy-max io))))))

(defparameter +cors+ '(("Access-Control-Allow-Origin" . "*")
                       ("Access-Control-Allow-Headers" . "*")
                       ("Access-Control-Allow-Methods" . "GET, OPTIONS")))

(defun relay-on-http (relay c method target headers)
  (declare (ignore c))
  (cond ((string-equal method "OPTIONS") (http-response 204 "No Content" :content-type nil :headers +cors+))
        ((and (string-equal method "GET") (search "application/nostr+json" (or (header headers "accept") "")))
         (http-response 200 "OK" :content-type "application/nostr+json" :body (relay-info-json relay) :headers +cors+))
        ((and (string-equal method "GET") (string= target "/stats"))
         (http-response 200 "OK" :content-type "application/json" :body (relay-stats-json relay)))
        ((string-equal method "GET")
         (http-response 200 "OK" :body (format nil "~a — a Nostr relay. Connect with a Nostr client.~%" (config-name (relay-config relay)))))
        (t (http-response 405 "Method Not Allowed" :body "method not allowed"))))

;;; ---- retained ephemeral events -------------------------------------------------------------

(defun retain-ephemeral (relay e)
  "Writer thread: keep E if the config's RETAIN-EPHEMERAL accepts it, and expire old ones."
  (let* ((cfg (relay-config relay)) (pred (config-retain-ephemeral cfg)))
    (when (and pred (funcall pred e))
      (let ((now (now-us)) (cutoff (- (now-us) (* 1000000 (config-ephemeral-ttl cfg)))))
        (sb-thread:with-mutex ((relay-retained-lock relay))
          (push (cons now e) (relay-retained relay))
          (let ((tail (member-if (lambda (x) (< (car x) cutoff)) (relay-retained relay))))
            (when tail
              (setf (relay-retained relay) (ldiff (relay-retained relay) tail)))))))))

(defun retained-matches (relay filters)
  "Retained ephemeral events matching a FILTER that sets since, oldest first."
  (let ((with-since (remove-if (lambda (f) (zerop (filter-since f))) filters)))
    (when (and with-since (relay-retained relay))
      (let* ((cutoff (- (now-us) (* 1000000 (config-ephemeral-ttl (relay-config relay)))))
             (all (sb-thread:with-mutex ((relay-retained-lock relay)) (copy-list (relay-retained relay)))))
        (loop for (at . e) in (reverse all)
              when (and (>= at cutoff) (some (lambda (f) (filter-matches-event-p f e)) with-since))
                collect e)))))

;;; ---- pipeline stages ----------------------------------------------------------------------

(defun verify-worker (relay)
  (loop while (relay-running relay) do
    (dolist (job (bqueue-pop-batch (relay-verify-q relay) :max 32 :timeout 0.5))
      (destructuring-bind (c e t0 &rest _) job
        (declare (ignore _))
        (let ((t1 (now-us)) (sh (stats-stage-hists (relay-stats relay))))
          (record-latency (first sh) t0)
          (setf (cdr (last job)) (list t1 (now-us))))
        (if (prog1 (verify-event-signature e)
              (record-latency (second (stats-stage-hists (relay-stats relay))) (fourth job)))
            (progn (setf (fifth job) (now-us))
                   (bqueue-push (relay-writer-q relay) job))    ; unbounded: never refuses
            (progn
              (sb-ext:atomic-incf (stats-invalid (relay-stats relay)))
              (send-ok c (event-id-hex e) nil "invalid: bad signature")))))))

(defun writer-loop (relay)
  (let ((store (relay-store relay)) (st (relay-stats relay)))
    (loop while (or (relay-running relay) (plusp (bqueue-count (relay-writer-q relay)))) do
      (let ((jobs (bqueue-pop-batch (relay-writer-q relay) :max 4096 :timeout 0.5))
            (tc (now-us)))
        (dolist (j jobs) (record-latency (third (stats-stage-hists st)) (fifth j)))
        (when jobs
          (let ((results (handler-case (store-insert-batch store (mapcar #'second jobs))
                           (error (err)
                             (log-msg 0 "writer: insert failed: ~a" err)
                             (mapcar (lambda (j) (declare (ignore j)) '(:rejected . "error: could not store the event")) jobs)))))
            (record-latency (fourth (stats-stage-hists st)) tc)
            (loop for (c e t0) in jobs
                  for (status . detail) in results
                  do (ecase status
                       (:stored (sb-ext:atomic-incf (stats-stored st))
                        (loop for fo across (relay-fanouts relay) do (bqueue-push (fanout-q fo) (list :event e detail)))
                        (udp-notify relay e)
                        (send-ok c (event-id-hex e) t ""))
                       (:ephemeral (retain-ephemeral relay e)
                        (loop for fo across (relay-fanouts relay) do (bqueue-push (fanout-q fo) (list :event e nil)))
                        (udp-notify relay e)
                        (send-ok c (event-id-hex e) t ""))
                       (:duplicate (sb-ext:atomic-incf (stats-duplicates st))
                        (send-ok c (event-id-hex e) t "duplicate: already have this event"))
                       (:rejected (sb-ext:atomic-incf (stats-rejected st))
                        (send-ok c (event-id-hex e) nil detail)))
                     (record-latency (stats-ingest-hist st) t0))))))))

(defun fanout-loop (relay fo)
  (let ((st (relay-stats relay)) (fb (make-obuf 4096)))
    (loop while (or (relay-running relay) (plusp (bqueue-count (fanout-q fo)))) do
      (dolist (item (bqueue-pop-batch (fanout-q fo) :max 1024 :timeout 0.5))
        (handler-case
            (ecase (first item)
              (:event
               (destructuring-bind (e serial) (rest item)
                 (let ((json (event-json e)))
                   (dolist (sub (matching-subs fo e))
                     (let ((frame (write-event-frame fb (sub-id-json sub) json 0 (length json))))
                       (ecase (sub-state sub)
                         (:live (conn-send-region (sub-conn sub) (obuf-data frame) 0 (obuf-fill frame))
                          (sb-ext:atomic-incf (stats-delivered st)))
                         (:querying
                          (if (< (sub-npending sub) *max-pending*)
                              (progn (push (obuf-copy frame) (sub-pending sub)) (incf (sub-npending sub)))
                              (conn-kill-now (sub-conn sub))))))))
                 (when serial (setf (fanout-fanned fo) (1+ serial)))))
              (:register
               (let ((sub (second item)))
                 (unless (sub-closed sub) (register-sub fo sub))
                 (setf (sub-snapshot sub) (fanout-fanned fo))
                 (sb-thread:signal-semaphore (sub-registered sub))))
              (:live
               (let ((sub (second item)))
                 (unless (sub-closed sub)
                   (dolist (frame (nreverse (sub-pending sub))) (conn-send (sub-conn sub) frame))
                   (setf (sub-pending sub) '() (sub-npending sub) 0 (sub-state sub) :live))))
              (:unregister (unregister-sub fo (second item))))
          (error (err) (log-msg 0 "fanout: ~a" err)))))))

(defun fsync-loop (relay)
  "In :INTERVAL mode, bound the window of acknowledged-but-not-durable events.
A crash of the PROCESS loses nothing (the bytes are in the kernel); only a
crash of the MACHINE can lose up to one interval."
  (let ((store (relay-store relay))
        (dt (/ (config-fsync-interval-ms (relay-config relay)) 1000.0)))
    (loop while (relay-running relay)
          do (sleep dt)
             (handler-case (store-fsync store)
               (error (e) (log-msg 0 "fsync failed: ~a" e))))
    (ignore-errors (store-fsync store))))

(defun query-worker (relay)
  (let ((store (relay-store relay)) (st (relay-stats relay)) (fb (make-obuf 4096)))
    (loop while (relay-running relay) do
      (let ((job (bqueue-pop (relay-query-q relay) :timeout 0.5)))
        (when job
          (destructuring-bind (kind sub) job
            (let ((c (sub-conn sub)))
              (handler-case
                  (ecase kind
                    (:count
                     (sb-ext:atomic-incf (stats-counts st))
                     (let ((n (store-count store (sub-filters sub))))
                       (conn-send c (msg-frame (lambda (b)
                                                 (obuf-ascii b "[\"COUNT\",") (obuf-octets b (sub-id-json sub))
                                                 (obuf-ascii b ",{\"count\":") (obuf-uint b n) (obuf-ascii b "}]"))))))
                    (:req
                     (sb-ext:atomic-incf (stats-reqs st))
                     (unless (sub-closed sub)
                       (bqueue-push (fanout-q (sub-fanout relay sub)) (list :register sub))
                       (if (not (sb-thread:wait-on-semaphore (sub-registered sub) :timeout 30))
                           (send-closed c (sub-id sub) "error: relay overloaded")
                           (let ((reader (store-reader store)))
                             (dolist (s (store-query store (sub-filters sub) :snapshot (sub-snapshot sub)))
                               (when (or (sub-closed sub) (conn-closed c)) (return))
                               (multiple-value-bind (buf start end) (read-event-json store s reader)
                                 (let ((frame (write-event-frame fb (sub-id-json sub) buf start end)))
                                   (conn-send-throttled c (obuf-data frame) :end (obuf-fill frame)))))
                             ;; after registration, so an ephemeral event is either here or
                             ;; comes through fanout (rarely both, never neither)
                             (dolist (e (retained-matches relay (sub-filters sub)))
                               (when (or (sub-closed sub) (conn-closed c)) (return))
                               (let* ((json (event-json e))
                                      (frame (write-event-frame fb (sub-id-json sub) json 0 (length json))))
                                 (conn-send-throttled c (obuf-data frame) :end (obuf-fill frame))))
                             (unless (sub-closed sub)
                               (conn-send c (eose-frame sub))
                               (record-latency (stats-query-hist st) (sub-t0 sub))
                               (bqueue-push (fanout-q (sub-fanout relay sub)) (list :live sub))))))))
                (error (err)
                  (log-msg 0 "query failed: ~a" err)
                  (send-closed c (sub-id sub) "error: query failed"))))))))))

;;; ---- starting and stopping ------------------------------------------------------------------

#-modus
(defun start-relay (&optional (config (make-config)))
  "Open the store and start serving.  Returns the relay."
  (let* ((store (open-store (config-dir config) :sync (config-sync config)))
         (relay (%make-relay :config config :store store
                             :verify-q (make-bqueue :limit (config-verify-queue config))
                             :writer-q (make-bqueue)
                             :query-q (make-bqueue :limit (config-query-queue config))
                             :fanouts (coerce (loop repeat (config-fanout-threads config)
                                                    collect (%make-fanout :fanned (index-count (store-index store))))
                                              'simple-vector))))
    ;; settle the freshly built index into the oldest generation now, so the
    ;; collections that happen while serving do not keep copying it
    (sb-ext:gc :full t)
    ;; count pauses from here on, not the ones the startup replay caused
    (setf *gc-count* 0 *gc-max-ms* 0 *gc-total-ms* 0)
    (fill *gc-pauses* 0)
    (install-gc-monitor)
    (flet ((spawn (name fn) (push (sb-thread:make-thread fn :arguments (list relay) :name name) (relay-threads relay))))
      (dotimes (i (config-verify-threads config)) (spawn (format nil "beacon-verify-~d" i) #'verify-worker))
      (dotimes (i (config-query-threads config)) (spawn (format nil "beacon-query-~d" i) #'query-worker))
      (spawn "beacon-writer" #'writer-loop)
      (when (eq (store-sync store) :interval) (spawn "beacon-fsync" #'fsync-loop))
      (loop for fo across (relay-fanouts relay) for i from 0
            do (let ((fo fo))
                 (push (sb-thread:make-thread (lambda () (fanout-loop relay fo)) :name (format nil "beacon-fanout-~d" i))
                       (relay-threads relay)))))
    (when (config-udp-port config)
      (let ((key (and (config-udp-secret config) (udp-secret-key (config-udp-secret config)))))
        (setf (relay-udp-key relay) key
              (relay-udp relay) (make-udp-socket (config-host config) (config-udp-port config))
              (relay-udp-limit relay) (make-cstate :event-tokens (float (config-event-burst config) 1d0)
                                                   :refilled (now-us))
              (relay-udp-mac relay) (random-octets 32)
              (relay-udp-out relay) (make-bqueue :limit 4096)))
      (push (sb-thread:make-thread (lambda () (udp-loop relay)) :name "beacon-udp") (relay-threads relay))
      (push (sb-thread:make-thread (lambda () (udp-out-loop relay)) :name "beacon-udp-out") (relay-threads relay))
      (log-msg 1 "beacon udp on ~a:~d~@[ (NIP-44 encrypted, relay pubkey ~a)~]"
               (config-host config) (listener-port (relay-udp relay))
               (and (relay-udp-key relay)
                    (hex-encode (schnorr:pubkey-xonly (relay-udp-key relay))))))
    (setf (relay-server relay)
          (start-server :host (config-host config) :port (config-port config)
                        :io-threads (config-io-threads config)
                        :max-message (config-max-message config)
                        :max-connections (config-max-connections config)
                        :on-open (lambda (c) (relay-on-open relay c))
                        :on-message (lambda (c buf s e) (relay-on-message relay c buf s e))
                        :on-close (lambda (c) (relay-on-close relay c))
                        :on-http (lambda (c m tg h) (relay-on-http relay c m tg h))))
    (log-msg 1 "beacon listening on ~a:~d (~d events)" (config-host config) (relay-port relay)
             (store-event-count store))
    relay))

(defun relay-port (relay) (server-port (relay-server relay)))

#-modus
(defun relay-event-count (relay)
  "Live events in the relay's store."
  (store-event-count (relay-store relay)))

#-modus
(defun stop-relay (relay)
  (stop-server (relay-server relay))
  (setf (relay-running relay) nil)
  (dolist (q (list (relay-verify-q relay) (relay-query-q relay))) (bqueue-close q))
  ;; let the writer and fanout drain what was already accepted
  (dolist (th (relay-threads relay)) (ignore-errors (sb-thread:join-thread th :timeout 10)))
  (when (relay-udp relay) (close-socket (relay-udp relay)))   ; its threads have been joined
  (when (relay-udp-out relay) (bqueue-close (relay-udp-out relay)))
  (bqueue-close (relay-writer-q relay))
  (loop for fo across (relay-fanouts relay) do (bqueue-close (fanout-q fo)))
  (close-store (relay-store relay))
  relay)
