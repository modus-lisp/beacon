;;;; src/udp-sub.lisp — UDP subscriptions: live events out, as single sealed datagrams.
;;;;
;;;; UDP ingest (relay.lisp) carries events in.  A UDP subscription carries them out,
;;;; so a client with no TCP stack worth the name (a Palm on a serial IP link, a
;;;; microcontroller) can be a full Nostr client on one port.  README, "UDP
;;;; subscriptions".
;;;;
;;;;   SUBSCRIBE  The client sends an event of kind +UDP-SUB-KIND+, signed by the key
;;;;              it wants deliveries sealed to.  Its content is a JSON array of
;;;;              NIP-01 filters; a ["ttl", "<seconds>"] tag says how long it should
;;;;              live (0 cancels).  Plaintext or sealed to the relay, like any datagram.
;;;;
;;;;   CHALLENGE  A datagram's source address is not proof of anything, so the relay
;;;;              sends nothing to an address it has not seen answer.  A request
;;;;              without the right ["challenge", "<hex>"] tag gets one datagram back:
;;;;              ["CHALLENGE","<hex>"], sealed to the subscriber's key and smaller
;;;;              than the request, so the port amplifies nothing.  The value is an
;;;;              HMAC of the key, the address and a five-minute window under a
;;;;              per-process secret: the relay keeps no state for an unanswered
;;;;              request, and only the key's holder at that address can echo it.
;;;;
;;;;   LIVE       The client re-sends its request with the challenge echoed; the
;;;;              relay installs the subscription (one per key; a new request replaces
;;;;              the old) and answers ["SUBSCRIBED",<ttl>].  Every new event that
;;;;              matches a filter then arrives as ["EVENT",<event>], sealed to the
;;;;              key, one per datagram; an event too large for one datagram is not
;;;;              sent.  Live events only: no stored ones, no EOSE.
;;;;
;;;;   RENEW      Re-send before the TTL runs out.  That also keeps a NAT mapping
;;;;              open.  A challenge outlives its window by one window, so a client
;;;;              that renews at least every five minutes keeps its value; a stale one
;;;;              just draws a fresh CHALLENGE.
;;;;
;;;; Every sealed datagram is a 32-octet ephemeral x-only pubkey, then a NIP-44 v2
;;;; payload: the same framing the relay accepts.  A subscription keeps its own
;;;; ephemeral key and conversation key from install to expiry, so a delivery costs
;;;; one ChaCha20 and one HMAC, not a curve multiply.
;;;;
;;;; The table is a list replaced whole on every change, never mutated: on SBCL the
;;;; UDP thread writes it and the delivery thread reads it with no lock; on modus the
;;;; owner thread does both.

(in-package #:beacon)

(defconstant +udp-challenge-window+ 300 "Seconds per challenge window.")
(defconstant +udp-default-ttl+ 300 "A request's lifetime when it names none.")

(defstruct (usub (:constructor %make-usub))
  pubkey                                ; 32 octets: who the deliveries are sealed to
  peer                                  ; where they go (platform.lisp's peer integer)
  filters
  (expires 0)                           ; unix seconds
  eph                                   ; 32 octets: this subscription's ephemeral pubkey
  conv)                                 ; 32 octets: the conversation key with PUBKEY

;;; ---- the challenge ---------------------------------------------------------------------

(defun udp-challenge (relay pubkey peer window)
  "The challenge for PUBKEY at PEER in WINDOW: 16 octets of HMAC-SHA256, as hex."
  (let ((m (make-octets 46)))
    (replace m pubkey)
    (dotimes (i 6) (setf (aref m (+ 32 i)) (ldb (byte 8 (* 8 (- 5 i))) peer)))
    (dotimes (i 8) (setf (aref m (+ 38 i)) (ldb (byte 8 (* 8 (- 7 i))) window)))
    (hex-encode (hmac-sha256 (relay-udp-mac relay) m) 0 16)))

(defun udp-challenge-ok-p (relay pubkey peer echo now)
  (and (stringp echo) (= (length echo) 32)
       (let ((w (floor now +udp-challenge-window+)) (e (ascii-octets echo)))
         (or (%constant-time-equal e (ascii-octets (udp-challenge relay pubkey peer w)))
             (%constant-time-equal e (ascii-octets (udp-challenge relay pubkey peer (1- w))))))))

;;; ---- sealing --------------------------------------------------------------------------

(defun udp-ephemeral (pubkey)
  "(values ephemeral-xonly conversation-key) for sealing to PUBKEY under a fresh key.
The ephemeral secret lives in a fixed buffer for the one ECDH, then is wiped."
  (secp:secp-init)
  (loop
    (let* ((heap (random-octets 32))
           (key (prog1 (gossamer:pooled-copy heap) (fill heap 0))))
      (unwind-protect
           (when (secp:seckey-valid-p key)
             (let ((eph (schnorr:pubkey-xonly key)))
               ;; a sealed datagram must not open with '{' (it would be taken for JSON first)
               (unless (= (aref eph 0) 123)
                 (return (values eph (nip44-conversation-key key pubkey))))))
        (gossamer:free key)))))

(defun udp-seal (eph conv plaintext)
  (%cat eph (nip44-encrypt conv plaintext)))

(defun udp-send (relay peer octets)
  (fd-sendto (socket-fd (relay-udp relay)) octets peer))

(defun udp-message (fmt &rest args)
  (string-utf8 (apply #'format nil fmt args)))

;;; ---- requests -------------------------------------------------------------------------

(defun udp-sub-filters (relay content)
  "The filters of a request's CONTENT (a JSON array of filter objects), or NIL."
  (let ((v (ignore-errors (json-parse-string content))))
    (and (simple-vector-p v) (plusp (length v))
         (<= (length v) (config-max-filters (relay-config relay)))
         (ignore-errors (map 'list #'parse-filter v)))))

(defun udp-sub-ttl (relay e)
  (let* ((tag (find-tag-value (event-tags e) "ttl"))
         (n (if tag (ignore-errors (parse-integer tag)) +udp-default-ttl+)))
    (and n (<= 0 n) (min n (config-udp-subscription-max-ttl (relay-config relay))))))

(defun udp-set-subs (relay subs)
  "Replace the table with SUBS, and publish its size in the statistics (on modus the
owner's RELAY is a copy; the statistics are what the handle shares)."
  (setf (relay-udp-subs relay) subs
        (stats-udp-subscriptions (relay-stats relay)) (length subs)))

(defun udp-live-subs (relay now)
  "The table without expired entries."
  (remove-if (lambda (s) (<= (usub-expires s) now)) (relay-udp-subs relay)))

(defun udp-subscribe (relay e peer n)
  "Handle E, a request of kind +UDP-SUB-KIND+ that came from PEER in an N-octet
datagram.  Nothing goes back unless the request is signed; then either one
CHALLENGE no larger than the request, or (challenge echoed) SUBSCRIBED."
  (let ((st (relay-stats relay)) (now (unix-now)) (pubkey (event-pubkey e)))
    (unless (and (plusp (config-udp-max-subscriptions (relay-config relay)))
                 (verify-event-signature e))
      (sb-ext:atomic-incf (stats-invalid st))
      (return-from udp-subscribe nil))
    (unless (udp-challenge-ok-p relay pubkey peer (find-tag-value (event-tags e) "challenge") now)
      (let ((pt (udp-message "[\"CHALLENGE\",\"~a\"]"
                             (udp-challenge relay pubkey peer (floor now +udp-challenge-window+)))))
        (when (<= (nip44-sealed-size (length pt)) n)
          (multiple-value-bind (eph conv) (udp-ephemeral pubkey)
            (udp-send relay peer (udp-seal eph conv pt)))))
      (return-from udp-subscribe nil))
    (let ((ttl (udp-sub-ttl relay e))
          (filters (udp-sub-filters relay (event-content e)))
          (live (udp-live-subs relay now)))
      (unless (and ttl (or (zerop ttl) filters))
        (sb-ext:atomic-incf (stats-invalid st))
        (return-from udp-subscribe nil))
      (let* ((old (find pubkey live :key #'usub-pubkey :test #'octets-string=))
             (others (remove old live)))
        (cond
          ((zerop ttl)
           (udp-set-subs relay others)
           (when old
             (udp-send relay peer (udp-seal (usub-eph old) (usub-conv old) (udp-message "[\"SUBSCRIBED\",0]")))))
          ((and (null old) (>= (length live) (config-udp-max-subscriptions (relay-config relay))))
           (sb-ext:atomic-incf (stats-busy st)))
          (t
           (let ((s (if old
                        (%make-usub :pubkey pubkey :peer peer :filters filters :expires (+ now ttl)
                                    :eph (usub-eph old) :conv (usub-conv old))
                        (multiple-value-bind (eph conv) (udp-ephemeral pubkey)
                          (%make-usub :pubkey pubkey :peer peer :filters filters :expires (+ now ttl)
                                      :eph eph :conv conv)))))
             (udp-set-subs relay (cons s others))
             (udp-send relay peer (udp-seal (usub-eph s) (usub-conv s)
                                            (udp-message "[\"SUBSCRIBED\",~d]" ttl))))))))))

;;; ---- delivery -------------------------------------------------------------------------

(defun udp-deliver (relay e)
  "Send E to every live UDP subscription it matches, one sealed datagram each."
  (let ((now (unix-now)) (plain nil)
        (max (config-udp-max-datagram (relay-config relay))))
    (dolist (s (relay-udp-subs relay))
      (when (and (> (usub-expires s) now)
                 (some (lambda (f) (filter-matches-event-p f e)) (usub-filters s)))
        (unless plain
          (setf plain (%cat (ascii-octets "[\"EVENT\",") (event-json e) (ascii-octets "]"))))
        (when (<= (nip44-sealed-size (length plain)) max)
          (when (udp-send relay (usub-peer s) (udp-seal (usub-eph s) (usub-conv s) plain))
            (sb-ext:atomic-incf (stats-delivered (relay-stats relay)))))))))

;;; SBCL: the writer hands events to a thread of their own, so sealing never holds up a
;;; group commit.  Modus: the owner thread delivers in the turn it commits.
#-modus
(defun udp-notify (relay e)
  (when (relay-udp-subs relay) (bqueue-push (relay-udp-out relay) e)))

#+modus
(defun udp-notify (relay e)
  (when (relay-udp-subs relay)
    (handler-case (udp-deliver relay e)
      (error (err) (log-msg 0 "udp delivery: ~a" err)))))

#-modus
(defun udp-out-loop (relay)
  (loop while (relay-running relay) do
    (dolist (e (bqueue-pop-batch (relay-udp-out relay) :max 256 :timeout 0.5))
      (handler-case (udp-deliver relay e)
        (error (err) (log-msg 0 "udp delivery: ~a" err))))))
