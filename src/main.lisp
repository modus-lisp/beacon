;;;; src/main.lisp — the `beacon' command (bin/beacon).
;;;;
;;;;   beacon [options]            serve
;;;;   beacon compact --dir D      rewrite D's log without dead events (offline)
;;;;
;;;; MAIN takes the argument list and RETURNS an exit code; it never quits.  bin/beacon
;;;; quits with what it returns, and the tests call it in the image -- which is also how
;;;; a Lisp machine with no shell runs it: (beacon:main '("--help")).

(in-package #:beacon)

(defun parse-args (args)
  (let ((plist '()) (command :serve))
    (loop while args do
      (let ((a (pop args)))
        (flet ((val () (or (pop args) (error "~a needs a value" a)))
               (int () (parse-integer (or (pop args) (error "~a needs a number" a)))))
          (cond
            ((string= a "compact") (setf command :compact))
            ((string= a "--host") (setf (getf plist :host) (val)))
            ((string= a "--port") (setf (getf plist :port) (int)))
            ((string= a "--dir") (setf (getf plist :dir) (val)))
            ((string= a "--io-threads") (setf (getf plist :io-threads) (int)))
            ((string= a "--verify-threads") (setf (getf plist :verify-threads) (int)))
            ((string= a "--query-threads") (setf (getf plist :query-threads) (int)))
            ((string= a "--fanout-threads") (setf (getf plist :fanout-threads) (int)))
            ((string= a "--no-fsync") (setf (getf plist :sync) :never))
            ((string= a "--fsync")
             (setf (getf plist :sync) (let ((v (val)))
                                        (cond ((string= v "always") :always) ((string= v "interval") :interval)
                                              ((string= v "never") :never) (t (error "--fsync always|interval|never"))))))
            ((string= a "--fsync-interval-ms") (setf (getf plist :fsync-interval-ms) (int)))
            ((string= a "--name") (setf (getf plist :name) (val)))
            ((string= a "--description") (setf (getf plist :description) (val)))
            ((string= a "--pubkey") (setf (getf plist :pubkey) (val)))
            ((string= a "--contact") (setf (getf plist :contact) (val)))
            ((string= a "--udp-port") (setf (getf plist :udp-port) (int)))
            ((string= a "--udp-secret") (setf (getf plist :udp-secret) (val)))
            ((string= a "--events-per-second") (setf (getf plist :events-per-second) (int)))
            ((string= a "--event-burst") (setf (getf plist :event-burst) (int)))
            ((string= a "--reqs-per-second") (setf (getf plist :reqs-per-second) (int)))
            ((string= a "--req-burst") (setf (getf plist :req-burst) (int)))
            ((string= a "--max-connections") (setf (getf plist :max-connections) (int)))
            ((string= a "--log-level") (setf *log-level* (int)))
            (t (error "unknown argument ~a" a))))))
    (values command plist)))

(defun usage (stream)
  (format stream "usage: beacon [compact] [options]

Run a Nostr relay (NIP-01, 09, 11, 40, 45) on a WebSocket listener, storing events
in an append-only log under --dir, until interrupted.  `beacon compact --dir D'
instead rewrites D's log without replaced, deleted or expired events, offline.

options:
  --host H                   listen address (default 127.0.0.1)
  --port P                   WebSocket port (default 7777)
  --dir D                    the store's directory (default ./beacon-data/)
  --io-threads N             socket I/O threads (default 4)
  --verify-threads N         signature-verify threads (default 4)
  --query-threads N          query threads (default 4)
  --fanout-threads N         live-delivery shards (default 2)
  --fsync always|interval|never   durability policy (default interval)
  --no-fsync                 same as --fsync never
  --fsync-interval-ms N      fsync period for --fsync interval (default 50)
  --events-per-second N      per-connection EVENT rate (default 50)
  --event-burst N            and its burst (default 200)
  --reqs-per-second N        per-connection REQ rate (default 50)
  --req-burst N              and its burst (default 200)
  --max-connections N        (default 20000)
  --name S, --description S, --pubkey HEX, --contact S   NIP-11 fields
  --udp-port N               also take single-datagram events on UDP
  --udp-secret HEX           the relay's secret key, for NIP-44 sealed datagrams
  --log-level 0|1|2          (default 1)
  -h, --help                 this text

environment:
  BEACON_UDP_SECRET          --udp-secret, kept out of the process list
  BEACON_HEAP                bin/beacon's heap on SBCL (default 16GB; about 250 bytes an event)
  LISP                       the Lisp bin/beacon runs on (default: sbcl)
"))

(defun main (&optional (args (uiop:command-line-arguments)))
  (when (intersection args '("-h" "--help") :test #'string=)
    (usage *standard-output*)
    (return-from main 0))
  (multiple-value-bind (command plist)
      (handler-case (parse-args args)
        (error (e)
          (format *error-output* "beacon: ~a~%~%" e)
          (usage *error-output*)
          (return-from main 2)))
    (handler-case (run-command command plist)
      (error (e)
        (format *error-output* "beacon: ~a~%" e)
        1))))

(defun run-command (command plist)
  "Serve, or compact; returns 0."
  (ecase command
    (:compact
     (let ((kept (compact-store (or (getf plist :dir) "./beacon-data/"))))
       (format t "compacted: ~:d events kept~%" kept)))
    (:serve
     ;; a relay holds millions of objects in unboxed arrays and makes short-lived
     ;; garbage per message; a larger nursery means fewer stop-the-world pauses
     #-modus (setf (sb-ext:bytes-consed-between-gcs) (* 256 1024 1024))
     ;; the secret is better kept out of the process list: the environment is the fallback
     (unless (getf plist :udp-secret)
       (setf (getf plist :udp-secret) (sb-ext:posix-getenv "BEACON_UDP_SECRET")))
     (let ((relay (start-relay (apply #'make-config plist))))
       ;; modus runs no Lisp on a signal, so there is no interrupt to catch: SIGINT ends it
       #+modus
       (loop (sleep 60) (log-msg 1 "~a" (sb-ext:octets-to-string (relay-stats-json relay))))
       #-modus
       (handler-case
           (loop (sleep 60)
                 (log-msg 1 "~a" (sb-ext:octets-to-string (relay-stats-json relay))))
         (sb-sys:interactive-interrupt ()
           (log-msg 1 "stopping")
           (stop-relay relay))))))
  0)
