;;;; src/platform.lisp — the operating-system seam: sockets, poll(2), raw I/O.
;;;;
;;;; Everything platform-specific in the relay is in this file, in the spirit of
;;;; pagetree's block-device layer: a modus port replaces these few functions and
;;;; nothing above them changes.  On SBCL they are SBCL's own interfaces —
;;;; sb-bsd-sockets for the listener, sb-unix for poll/read/write on raw file
;;;; descriptors.  There is no FFI of our own and no foreign library.
;;;;
;;;; Connections are NON-BLOCKING file descriptors driven by poll(2).  An I/O
;;;; thread therefore never parks on one slow client, and thousands of
;;;; connections need a handful of threads, not thousands.

(in-package #:beacon)

;;; ---- modus: raw descriptors --------------------------------------------------------
;;; Modus has no sb-unix or sb-alien to stand on, and its collector copies, so a
;;; syscall is never handed the address of a Lisp object.  Each thread that does
;;; I/O here owns a BOUNCE BUFFER of raw memory (mmap'd, outside every heap): bytes
;;; go through it on the way to and from a Lisp vector, and poll(2)'s struct pollfd
;;; array is laid out in it.  Its live range is one syscall, so one per thread is
;;; enough.  A thread modus started for the relay binds its own (WITH-THREAD-IO);
;;; the main thread uses the global one, made on first use.

#+modus
(defconstant +raw-io-bytes+ 65536)
#+modus
(defvar *raw-io* 0 "This thread's bounce buffer, a raw address; 0 until made.")

#+modus
(defun %raw-alloc (bytes)
  ;; mmap(NULL, bytes, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
  (let ((a (modus-int::syscall6 9 0 bytes 3 34 -1 0)))
    (when (< a 4096) (error "beacon: mmap of ~d bytes failed (~d)" bytes a))
    a))

#+modus
(defun %raw-free (address bytes) (modus-int::syscall3 11 address bytes 0))

#+modus
(defun %raw-io ()
  (when (zerop *raw-io*) (setf *raw-io* (%raw-alloc +raw-io-bytes+)))
  *raw-io*)

#+modus
(defmacro with-thread-io (&body body)
  "BODY with a bounce buffer of this thread's own (see above)."
  `(let ((*raw-io* (%raw-alloc +raw-io-bytes+)))
     (unwind-protect (progn ,@body) (%raw-free *raw-io* +raw-io-bytes+))))

#+modus
(defun %fd-close (fd) (modus-int::syscall3 3 fd 0 0))

(defun ignore-sigpipe ()
  ;; a write to a peer that has gone away must be an error code, not a signal
  (sb-sys:enable-interrupt sb-unix:sigpipe :ignore))

;;; ---- the listener ---------------------------------------------------------------

(defun parse-ipv4 (host)
  (let ((parts (mapcar #'parse-integer (uiop:split-string host :separator "."))))
    (coerce parts '(vector (unsigned-byte 8)))))

(defun make-listener (host port &key (backlog 1024))
  "A non-blocking listening TCP socket on HOST:PORT (port 0 = ephemeral)."
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (setf (sb-bsd-sockets:sockopt-reuse-address s) t)
    (sb-bsd-sockets:socket-bind s (parse-ipv4 host) port)
    (sb-bsd-sockets:socket-listen s backlog)
    (setf (sb-bsd-sockets:non-blocking-mode s) t)
    s))

(defun make-udp-socket (host port)
  "A non-blocking UDP socket bound to HOST:PORT (port 0 = ephemeral): one datagram
per FD-RECVFROM, and what the relay sends back (UDP subscriptions) goes out by
FD-SENDTO from the same port."
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :datagram :protocol :udp)))
    (sb-bsd-sockets:socket-bind s (parse-ipv4 host) port)
    (setf (sb-bsd-sockets:non-blocking-mode s) t)
    s))

;;; ---- datagrams with an address -------------------------------------------------------
;;; A UDP peer is one integer, its IPv4 address shifted left 16 bits OR its port: a
;;; fixnum on a 64-bit Lisp, so a table keyed by it needs no consing.  The kernel's
;;; struct sockaddr_in is 16 octets: family (2, little-endian), port and address in
;;; network order, 8 octets of zero.

(defun sockaddr-peer (sa)
  "The peer integer of the struct sockaddr_in in the octet vector SA."
  (logior (ash (logior (ash (aref sa 4) 24) (ash (aref sa 5) 16) (ash (aref sa 6) 8) (aref sa 7)) 16)
          (ash (aref sa 2) 8) (aref sa 3)))

(defun peer-sockaddr (peer sa)
  "Fill the 16-octet vector SA with the struct sockaddr_in of PEER; returns SA."
  (fill sa 0)
  (setf (aref sa 0) 2
        (aref sa 2) (ldb (byte 8 8) peer) (aref sa 3) (ldb (byte 8 0) peer)
        (aref sa 4) (ldb (byte 8 40) peer) (aref sa 5) (ldb (byte 8 32) peer)
        (aref sa 6) (ldb (byte 8 24) peer) (aref sa 7) (ldb (byte 8 16) peer))
  sa)

(defun peer-string (peer)
  (format nil "~d.~d.~d.~d:~d" (ldb (byte 8 40) peer) (ldb (byte 8 32) peer)
          (ldb (byte 8 24) peer) (ldb (byte 8 16) peer) (ldb (byte 16 0) peer)))

#-modus
(defun fd-recvfrom (fd buf)
  "Read one datagram into BUF.  (values byte-count peer), or NIL when none is waiting."
  (declare (type octets buf))
  (let ((sa (make-octets 16))
        (len (make-array 1 :element-type '(unsigned-byte 32) :initial-element 16)))
    (let ((n (sb-sys:with-pinned-objects (buf sa len)
               (sb-alien:alien-funcall
                (sb-alien:extern-alien "recvfrom"
                                       (function sb-alien:long sb-alien:int sb-alien:system-area-pointer
                                                 sb-alien:unsigned-long sb-alien:int
                                                 sb-alien:system-area-pointer sb-alien:system-area-pointer))
                fd (sb-sys:vector-sap buf) (length buf) 0 (sb-sys:vector-sap sa) (sb-sys:vector-sap len)))))
      (and (>= n 0) (values n (sockaddr-peer sa))))))

#-modus
(defun fd-sendto (fd buf peer)
  "Send the octet vector BUF as one datagram to PEER.  T when the kernel took it."
  (declare (type octets buf))
  (let ((sa (peer-sockaddr peer (make-octets 16))))
    (sb-sys:with-pinned-objects (buf sa)
      (= (length buf)
         (sb-alien:alien-funcall
          (sb-alien:extern-alien "sendto"
                                 (function sb-alien:long sb-alien:int sb-alien:system-area-pointer
                                           sb-alien:unsigned-long sb-alien:int
                                           sb-alien:system-area-pointer sb-alien:unsigned-int))
          fd (sb-sys:vector-sap buf) (length buf) 0 (sb-sys:vector-sap sa) 16)))))

;;; Modus: recvfrom(2) and sendto(2) through the bounce buffer, the datagram at its
;;; front and the struct sockaddr_in and its length in its last 32 octets.
#+modus
(defconstant +raw-sockaddr+ (- +raw-io-bytes+ 32))

#+modus
(defun fd-recvfrom (fd buf)
  (declare (type octets buf))
  (let* ((raw (%raw-io)) (sa (+ raw +raw-sockaddr+)))
    (setf (modus-int::mem-ref (+ sa 16) :u32) 16)
    (let ((n (modus-int::syscall6 45 fd raw (min (length buf) +raw-sockaddr+) 0 sa (+ sa 16))))
      (when (>= n 0)
        (dotimes (i n) (setf (aref buf i) (modus-int::mem-ref (+ raw i) :u8)))
        (let ((o (make-octets 16)))
          (dotimes (i 16) (setf (aref o i) (modus-int::mem-ref (+ sa i) :u8)))
          (values n (sockaddr-peer o)))))))

#+modus
(defun fd-sendto (fd buf peer)
  (declare (type octets buf))
  (let* ((raw (%raw-io)) (sa (+ raw +raw-sockaddr+)) (len (length buf))
         (o (peer-sockaddr peer (make-octets 16))))
    (when (<= len +raw-sockaddr+)
      (dotimes (i len) (setf (modus-int::mem-ref (+ raw i) :u8) (aref buf i)))
      (dotimes (i 16) (setf (modus-int::mem-ref (+ sa i) :u8) (aref o i)))
      (= len (modus-int::syscall6 44 fd raw len 0 sa 16)))))

(defun listener-port (s) (nth-value 1 (sb-bsd-sockets:socket-name s)))
(defun socket-fd (s) (sb-bsd-sockets:socket-file-descriptor s))

(defun accept-connection (listener)
  "A newly accepted socket, configured for the relay (non-blocking, NODELAY),
or NIL if none is waiting.  The socket OBJECT must be kept alive while its fd
is in use: sb-bsd-sockets closes the fd when the object is collected."
  (let ((s (handler-case (sb-bsd-sockets:socket-accept listener)
             (sb-bsd-sockets:socket-error () nil))))
    (when s
      (setf (sb-bsd-sockets:non-blocking-mode s) t)
      (ignore-errors (setf (sb-bsd-sockets:sockopt-tcp-nodelay s) t))
      s)))

(defun socket-peer (s)
  (ignore-errors
   (multiple-value-bind (addr port) (sb-bsd-sockets:socket-peername s)
     (format nil "~{~d~^.~}:~d" (coerce addr 'list) port))))

(defun close-socket (s) (ignore-errors (sb-bsd-sockets:socket-close s)))

;;; ---- raw non-blocking I/O ----------------------------------------------------------

#-modus
(defun fd-read (fd buf start end)
  "Read into BUF[START,END).  Returns the byte count, 0 at end of stream, :AGAIN
when nothing is available, or :ERROR."
  (declare (type octets buf) (type ufix start end))
  (multiple-value-bind (n errno)
      (sb-sys:with-pinned-objects (buf)
        (sb-unix:unix-read fd (sb-sys:sap+ (sb-sys:vector-sap buf) start) (- end start)))
    (cond (n n)
          ((or (= errno sb-unix:ewouldblock) (= errno sb-unix:eintr)) :again)
          (t :error))))

#-modus
(defun fd-write (fd buf start end)
  "Write BUF[START,END).  Returns the byte count written (possibly short),
:AGAIN when the socket buffer is full, or :ERROR."
  (declare (type octets buf) (type ufix start end))
  (multiple-value-bind (n errno) (sb-unix:unix-write fd buf start (- end start))
    (cond (n n)
          ((or (= errno sb-unix:ewouldblock) (= errno sb-unix:eintr)) :again)
          (t :error))))

;;; Modus: the same contract, through the bounce buffer.  A read or write moves at
;;; most +RAW-IO-BYTES+, which a non-blocking caller treats like any short count.
;;; The descriptors are non-blocking, so these syscalls never park the thread.
#+modus
(defun fd-read (fd buf start end)
  (declare (type octets buf) (type ufix start end))
  (let* ((raw (%raw-io))
         (n (modus-int::syscall3 0 fd raw (min (- end start) +raw-io-bytes+))))
    (cond ((> n 0)
           (dotimes (i n) (setf (aref buf (+ start i)) (modus-int::mem-ref (+ raw i) :u8)))
           n)
          ((= n 0) 0)
          ((or (= n -11) (= n -4)) :again)          ; EAGAIN, EINTR
          (t :error))))

#+modus
(defun fd-write (fd buf start end)
  (declare (type octets buf) (type ufix start end))
  (let* ((raw (%raw-io)) (len (min (- end start) +raw-io-bytes+)))
    (dotimes (i len) (setf (modus-int::mem-ref (+ raw i) :u8) (aref buf (+ start i))))
    (let ((n (modus-int::syscall3 1 fd raw len)))
      (cond ((>= n 0) n)
            ((or (= n -11) (= n -4)) :again)
            (t :error)))))

;;; ---- poll(2) ----------------------------------------------------------------------
;;; A POLLSET is a Lisp (unsigned-byte 32) vector laid out as struct pollfd[]:
;;; word 2i = fd, word 2i+1 = events (low 16 bits) | revents (high 16 bits).

(defconstant +pollin+ 1)
(defconstant +pollout+ 4)
(defconstant +pollerr+ 8)
(defconstant +pollhup+ 16)
(defconstant +pollnval+ 32)

(defstruct (pollset (:constructor %make-pollset))
  (words (make-array 512 :element-type '(unsigned-byte 32) :initial-element 0)
   :type (simple-array (unsigned-byte 32) (*)))
  (n 0 :type fixnum))

(defun make-pollset () (%make-pollset))

(defun pollset-clear (ps) (setf (pollset-n ps) 0))

(defun pollset-add (ps fd events)
  "Add FD; returns its slot."
  (let ((i (pollset-n ps)))
    (when (>= (* 2 (1+ i)) (length (pollset-words ps)))
      (setf (pollset-words ps) (grow-vector (pollset-words ps) (* 2 (length (pollset-words ps))))))
    (setf (aref (pollset-words ps) (* 2 i)) fd
          (aref (pollset-words ps) (1+ (* 2 i))) events)
    (setf (pollset-n ps) (1+ i))
    i))

(declaim (inline pollset-revents))
(defun pollset-revents (ps i) (ash (aref (pollset-words ps) (1+ (* 2 i))) -16))

#-modus
(defun pollset-wait (ps timeout-ms)
  "poll(2).  Returns the number of ready descriptors (0 on timeout or EINTR)."
  (let ((words (pollset-words ps)))
    (multiple-value-bind (n errno)
        (sb-sys:with-pinned-objects (words)
          (sb-alien:alien-funcall
           (sb-alien:extern-alien "poll"
                                  (function sb-alien:int sb-alien:system-area-pointer
                                            sb-alien:unsigned-long sb-alien:int))
           (sb-sys:vector-sap words) (pollset-n ps) timeout-ms))
      (declare (ignore errno))
      (if (and n (> n 0)) n 0))))

;;; Modus: the words are copied into the bounce buffer -- they are already laid
;;; out as struct pollfd[] -- and the revents copied back.  The wait is a
;;; stop-the-world safe region (%GC-SAFE-BLOCK-3), so a thread parked in poll(2)
;;; does not hold up another thread's collection.
#+modus
(defun pollset-wait (ps timeout-ms)
  (let* ((words (pollset-words ps)) (n (pollset-n ps)) (raw (%raw-io)))
    (when (> (* 8 n) +raw-io-bytes+) (error "beacon: ~d descriptors is more than one poll can take" n))
    (dotimes (i (* 2 n)) (setf (modus-int::mem-ref (+ raw (* 4 i)) :u32) (aref words i)))
    (let ((r (modus-int::%gc-safe-block-3 7 raw n timeout-ms)))
      (cond ((> r 0)
             (dotimes (i n)
               (setf (aref words (1+ (* 2 i))) (modus-int::mem-ref (+ raw (+ 4 (* 8 i))) :u32)))
             r)
            (t 0)))))

;;; ---- a wakeup pipe ---------------------------------------------------------------
;;; Other threads hand an I/O thread work (bytes to send, a new connection) and
;;; then write one byte here so its poll(2) returns.

(defstruct (waker (:constructor %make-waker (rfd wfd)))
  rfd wfd
  (armed 0 :type fixnum))           ; 1 while a wake byte is in flight

#-modus
(defun make-waker ()
  (multiple-value-bind (r w) (sb-unix:unix-pipe)
    (sb-posix:fcntl r sb-posix:f-setfl (logior (sb-posix:fcntl r sb-posix:f-getfl) sb-posix:o-nonblock))
    (sb-posix:fcntl w sb-posix:f-setfl (logior (sb-posix:fcntl w sb-posix:f-getfl) sb-posix:o-nonblock))
    (%make-waker r w)))

#+modus
(defun make-waker ()
  ;; pipe2(fds, O_NONBLOCK | O_CLOEXEC)
  (let* ((raw (%raw-io)) (r (modus-int::syscall3 293 raw (logior 2048 524288) 0)))
    (when (< r 0) (error "beacon: pipe2 failed (~d)" r))
    (%make-waker (modus-int::mem-ref raw :u32) (modus-int::mem-ref (+ raw 4) :u32))))

(defvar *wake-byte* (make-octets 1))

#-modus
(defun wake (w)
  "Make the owner's poll return.  Coalesced: one byte in flight at a time."
  (when (zerop (sb-ext:compare-and-swap (waker-armed w) 0 1))
    (sb-unix:unix-write (waker-wfd w) *wake-byte* 0 1)))

;;; Modus: not coalesced (there is no COMPARE-AND-SWAP on a slot); a byte per
;;; call, and a full pipe (EAGAIN) already means the owner will wake.
#+modus
(defun wake (w) (fd-write (waker-wfd w) *wake-byte* 0 1))

(defun drain-waker (w)
  "Consume pending wake bytes and re-arm.  The caller must look at its work
queues AFTER this returns: work enqueued before the re-arm is seen by that
look, work enqueued after it writes a fresh byte."
  (let ((buf (make-octets 64)))
    (loop while (eql 64 (fd-read (waker-rfd w) buf 0 64))))
  (setf (waker-armed w) 0)
  (sb-thread:barrier (:memory)))   ; store-load: the re-arm before the queue look

(defun close-waker (w)
  #-modus (sb-unix:unix-close (waker-rfd w))
  #-modus (sb-unix:unix-close (waker-wfd w))
  #+modus (%fd-close (waker-rfd w))
  #+modus (%fd-close (waker-wfd w)))
