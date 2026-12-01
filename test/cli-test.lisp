;;;; test/cli-test.lisp — the beacon command's argument handling, in the image.
;;;;
;;;; Calls BEACON:MAIN the way bin/beacon does, minus the process: no relay starts,
;;;; because every case here returns before serving.

(defpackage #:beacon.cli-test (:use #:cl) (:export #:run))
(in-package #:beacon.cli-test)

(defun call (&rest args)
  "MAIN on ARGS => (values exit-code stdout stderr)."
  (let* ((err (make-string-output-stream))
         (code nil)
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err)) (setf code (beacon:main args))))))
    (values code out (get-output-stream-string err))))

(defun run ()
  (let ((fails 0))
    (flet ((check (name ok) (format t "  ~:[FAIL~;ok  ~]  ~a~%" ok name) (unless ok (incf fails))))
      (format t "~&=== beacon command ===~%")
      (dolist (flag '("--help" "-h"))
        (multiple-value-bind (code out) (call flag)
          (check (format nil "~a: usage on stdout, exit 0" flag)
                 (and (eql code 0) (search "usage: beacon" out)))))
      (multiple-value-bind (code out err) (call "--bogus")
        (check "an unknown option: usage on stderr, exit 2"
               (and (eql code 2) (string= out "") (search "usage: beacon" err))))
      (multiple-value-bind (code) (call "--port" "seven")
        (check "a non-number port: exit 2" (eql code 2)))
      (multiple-value-bind (code) (call "--port")
        (check "a missing value: exit 2" (eql code 2))))
    (when (plusp fails) (error "beacon command: ~d failures" fails))
    t))
