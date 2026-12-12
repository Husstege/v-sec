;; Usage-tier module for the VSEC three-path harness.
;; It receives one 128-byte record in its own linear memory and returns a tier:
;; 0 below 1,000 MB, 1 below 10,000 MB, 2 otherwise, -1 if the field is absent.
;; It has no imports, so it cannot reach files, the network, clocks or the host.
(module
  (memory (export "memory") 1)
  (func (export "usage_tier") (param $ptr i32) (param $len i32) (result i32)
    (local $i i32) (local $end i32) (local $equals i32) (local $c i32) (local $value i32)
    (local.set $i (local.get $ptr))
    (local.set $end (i32.add (local.get $ptr) (local.get $len)))
    ;; The usage value follows the second '=' in the record.
    (block $found
      (loop $scan
        (if (i32.ge_u (local.get $i) (local.get $end)) (then (return (i32.const -1))))
        (local.set $c (i32.load8_u (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (if (i32.eq (local.get $c) (i32.const 61))
          (then
            (local.set $equals (i32.add (local.get $equals) (i32.const 1)))
            (br_if $found (i32.eq (local.get $equals) (i32.const 2)))))
        (br $scan)))
    (block $done
      (loop $digits
        (br_if $done (i32.ge_u (local.get $i) (local.get $end)))
        (local.set $c (i32.load8_u (local.get $i)))
        (br_if $done (i32.lt_u (local.get $c) (i32.const 48)))
        (br_if $done (i32.gt_u (local.get $c) (i32.const 57)))
        (local.set $value
          (i32.add (i32.mul (local.get $value) (i32.const 10)) (i32.sub (local.get $c) (i32.const 48))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $digits)))
    (if (result i32) (i32.lt_u (local.get $value) (i32.const 1000))
      (then (i32.const 0))
      (else
        (if (result i32) (i32.lt_u (local.get $value) (i32.const 10000))
          (then (i32.const 1))
          (else (i32.const 2)))))))
