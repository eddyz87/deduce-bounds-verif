# deduce-bounds-verif

Compare old and new `reg_bounds_sync` implementations from BPF verifier.

## Build

```
make
```

## Usage

### Direct

```
./deduce_bounds_test [--s32 lo hi] [--u32 lo hi] [--s64 lo hi] [--u64 lo hi]
```

Unspecified ranges default to full type range. Values can be decimal or hex (`0x` prefix).

### From CBMC trace log

```
./parse-log.sh <logfile>
```

Extracts first `lo_*/hi_*/v_*` variable assignments from a CBMC `--trace` log and runs `deduce_bounds_test` with those bounds.

Example:

```
$ ./parse-log.sh out1.log
Values extracted from log:
  s32: [-1741665249,  1482110531]  v_s32=-1202410177
  u32: [ 1358815199,  3092723295]  v_u32=3092557119
  s64: [  -509161414271901871,   9223372036728946880]  v_s64=9223372035652365631
  u64: [  9223372034449554622,  17937582659561010782]  v_u64=9223372035652365631

Running C code directly:
input:
  s32: [0x98304c1f, 0x58573643]
  u32: [0x50fddfdf, 0xb857365f]
  s64: [0xf8ef186430fcdf51, 0x7ffffffff88000c0]
  u64: [0x7fffffff70a33cbe, 0xf8ef18643857365e]

old:
  s32: [0x98304c1f, 0xb857365f]
  u32: [0x98304c1f, 0xb857365f]
  s64: [0x7fffffff98304c1f, 0x7fffffffb857365f]
  u64: [0x7fffffff98304c1f, 0x7fffffffb857365f]

new:
  s32: [0x98304c1f, 0x58573643]
  u32: [0x70a33cbe, 0xb857365f]
  s64: [0x7fffffff70a33cbe, 0x7fffffffb857365f]
  u64: [0x7fffffff70a33cbe, 0x7fffffffb857365f]
```

## CBMC verification

```
make cbmc
```
