#!/bin/bash

LOG="${1:?Usage: $0 <logfile>}"

extract_first() {
	grep -m1 "  $1=" "$LOG" | sed "s/.*$1=\(-\?[0-9]*\).*/\1/"
}

lo_u64=$(extract_first lo_u64)
hi_u64=$(extract_first hi_u64)
lo_s64=$(extract_first lo_s64)
hi_s64=$(extract_first hi_s64)
lo_u32=$(extract_first lo_u32)
hi_u32=$(extract_first hi_u32)
lo_s32=$(extract_first lo_s32)
hi_s32=$(extract_first hi_s32)
v_u64=$(extract_first v_u64)
v_s64=$(extract_first v_s64)
v_u32=$(extract_first v_u32)
v_s32=$(extract_first v_s32)

echo "Values extracted from log:"
printf "  s32: [%11d, %11d]  v_s32=%d\n" "$lo_s32" "$hi_s32" "$v_s32"
printf "  u32: [%11u, %11u]  v_u32=%u\n" "$lo_u32" "$hi_u32" "$v_u32"
printf "  s64: [%21d, %21d]  v_s64=%d\n" "$lo_s64" "$hi_s64" "$v_s64"
printf "  u64: [%21u, %21u]  v_u64=%u\n" "$lo_u64" "$hi_u64" "$v_u64"
echo ""

echo "Running C code directly:"
./deduce_bounds_test \
	--s32 "$lo_s32" "$hi_s32" \
	--u32 "$lo_u32" "$hi_u32" \
	--s64 "$lo_s64" "$hi_s64" \
	--u64 "$lo_u64" "$hi_u64"
