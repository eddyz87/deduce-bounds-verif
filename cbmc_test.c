#include <linux/bpf_verifier.h>
#include <assert.h>

u64 nondet_u64(void);
s64 nondet_s64(void);
u32 nondet_u32(void);
s32 nondet_s32(void);

int main(void)
{
        u64 lo_u64 = nondet_u64();
	u64 hi_u64 = nondet_u64();
	s64 lo_s64 = nondet_s64();
	s64 hi_s64 = nondet_s64();
	__CPROVER_assume(lo_u64 <= hi_u64);
	__CPROVER_assume(lo_s64 <= hi_s64);

        u32 lo_u32 = nondet_u32();
	u32 hi_u32 = nondet_u32();
	s32 lo_s32 = nondet_s32();
	s32 hi_s32 = nondet_s32();
	__CPROVER_assume(lo_u32 <= hi_u32);
	__CPROVER_assume(lo_s32 <= hi_s32);

        u64 v_u64 = nondet_u64();
	__CPROVER_assume(v_u64 <= hi_u64);
	__CPROVER_assume(lo_u64 <= v_u64);

        s64 v_s64 = nondet_s64();
	__CPROVER_assume(v_s64 <= hi_s64);
	__CPROVER_assume(lo_s64 <= v_s64);

	u32 v_u32 = nondet_u32();
	__CPROVER_assume(v_u32 <= hi_u32);
	__CPROVER_assume(lo_u32 <= v_u32);

        s32 v_s32 = nondet_s32();
	__CPROVER_assume(v_s32 <= hi_s32);
	__CPROVER_assume(lo_s32 <= v_s32);

	if (v_u64 == v_s64 && v_u32 == v_s32 && (u32)v_u64 == v_u32) {
		struct bpf_reg_state a = {
			.smin_value = lo_s64,
			.smax_value = hi_s64,
			.umin_value = lo_u64,
			.umax_value = hi_u64,

			.s32_min_value = lo_s32,
			.s32_max_value = hi_s32,
			.u32_min_value = lo_u32,
			.u32_max_value = hi_u32,
		};
		struct bpf_reg_state b = a;

		reg_bounds_sync_new(&a);
		reg_bounds_sync_old(&b);

		bool old_better = a.smin_value < b.smin_value ||
				  a.smax_value > b.smax_value ||
				  a.umin_value < b.umin_value ||
				  a.umax_value > b.umax_value ||
				  a.s32_min_value < b.s32_min_value ||
				  a.s32_max_value > b.s32_max_value ||
				  a.u32_min_value < b.u32_min_value ||
				  a.u32_max_value > b.u32_max_value;
		assert(!old_better);

		/*
		 * assert(a.smin_value >= b.smin_value);
		 * assert(a.smax_value <= b.smax_value);
		 * assert(a.umin_value >= b.umin_value);
		 * assert(a.umax_value <= b.umax_value);
		 *
		 * assert(a.s32_min_value >= b.s32_min_value);
		 * assert(a.s32_max_value <= b.s32_max_value);
		 * assert(a.u32_min_value >= b.u32_min_value);
		 * assert(a.u32_max_value <= b.u32_max_value);
		 */
	}

        return 0;
}
