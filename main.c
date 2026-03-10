#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/bpf_verifier.h>
#include <linux/limits.h>

static void print_reg(const char *label, const struct bpf_reg_state *r)
{
	printf("%s:\n", label);
	printf("  s32: [0x%08x, 0x%08x] [%d, %d]\n",
	       (u32)r->s32_min_value, (u32)r->s32_max_value,
	       r->s32_min_value, r->s32_max_value);
	printf("  u32: [0x%08x, 0x%08x] [%u, %u]\n",
	       r->u32_min_value, r->u32_max_value,
	       r->u32_min_value, r->u32_max_value);
	printf("  s64: [0x%016llx, 0x%016llx] [%lld, %lld]\n",
	       (unsigned long long)(u64)r->smin_value, (unsigned long long)(u64)r->smax_value,
	       (long long)r->smin_value, (long long)r->smax_value);
	printf("  u64: [0x%016llx, 0x%016llx] [%llu, %llu]\n",
	       (unsigned long long)r->umin_value, (unsigned long long)r->umax_value,
	       (unsigned long long)r->umin_value, (unsigned long long)r->umax_value);
}

static void usage(const char *prog)
{
	fprintf(stderr, "Usage: %s [--s32 lo hi] [--u32 lo hi] [--s64 lo hi] [--u64 lo hi]\n", prog);
	fprintf(stderr, "Unspecified ranges default to full type range.\n");
}

int main(int argc, char **argv)
{
	struct bpf_reg_state a, b;
	int i;

	/* defaults: full range for each type */
	a.s32_min_value = S32_MIN;
	a.s32_max_value = S32_MAX;
	a.u32_min_value = 0;
	a.u32_max_value = U32_MAX;
	a.smin_value    = S64_MIN;
	a.smax_value    = S64_MAX;
	a.umin_value    = 0;
	a.umax_value    = U64_MAX;

	for (i = 1; i < argc; i++) {
		if (i + 2 >= argc) {
			usage(argv[0]);
			return 1;
		}
		if (!strcmp(argv[i], "--s32")) {
			a.s32_min_value = (s32)strtol(argv[i + 1], NULL, 0);
			a.s32_max_value = (s32)strtol(argv[i + 2], NULL, 0);
		} else if (!strcmp(argv[i], "--u32")) {
			a.u32_min_value = (u32)strtoul(argv[i + 1], NULL, 0);
			a.u32_max_value = (u32)strtoul(argv[i + 2], NULL, 0);
		} else if (!strcmp(argv[i], "--s64")) {
			a.smin_value = (s64)strtoll(argv[i + 1], NULL, 0);
			a.smax_value = (s64)strtoll(argv[i + 2], NULL, 0);
		} else if (!strcmp(argv[i], "--u64")) {
			a.umin_value = (u64)strtoull(argv[i + 1], NULL, 0);
			a.umax_value = (u64)strtoull(argv[i + 2], NULL, 0);
		} else {
			fprintf(stderr, "Unknown option: %s\n", argv[i]);
			usage(argv[0]);
			return 1;
		}
		i += 2;
	}

	b = a;

	print_reg("input", &a);
	printf("\n");

	reg_bounds_sync_old(&a);
	reg_bounds_sync_new(&b);

	print_reg("old", &a);
	printf("\n");
	print_reg("new", &b);

	return 0;
}
