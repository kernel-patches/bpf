// SPDX-License-Identifier: GPL-2.0
/*
 * A weak and a strong typed ksym. The strong one needs kernel BTF, so the
 * object must not load on a kernel that libbpf finds no BTF for.
 */

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

int out__typed_vars = -1;

extern const struct rq runqueues __ksym __weak;
extern const int bpf_prog_active __ksym;

SEC("raw_tp")
int handler(const void *ctx)
{
	out__typed_vars = bpf_ksym_exists(&runqueues) &&
			  bpf_per_cpu_ptr(&bpf_prog_active, 0);

	return 0;
}

char _license[] SEC("license") = "GPL";
