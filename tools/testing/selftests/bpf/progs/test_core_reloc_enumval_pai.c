// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <linux/bpf.h>
#include <stdint.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char _license[] SEC("license") = "GPL";

struct {
	char in[256];
	char out[256];
	bool skip;
} data = {};

/*
 * With the preserve_access_index attribute on an enum, each reference to one
 * of its enumerators is relocated.
 */
#ifdef __BPF_FEATURE_ENUM_PRESERVE_ACCESS_INDEX
#define __pai __attribute__((preserve_access_index))
#else
#define __pai
#endif

enum named_enum {
	NAMED_ENUM_VAL1 = 1,
	NAMED_ENUM_VAL2 = 2,
	NAMED_ENUM_VAL3 = 3,
} __pai;

typedef enum {
	ANON_ENUM_VAL1 = 0x10,
	ANON_ENUM_VAL2 = 0x20,
	ANON_ENUM_VAL3 = 0x30,
} __pai anon_enum;

/* 4-byte enum with values out of the range of int, so it is unsigned */
enum named_uint_enum {
	UINT_ENUM_VAL1 = 0x80000000,
	UINT_ENUM_VAL2 = 0xfffffff0,
} __pai;

/* signed enum with negative values only */
enum named_int_enum {
	INT_ENUM_VAL1 = -1,
	INT_ENUM_VAL2 = -2,
} __pai;

struct core_reloc_enumval_pai_output {
	int named_val1;
	int named_val2;
	int anon_val1;
	int anon_val2;
	long uint_val1;
	long uint_val2;
	long int_val1;
	long int_val2;
};

SEC("raw_tracepoint/sys_enter")
int test_core_enumval_pai(void *ctx)
{
#ifdef __BPF_FEATURE_ENUM_PRESERVE_ACCESS_INDEX
	struct core_reloc_enumval_pai_output *out = (void *)&data.out;

	out->named_val1 = NAMED_ENUM_VAL1;
	out->named_val2 = NAMED_ENUM_VAL2;
	out->anon_val1 = ANON_ENUM_VAL1;
	out->anon_val2 = ANON_ENUM_VAL2;

	/* enum named_uint_enum is optional */
	if (bpf_core_enum_value_exists(enum named_uint_enum, UINT_ENUM_VAL1))
		out->uint_val1 = UINT_ENUM_VAL1;
	if (bpf_core_enum_value_exists(enum named_uint_enum, UINT_ENUM_VAL2))
		out->uint_val2 = UINT_ENUM_VAL2;

	/* enum named_int_enum is optional */
	if (bpf_core_enum_value_exists(enum named_int_enum, INT_ENUM_VAL1))
		out->int_val1 = INT_ENUM_VAL1;
	if (bpf_core_enum_value_exists(enum named_int_enum, INT_ENUM_VAL2))
		out->int_val2 = INT_ENUM_VAL2;
#else
	data.skip = true;
#endif

	return 0;
}
