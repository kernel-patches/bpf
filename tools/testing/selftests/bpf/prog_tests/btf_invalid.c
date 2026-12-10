// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
#include <linux/btf.h>
#include <bpf/btf.h>
#include "../test_btf.h"

/* raw BTF with the given types and strings, followed by the string section */
static struct btf *btf_from_raw(const __u32 *types, __u32 types_len,
				const char *strs, __u32 strs_len)
{
	struct btf_header hdr = {
		.magic = BTF_MAGIC,
		.version = BTF_VERSION,
		.hdr_len = sizeof(hdr),
		.type_off = 0,
		.type_len = types_len,
		.str_off = types_len,
		.str_len = strs_len,
	};
	char buf[512];
	struct btf *btf;

	if (sizeof(hdr) + types_len + strs_len > sizeof(buf))
		return NULL;
	memcpy(buf, &hdr, sizeof(hdr));
	memcpy(buf + sizeof(hdr), types, types_len);
	memcpy(buf + sizeof(hdr) + types_len, strs, strs_len);
	btf = btf__new(buf, sizeof(hdr) + types_len + strs_len);
	return libbpf_get_error(btf) ? NULL : btf;
}

static void test_func_proto_ret_type(void)
{
	static const __u32 types[] = {
		BTF_FUNC_PROTO_ENC(100, 0),	/* [1] returns type 100 */
		BTF_PTR_ENC(1),			/* [2] */
	};
	static const __u32 ok_types[] = {
		BTF_FUNC_PROTO_ENC(0, 0),	/* [1] returns void */
		BTF_PTR_ENC(1),			/* [2] */
	};
	struct btf *btf;

	btf = btf_from_raw(types, sizeof(types), "", 1);
	ASSERT_NULL(btf, "bad_ret_type");
	btf__free(btf);

	btf = btf_from_raw(ok_types, sizeof(ok_types), "", 1);
	ASSERT_OK_PTR(btf, "void_ret_type");
	btf__free(btf);
}

static void test_ref_loop(void)
{
	static const __u32 self_ptr[] = {
		BTF_PTR_ENC(1),			/* [1] points to itself */
	};
	static const __u32 const_ptr[] = {
		BTF_CONST_ENC(2),		/* [1] */
		BTF_PTR_ENC(1),			/* [2] back to [1] */
	};
	static const __u32 struct_ptr[] = {
		BTF_STRUCT_ENC(1, 1, 8),	/* [1] struct node */
		BTF_MEMBER_ENC(6, 2, 0),	/*     struct node *next */
		BTF_PTR_ENC(1),			/* [2] */
	};
	static const char strs[] = "\0node\0next";
	struct btf *btf;

	btf = btf_from_raw(self_ptr, sizeof(self_ptr), "", 1);
	ASSERT_NULL(btf, "self_ptr");
	btf__free(btf);

	btf = btf_from_raw(const_ptr, sizeof(const_ptr), "", 1);
	ASSERT_NULL(btf, "const_ptr_loop");
	btf__free(btf);

	/* a loop through a struct is fine */
	btf = btf_from_raw(struct_ptr, sizeof(struct_ptr), strs, sizeof(strs));
	ASSERT_OK_PTR(btf, "struct_ptr");
	btf__free(btf);
}

static void dump_printf(void *ctx, const char *fmt, va_list args)
{
	vfprintf(ctx, fmt, args);
}

static void test_dump_zero_align(void)
{
	static const __u32 types[] = {
		BTF_TYPE_INT_ENC(1, BTF_INT_SIGNED, 0, 8, 1),	/* [1] char */
		BTF_TYPE_INT_ENC(6, 0, 0, 0, 0),		/* [2] z, size 0 */
		BTF_STRUCT_ENC(8, 2, 8),			/* [3] struct s */
		BTF_MEMBER_ENC(10, 1, 0),			/*     char a */
		BTF_MEMBER_ENC(12, 2, 32),			/*     z b, after a gap */
	};
	static const char strs[] = "\0char\0z\0s\0a\0b";
	struct btf_dump *d = NULL;
	char *buf = NULL;
	size_t buf_sz = 0;
	FILE *f = NULL;
	struct btf *btf;
	int err;

	btf = btf_from_raw(types, sizeof(types), strs, sizeof(strs));
	if (!ASSERT_OK_PTR(btf, "btf"))
		return;
	f = open_memstream(&buf, &buf_sz);
	if (!ASSERT_OK_PTR(f, "open_memstream"))
		goto out;
	d = btf_dump__new(btf, dump_printf, f, NULL);
	if (!ASSERT_OK_PTR(d, "btf_dump__new"))
		goto out;
	/* divided by zero before the fix */
	err = btf_dump__dump_type(d, 3);
	ASSERT_OK(err, "dump_type");
	fflush(f);
	ASSERT_HAS_SUBSTR(buf, "struct s {", "dump");
out:
	btf_dump__free(d);
	if (f)
		fclose(f);
	free(buf);
	btf__free(btf);
}

void test_btf_invalid(void)
{
	if (test__start_subtest("func_proto_ret_type"))
		test_func_proto_ret_type();
	if (test__start_subtest("ref_loop"))
		test_ref_loop();
	if (test__start_subtest("dump_zero_align"))
		test_dump_zero_align();
}
