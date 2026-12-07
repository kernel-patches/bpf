// SPDX-License-Identifier: GPL-2.0
/*
 * Test NIC drivers in BPF without a device: the verifier accepts the drivers
 * and refuses bad ops. The tests that need a device are in
 * selftests/drivers/net/bpf_nic.
 */
#include <test_progs.h>
#include <bpf/btf.h>

static const struct {
	const char *map;
	const char *msg;
} refusals[] = {
	{ "sleepable_xmit",	"attach to unsupported member xmit" },
	{ "read_in_poll",	"to call sleepable kfunc bpf_nic_read32" },
	{ "store_to_budget",	"only read is supported" },
	{ "rx_from_stack",	"R2 type=fp expected=arena" },
};

static void refuse(const char *name, const char *msg)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts);
	struct bpf_object *obj;
	char log[16384] = "";
	struct bpf_map *map;

	opts.kernel_log_buf = log;
	opts.kernel_log_size = sizeof(log);
	obj = bpf_object__open_file("bpf_nic_fail.bpf.o", &opts);
	if (!ASSERT_OK_PTR(obj, "open"))
		return;
	map = bpf_object__find_map_by_name(obj, name);
	if (!ASSERT_OK_PTR(map, "map"))
		goto out;

	bpf_map__set_autocreate(map, true);
	ASSERT_ERR(bpf_object__load(obj), "load");
	ASSERT_HAS_SUBSTR(log, msg, "log");
out:
	bpf_object__close(obj);
}

static void load_driver(const char *file)
{
	struct bpf_object *obj;
	struct bpf_link *link;
	struct bpf_map *map;

	obj = bpf_object__open(file);
	if (!ASSERT_OK_PTR(obj, "open"))
		return;
	map = bpf_object__find_map_by_name(obj, "driver");
	if (!ASSERT_OK_PTR(map, "map"))
		goto out;

	/* Set bpf_nic_ops.device, the first member, so that attach fails */
	sprintf(bpf_map__initial_value(map, NULL), "no such device");
	if (!ASSERT_OK(bpf_object__load(obj), "load"))
		goto out;

	link = bpf_map__attach_struct_ops(map);
	ASSERT_EQ(libbpf_get_error(link), -ENODEV, "attach");
	bpf_link__destroy(link);
out:
	bpf_object__close(obj);
}

static bool supported(void)
{
	struct bpf_object *obj = bpf_object__open("bpf_nic_fail.bpf.o");
	struct btf *btf = btf__load_vmlinux_btf();
	bool ret;

	/* The objects are empty unless a recent clang built them for cpu v4 */
	ret = ASSERT_OK_PTR(obj, "open") && ASSERT_OK_PTR(btf, "btf") &&
	      bpf_object__next_program(obj, NULL) &&
	      btf__find_by_name_kind(btf, "bpf_nic_ops", BTF_KIND_STRUCT) > 0;
	btf__free(btf);
	bpf_object__close(obj);
	return ret;
}

void test_bpf_nic(void)
{
	int i;

	if (!supported()) {
		test__skip();
		return;
	}

	if (test__start_subtest("igb"))
		load_driver("bpf_nic_igb.bpf.o");
	if (test__start_subtest("mlx5"))
		load_driver("bpf_nic_mlx5.bpf.o");

	for (i = 0; i < ARRAY_SIZE(refusals); i++)
		if (test__start_subtest(refusals[i].map))
			refuse(refusals[i].map, refusals[i].msg);
}
