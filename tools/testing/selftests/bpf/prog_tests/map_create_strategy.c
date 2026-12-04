// SPDX-License-Identifier: GPL-2.0

#include <unistd.h>
#include <test_progs.h>
#include "test_map_create_strategy.skel.h"
#include "test_map_create_strategy_progs.skel.h"
#include "struct_ops_autocreate.skel.h"

#define SET_MAP_STRATEGY(skel, name, strategy) \
	ASSERT_OK(bpf_map__set_create_strategy((skel)->maps.name, \
					       BPF_MAP_CREATE_STRATEGY_##strategy), \
		  "set_" #name "_" #strategy)

#define SET_PROG_STRATEGY(skel, name, strategy) \
	ASSERT_OK(bpf_program__set_load_strategy((skel)->progs.name, \
						 BPF_PROG_LOAD_STRATEGY_##strategy), \
		  "set_" #name "_" #strategy)

static void test_default_is_auto(void)
{
	struct test_map_create_strategy *skel;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_manual),
		  BPF_MAP_CREATE_STRATEGY_AUTO, "m_manual_strategy_before_load");
	ASSERT_TRUE(bpf_map__autocreate(skel->maps.m_manual),
		    "m_manual_autocreate_before_load");
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.bss),
		  BPF_MAP_CREATE_STRATEGY_AUTO, "bss_strategy_before_load");

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	/* Without any change libbpf creates every map at load */
	ASSERT_TRUE(bpf_map__created(skel->maps.m_auto), "m_auto_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_shared), "m_shared_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_manual), "m_manual_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_unref), "m_unref_created");
out:
	test_map_create_strategy__destroy(skel);
}

/* Loading a MANUAL program creates the maps it references */
static void test_manual_on_load(void)
{
	struct test_map_create_strategy *skel;
	int fd;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, manual_prog, MANUAL);
	SET_MAP_STRATEGY(skel, m_shared, MANUAL);
	SET_MAP_STRATEGY(skel, m_manual, MANUAL);
	SET_MAP_STRATEGY(skel, m_unref, MANUAL);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	/* auto_prog references m_shared, which makes it AUTO */
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_shared),
		  BPF_MAP_CREATE_STRATEGY_AUTO, "m_shared_promoted");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_auto), "m_auto_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_shared), "m_shared_created");

	/* A MANUAL map is not created at load and has no fd yet */
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_manual),
		  BPF_MAP_CREATE_STRATEGY_MANUAL, "m_manual_strategy");
	ASSERT_FALSE(bpf_map__autocreate(skel->maps.m_manual), "m_manual_autocreate");
	ASSERT_FALSE(bpf_map__created(skel->maps.m_manual), "m_manual_not_created");
	ASSERT_FALSE(bpf_map__created(skel->maps.m_unref), "m_unref_not_created");
	ASSERT_EQ(bpf_map__fd(skel->maps.m_manual), -1, "m_manual_no_fd");

	/* Loading manual_prog creates m_manual, which only it references */
	ASSERT_OK(bpf_program__load(skel->progs.manual_prog), "load_manual_prog");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_manual), "m_manual_created");
	fd = bpf_map__fd(skel->maps.m_manual);
	ASSERT_GE(fd, 0, "m_manual_fd");

	/* The map is a real one, the program embeds its fd */
	ASSERT_OK(bpf_map_update_elem(fd, &(__u32){0}, &(__u64){0}, 0),
		  "update_m_manual");

	/* A map nobody references stays uncreated */
	ASSERT_FALSE(bpf_map__created(skel->maps.m_unref), "m_unref_not_created");
out:
	test_map_create_strategy__destroy(skel);
}

/* Two programs that share a MANUAL map create it once */
static void test_shared(void)
{
	struct test_map_create_strategy *skel;
	struct bpf_map_info info1 = {}, info2 = {};
	__u32 len1 = sizeof(info1), len2 = sizeof(info2);

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, auto_prog, DISABLED);
	SET_PROG_STRATEGY(skel, manual_prog, MANUAL);
	SET_PROG_STRATEGY(skel, manual_prog2, MANUAL);
	SET_MAP_STRATEGY(skel, m_shared, MANUAL);
	SET_MAP_STRATEGY(skel, m_manual, MANUAL);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	/* Only disabled or manual programs reference them: nothing is created */
	ASSERT_FALSE(bpf_map__created(skel->maps.m_shared), "m_shared_not_created");
	ASSERT_FALSE(bpf_map__created(skel->maps.m_manual), "m_manual_not_created");

	if (!ASSERT_OK(bpf_program__load(skel->progs.manual_prog), "load_manual_prog"))
		goto out;
	ASSERT_TRUE(bpf_map__created(skel->maps.m_shared), "m_shared_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_manual), "m_manual_created");
	if (!ASSERT_OK(bpf_map_get_info_by_fd(bpf_map__fd(skel->maps.m_shared),
					      &info1, &len1), "info_before"))
		goto out;

	/* The second program finds the maps created and reuses them */
	if (!ASSERT_OK(bpf_program__load(skel->progs.manual_prog2), "load_manual_prog2"))
		goto out;
	if (!ASSERT_OK(bpf_map_get_info_by_fd(bpf_map__fd(skel->maps.m_shared),
					      &info2, &len2), "info_after"))
		goto out;
	ASSERT_EQ(info1.id, info2.id, "m_shared_same_map");
out:
	test_map_create_strategy__destroy(skel);
}

/* A DISABLED map is never created, and bpf_map__create() refuses it */
static void test_disabled(void)
{
	struct test_map_create_strategy *skel;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_MAP_STRATEGY(skel, m_manual, DISABLED);
	/* AUTO to DISABLED, like bpf_program__set_autoload(prog, false) */
	ASSERT_OK(bpf_map__set_autocreate(skel->maps.m_unref, false),
		  "autocreate_false_m_unref");
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_unref),
		  BPF_MAP_CREATE_STRATEGY_DISABLED, "m_unref_disabled");

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	ASSERT_FALSE(bpf_map__created(skel->maps.m_manual), "m_manual_not_created");
	ASSERT_FALSE(bpf_map__created(skel->maps.m_unref), "m_unref_not_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_auto), "m_auto_created");

	ASSERT_EQ(bpf_map__create(skel->maps.m_manual), -EINVAL, "create_disabled");
	ASSERT_FALSE(bpf_map__created(skel->maps.m_manual), "m_manual_still_not_created");
out:
	test_map_create_strategy__destroy(skel);
}

/* bpf_map__create() creates a map nothing references, and does it once */
static void test_explicit_create(void)
{
	struct test_map_create_strategy *skel;
	struct bpf_map_info info1 = {}, info2 = {};
	__u32 len1 = sizeof(info1), len2 = sizeof(info2);

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_MAP_STRATEGY(skel, m_unref, MANUAL);

	/* Before the object is prepared there is no BTF to create a map with */
	ASSERT_EQ(bpf_map__create(skel->maps.m_unref), -EINVAL, "create_before_load");

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	ASSERT_FALSE(bpf_map__created(skel->maps.m_unref), "m_unref_not_created");
	ASSERT_OK(bpf_map__create(skel->maps.m_unref), "create_m_unref");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_unref), "m_unref_created");
	if (!ASSERT_OK(bpf_map_get_info_by_fd(bpf_map__fd(skel->maps.m_unref),
					      &info1, &len1), "info_before"))
		goto out;

	/*
	 * A second creation would keep the fd number, since the new map is
	 * dup'ed onto the same placeholder fd, so compare the map ids
	 */
	ASSERT_OK(bpf_map__create(skel->maps.m_unref), "create_again");
	if (!ASSERT_OK(bpf_map_get_info_by_fd(bpf_map__fd(skel->maps.m_unref),
					      &info2, &len2), "info_after"))
		goto out;
	ASSERT_EQ(info1.id, info2.id, "m_unref_same_map");
out:
	test_map_create_strategy__destroy(skel);
}

static void test_setters(void)
{
	struct test_map_create_strategy *skel;
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	/* autocreate(false) disables the map, whatever its create strategy is */
	SET_MAP_STRATEGY(skel, m_manual, MANUAL);
	ASSERT_OK(bpf_map__set_autocreate(skel->maps.m_manual, false),
		  "autocreate_false");
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_manual),
		  BPF_MAP_CREATE_STRATEGY_DISABLED, "disabled");
	ASSERT_OK(bpf_map__set_autocreate(skel->maps.m_manual, true),
		  "autocreate_true");
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_manual),
		  BPF_MAP_CREATE_STRATEGY_AUTO, "auto_again");

	/* Invalid create strategies */
	ASSERT_EQ(bpf_map__set_create_strategy(skel->maps.m_manual, 3), -EINVAL,
		  "invalid_strategy");
	ASSERT_EQ(bpf_map__set_create_strategy(skel->maps.bss,
					       BPF_MAP_CREATE_STRATEGY_MANUAL),
		  -EINVAL, "internal_map_manual");

	SET_MAP_STRATEGY(skel, m_unref, MANUAL);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	/* The create strategy can't change once the object is loaded */
	ASSERT_EQ(bpf_map__set_create_strategy(skel->maps.m_manual,
					       BPF_MAP_CREATE_STRATEGY_DISABLED),
		  -EBUSY, "set_after_load");
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_manual),
		  BPF_MAP_CREATE_STRATEGY_AUTO, "strategy_unchanged");

	/* An uncreated MANUAL map takes new attributes until it is created */
	ASSERT_OK(bpf_map__set_max_entries(skel->maps.m_unref, 4),
		  "set_max_entries_after_load");
	/* but its value layout is fixed once the object is prepared */
	ASSERT_EQ(bpf_map__set_value_size(skel->maps.m_unref, 16), -EBUSY,
		  "set_value_size_after_load");

	if (!ASSERT_OK(bpf_map__create(skel->maps.m_unref), "create_m_unref"))
		goto out;
	if (!ASSERT_OK(bpf_map_get_info_by_fd(bpf_map__fd(skel->maps.m_unref),
					      &info, &len), "m_unref_info"))
		goto out;
	ASSERT_EQ(info.max_entries, 4, "m_unref_max_entries");
	ASSERT_EQ(info.value_size, sizeof(__u64), "m_unref_value_size");

	/* Once created, the map can't change anymore */
	ASSERT_EQ(bpf_map__set_max_entries(skel->maps.m_unref, 8), -EBUSY,
		  "set_max_entries_after_create");
out:
	test_map_create_strategy__destroy(skel);
}

/* A disabled AUTO program does not promote the MANUAL map it references */
static void test_auto_prog_disabled(void)
{
	struct test_map_create_strategy *skel;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	/* Only manual_prog, a manual program, references m_shared now */
	SET_PROG_STRATEGY(skel, manual_prog, MANUAL);
	SET_PROG_STRATEGY(skel, auto_prog, DISABLED);
	SET_MAP_STRATEGY(skel, m_shared, MANUAL);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	/* A disabled program doesn't promote the maps it references */
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_shared),
		  BPF_MAP_CREATE_STRATEGY_MANUAL, "m_shared_stays_manual");
	ASSERT_FALSE(bpf_map__created(skel->maps.m_shared), "m_shared_not_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_auto), "m_auto_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_manual), "m_manual_created");

	/* m_shared is the only map of manual_prog that isn't created yet */
	ASSERT_OK(bpf_program__load(skel->progs.manual_prog), "load_manual_prog");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_shared), "m_shared_created");
out:
	test_map_create_strategy__destroy(skel);
}

/* A MANUAL slot target of an AUTO map-in-map is promoted and created at load */
static void test_map_in_map_slots(void)
{
	struct test_map_create_strategy *skel;
	struct bpf_map_info info = {};
	__u32 key = 0, id = 0, len = sizeof(info);
	int err;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	/* The outer map is created at load, and so are its slot targets */
	ASSERT_EQ(bpf_map__set_create_strategy(skel->maps.m_outer,
					       BPF_MAP_CREATE_STRATEGY_MANUAL),
		  -EINVAL, "static_slot_outer_manual");
	SET_MAP_STRATEGY(skel, m_inner, MANUAL);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_inner),
		  BPF_MAP_CREATE_STRATEGY_AUTO, "m_inner_promoted");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_inner), "m_inner_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_outer), "m_outer_created");

	err = bpf_map__lookup_elem(skel->maps.m_outer, &key, sizeof(key),
				   &id, sizeof(id), 0);
	if (!ASSERT_OK(err, "lookup_slot"))
		goto out;
	err = bpf_map_get_info_by_fd(bpf_map__fd(skel->maps.m_inner), &info, &len);
	if (!ASSERT_OK(err, "get_m_inner_info"))
		goto out;
	ASSERT_EQ(id, info.id, "slot_holds_m_inner");
out:
	test_map_create_strategy__destroy(skel);
}

#define PIN_DIR "/sys/fs/bpf/map_create_strategy"

/* bpf_object__pin_maps() creates the MANUAL maps it pins and skips DISABLED ones */
static void test_pin(void)
{
	struct test_map_create_strategy *skel;
	struct bpf_map *map;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, manual_prog, MANUAL);
	SET_MAP_STRATEGY(skel, m_manual, MANUAL);
	SET_MAP_STRATEGY(skel, m_unref, DISABLED);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	/* An uncreated map can't be pinned on its own */
	ASSERT_FALSE(bpf_map__created(skel->maps.m_manual), "m_manual_not_created");
	ASSERT_EQ(bpf_map__pin(skel->maps.m_manual, PIN_DIR "/m_manual"), -EINVAL,
		  "pin_uncreated_map");

	/* Pinning all the maps creates the MANUAL ones, and skips DISABLED */
	if (!ASSERT_OK(bpf_object__pin_maps(skel->obj, PIN_DIR), "pin_maps"))
		goto out;
	ASSERT_TRUE(bpf_map__created(skel->maps.m_manual), "m_manual_created");
	ASSERT_TRUE(bpf_map__is_pinned(skel->maps.m_manual), "m_manual_pinned");
	ASSERT_TRUE(bpf_map__is_pinned(skel->maps.m_auto), "m_auto_pinned");
	ASSERT_FALSE(bpf_map__created(skel->maps.m_unref), "m_unref_not_created");
	ASSERT_FALSE(bpf_map__is_pinned(skel->maps.m_unref), "m_unref_not_pinned");
out:
	bpf_object__for_each_map(map, skel->obj) {
		if (bpf_map__is_pinned(map))
			bpf_map__unpin(map, NULL);
	}
	rmdir(PIN_DIR);
	test_map_create_strategy__destroy(skel);
}

static void test_gen_loader(void)
{
	LIBBPF_OPTS(gen_loader_opts, opts);
	struct test_map_create_strategy *skel;

	/* Without a MANUAL map a gen_loader loads the object */
	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;
	if (ASSERT_OK(bpf_object__gen_loader(skel->obj, &opts), "gen_loader"))
		ASSERT_OK(bpf_object__load(skel->obj), "load_without_manual_map");
	test_map_create_strategy__destroy(skel);

	/* With one it can't, as it doesn't create maps on demand */
	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;
	if (!ASSERT_OK(bpf_object__gen_loader(skel->obj, &opts), "gen_loader"))
		goto out;
	SET_MAP_STRATEGY(skel, m_manual, MANUAL);
	ASSERT_EQ(bpf_object__load(skel->obj), -EOPNOTSUPP,
		  "load_with_manual_map");
out:
	test_map_create_strategy__destroy(skel);
}

static void test_set_type(void)
{
	struct test_map_create_strategy *skel;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	/* A MANUAL map can't become a map type that must be created at load */
	SET_MAP_STRATEGY(skel, m_manual, MANUAL);
	ASSERT_EQ(bpf_map__set_type(skel->maps.m_manual, BPF_MAP_TYPE_ARENA),
		  -EINVAL, "manual_to_arena");
	ASSERT_EQ(bpf_map__set_type(skel->maps.m_manual, BPF_MAP_TYPE_STRUCT_OPS),
		  -EINVAL, "manual_to_struct_ops");
	ASSERT_OK(bpf_map__set_type(skel->maps.m_manual, BPF_MAP_TYPE_HASH),
		  "manual_to_hash");

	test_map_create_strategy__destroy(skel);
}

static void test_struct_ops(void)
{
	struct struct_ops_autocreate *skel;

	skel = struct_ops_autocreate__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	ASSERT_EQ(bpf_map__set_create_strategy(skel->maps.testmod_1,
					       BPF_MAP_CREATE_STRATEGY_MANUAL),
		  -EINVAL, "struct_ops_map_manual");
	/* The "?" section makes this map DISABLED, not MANUAL */
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.optional_map),
		  BPF_MAP_CREATE_STRATEGY_DISABLED, "optional_map_disabled");

	struct_ops_autocreate__destroy(skel);
}

/*
 * A program array with a static slot can't be MANUAL, is created at load, and
 * its slot holds tail_prog
 */
static void test_prog_array(void)
{
	struct test_map_create_strategy_progs *skel;
	struct bpf_prog_info info = {};
	__u32 key = 0, id = 0, len = sizeof(info);

	skel = test_map_create_strategy_progs__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;
	ASSERT_EQ(bpf_map__set_create_strategy(skel->maps.m_progs,
					       BPF_MAP_CREATE_STRATEGY_MANUAL),
		  -EINVAL, "static_slots_manual");

	if (!ASSERT_OK(test_map_create_strategy_progs__load(skel), "skel_load"))
		goto out;
	ASSERT_TRUE(bpf_map__created(skel->maps.m_progs), "m_progs_created");
	if (!ASSERT_OK(bpf_map__lookup_elem(skel->maps.m_progs, &key, sizeof(key),
					    &id, sizeof(id), 0), "lookup_slot"))
		goto out;
	if (!ASSERT_OK(bpf_prog_get_info_by_fd(bpf_program__fd(skel->progs.tail_prog),
					       &info, &len), "get_tail_prog_info"))
		goto out;
	ASSERT_EQ(id, info.id, "slot_holds_tail_prog");
out:
	test_map_create_strategy_progs__destroy(skel);
}

/* A map only a subprogram references follows the program that calls it */
static void test_subprog(void)
{
	struct test_map_create_strategy *skel;

	/* The program is AUTO, so the map is promoted to AUTO and created at load */
	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, subprog_tester_prog, AUTO);
	SET_MAP_STRATEGY(skel, m_subprog, MANUAL);

	if (ASSERT_OK(test_map_create_strategy__load(skel), "skel_load_auto")) {
		ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_subprog),
			  BPF_MAP_CREATE_STRATEGY_AUTO, "m_subprog_promoted");
		ASSERT_TRUE(bpf_map__created(skel->maps.m_subprog), "m_subprog_created");
	}
	test_map_create_strategy__destroy(skel);

	/* The program is MANUAL, so the map is created when the program is loaded */
	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, subprog_tester_prog, MANUAL);
	SET_MAP_STRATEGY(skel, m_subprog, MANUAL);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load_manual"))
		goto out;

	ASSERT_FALSE(bpf_map__created(skel->maps.m_subprog), "m_subprog_not_created");
	ASSERT_OK(bpf_program__load(skel->progs.subprog_tester_prog),
		  "load_subprog_tester_prog");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_subprog), "m_subprog_created_on_load");
out:
	test_map_create_strategy__destroy(skel);
}

/* The programs that share a map decide together whether it is created at load */
static void test_shared_disabled(void)
{
	struct test_map_create_strategy *skel;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, mix_auto_prog, AUTO);
	SET_PROG_STRATEGY(skel, mix_manual_prog, MANUAL);
	SET_PROG_STRATEGY(skel, mix_dis_prog, DISABLED);
	SET_MAP_STRATEGY(skel, m_auto_dis, MANUAL);
	SET_MAP_STRATEGY(skel, m_manual_dis, MANUAL);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	/*
	 * An AUTO program promotes the MANUAL map it references to AUTO, the
	 * disabled one does not matter
	 */
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_auto_dis),
		  BPF_MAP_CREATE_STRATEGY_AUTO, "m_auto_dis_promoted");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_auto_dis), "m_auto_dis_created");

	/* A disabled program doesn't promote a map a manual program shares */
	ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_manual_dis),
		  BPF_MAP_CREATE_STRATEGY_MANUAL, "m_manual_dis_stays_manual");
	ASSERT_FALSE(bpf_map__created(skel->maps.m_manual_dis),
		     "m_manual_dis_not_created");

	/* m_manual_dis is the only map of mix_manual_prog */
	ASSERT_OK(bpf_program__load(skel->progs.mix_manual_prog), "load_mix_manual_prog");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_manual_dis), "m_manual_dis_created");
out:
	test_map_create_strategy__destroy(skel);
}

/* The references to a DISABLED map are poisoned */
static void test_poison(void)
{
	struct test_map_create_strategy *skel;

	/* Dead code: the program loads, the map is never created */
	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, dead_prog, AUTO);
	SET_MAP_STRATEGY(skel, m_dead, DISABLED);
	SET_MAP_STRATEGY(skel, m_live, MANUAL);

	if (ASSERT_OK(test_map_create_strategy__load(skel), "load_dead_code")) {
		ASSERT_FALSE(bpf_map__created(skel->maps.m_dead), "m_dead_not_created");
		/* A reference in dead code still makes an AUTO program create the map */
		ASSERT_EQ(bpf_map__create_strategy(skel->maps.m_live),
			  BPF_MAP_CREATE_STRATEGY_AUTO, "m_live_promoted");
		ASSERT_TRUE(bpf_map__created(skel->maps.m_live), "m_live_created");
		ASSERT_GE(bpf_map__fd(skel->maps.m_live), 0, "m_live_fd");
	}
	test_map_create_strategy__destroy(skel);

	/* Reachable code: the verifier rejects the program */
	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, mix_auto_prog, AUTO);
	SET_MAP_STRATEGY(skel, m_auto_dis, DISABLED);

	ASSERT_ERR(test_map_create_strategy__load(skel), "load_reachable_ref");
	test_map_create_strategy__destroy(skel);
}

/* Maps created for a program that fails to load stay created */
static void test_load_fail(void)
{
	struct test_map_create_strategy *skel;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	/* A reference to a DISABLED map is rejected by the verifier */
	SET_PROG_STRATEGY(skel, mix_dis_prog, MANUAL);
	SET_MAP_STRATEGY(skel, m_auto_dis, MANUAL);
	SET_MAP_STRATEGY(skel, m_manual_dis, DISABLED);

	if (!ASSERT_OK(test_map_create_strategy__load(skel), "skel_load"))
		goto out;

	ASSERT_FALSE(bpf_map__created(skel->maps.m_auto_dis), "m_auto_dis_not_created");
	ASSERT_ERR(bpf_program__load(skel->progs.mix_dis_prog), "load_fails");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_auto_dis), "m_auto_dis_stays_created");
out:
	test_map_create_strategy__destroy(skel);
}

/* bpf_program__clone() creates the maps of a program that isn't loaded */
static void test_clone(void)
{
	struct test_map_create_strategy *skel;
	int fd;

	skel = test_map_create_strategy__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	SET_PROG_STRATEGY(skel, manual_prog, MANUAL);
	SET_PROG_STRATEGY(skel, auto_prog, DISABLED);
	SET_MAP_STRATEGY(skel, m_shared, MANUAL);
	SET_MAP_STRATEGY(skel, m_manual, MANUAL);

	if (!ASSERT_OK(bpf_object__prepare(skel->obj), "prepare"))
		goto out;

	ASSERT_FALSE(bpf_map__created(skel->maps.m_manual), "m_manual_not_created");
	fd = bpf_program__clone(skel->progs.manual_prog, NULL);
	if (!ASSERT_GE(fd, 0, "clone"))
		goto out;
	close(fd);

	ASSERT_TRUE(bpf_map__created(skel->maps.m_shared), "m_shared_created");
	ASSERT_TRUE(bpf_map__created(skel->maps.m_manual), "m_manual_created");

	/* The program can still be loaded, now that its maps exist */
	ASSERT_OK(bpf_program__load(skel->progs.manual_prog), "load_after_clone");
out:
	test_map_create_strategy__destroy(skel);
}

void test_map_create_strategy(void)
{
	if (test__start_subtest("default_is_auto"))
		test_default_is_auto();
	if (test__start_subtest("manual_on_load"))
		test_manual_on_load();
	if (test__start_subtest("shared"))
		test_shared();
	if (test__start_subtest("disabled"))
		test_disabled();
	if (test__start_subtest("explicit_create"))
		test_explicit_create();
	if (test__start_subtest("setters"))
		test_setters();
	if (test__start_subtest("auto_prog_disabled"))
		test_auto_prog_disabled();
	if (test__start_subtest("map_in_map_slots"))
		test_map_in_map_slots();
	if (test__start_subtest("pin"))
		test_pin();
	if (test__start_subtest("gen_loader"))
		test_gen_loader();
	if (test__start_subtest("set_type"))
		test_set_type();
	if (test__start_subtest("struct_ops"))
		test_struct_ops();
	if (test__start_subtest("prog_array"))
		test_prog_array();
	if (test__start_subtest("subprog"))
		test_subprog();
	if (test__start_subtest("shared_disabled"))
		test_shared_disabled();
	if (test__start_subtest("poison"))
		test_poison();
	if (test__start_subtest("load_fail"))
		test_load_fail();
	if (test__start_subtest("clone"))
		test_clone();
}
