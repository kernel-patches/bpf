// SPDX-License-Identifier: GPL-2.0-only
#include <test_progs.h>
#include "bpftool_helpers.h"

#define LOOPBACK 1

enum { A, B, C, P, NR_PROGS };

static void check_attach(enum bpf_attach_type type, int prog_fd, char *cmd,
			 const char *error, const __u32 *expected, __u32 nr)
{
	__u32 ids[NR_PROGS], count = ARRAY_SIZE(ids);
	int err, ret, i;

	if (error) {
		char output[256] = {};

		ret = get_bpftool_command_output(cmd, output, sizeof(output));
		ASSERT_NEQ(ret, 0, cmd);
		ASSERT_HAS_SUBSTR(output, "\"error\"", cmd);
		ASSERT_HAS_SUBSTR(output, error, cmd);
	} else {
		ret = run_bpftool_command(cmd);
		ASSERT_OK(ret, cmd);
	}

	err = bpf_prog_query(LOOPBACK, type, 0, NULL, ids, &count);
	if (ASSERT_OK(err, "prog_query") && ASSERT_EQ(count, nr, cmd)) {
		for (i = 0; i < count; i++)
			ASSERT_EQ(ids[i], expected[i], cmd);
	}

	/* Also clean up if an invalid command unexpectedly succeeded. */
	if (!ret) {
		err = bpf_prog_detach2(prog_fd, LOOPBACK, type);
		ASSERT_OK(err, "detach_p");
	}
}

static void test_tcx_attach(enum bpf_attach_type type, const char *name,
			    const int *fd, const __u32 *id)
{
	const __u32 before[] = { id[A], id[B], id[P], id[C] };
	const __u32 after[] = { id[A], id[P], id[B], id[C] };
	char attach[96], cmd[MAX_BPFTOOL_CMD_LEN];
	int link_fd, err;

	err = bpf_prog_attach(fd[A], LOOPBACK, type, 0);
	if (!ASSERT_OK(err, "attach_a"))
		return;
	err = bpf_prog_attach(fd[B], LOOPBACK, type, 0);
	if (!ASSERT_OK(err, "attach_b"))
		goto detach_a;

	snprintf(attach, sizeof(attach), "net attach %s id %u dev lo",
		 name, id[P]);

	/* C is loaded but not yet on the chain. */
	if (type == BPF_TCX_INGRESS) {
		snprintf(cmd, sizeof(cmd), "-j %s before id %u", attach, id[C]);
		check_attach(type, fd[P], cmd, "attach failed", id, 2);
	}

	/* Refer to C by program ID even though it is attached by link. */
	link_fd = bpf_link_create(fd[C], LOOPBACK, type, NULL);
	if (!ASSERT_OK_FD(link_fd, "link_c"))
		goto detach_b;

	snprintf(cmd, sizeof(cmd), "%s before id %u", attach, id[C]);
	check_attach(type, fd[P], cmd, NULL, before, ARRAY_SIZE(before));
	snprintf(cmd, sizeof(cmd), "%s after id %u", attach, id[A]);
	check_attach(type, fd[P], cmd, NULL, after, ARRAY_SIZE(after));

	/* Both directions use the same parser. */
	if (type == BPF_TCX_INGRESS) {
		snprintf(cmd, sizeof(cmd),
			 "-j net attach %s id %u '' lo prepend", name, id[P]);
		check_attach(type, fd[P], cmd, "expected 'dev'", id, 3);

		snprintf(cmd, sizeof(cmd), "-j %s before id 0", attach);
		check_attach(type, fd[P], cmd, "invalid program ID", id, 3);

		/* Truncating the ID to 32 bits would select A. */
		snprintf(cmd, sizeof(cmd), "-j %s after id %llu", attach,
			 (1ULL << 32) + id[A]);
		check_attach(type, fd[P], cmd, "invalid program ID", id, 3);

		snprintf(cmd, sizeof(cmd), "-j %s prepend before id %u",
			 attach, id[C]);
		check_attach(type, fd[P], cmd, "unexpected argument", id, 3);

		snprintf(cmd, sizeof(cmd), "-j %s before id %u prepend",
			 attach, id[C]);
		check_attach(type, fd[P], cmd, "unexpected argument", id, 3);
	}

	close(link_fd);
detach_b:
	ASSERT_OK(bpf_prog_detach2(fd[B], LOOPBACK, type), "detach_b");
detach_a:
	ASSERT_OK(bpf_prog_detach2(fd[A], LOOPBACK, type), "detach_a");
}

void test_ns_bpftool_tcx(void)
{
	const struct bpf_insn insns[] = {
		BPF_MOV64_IMM(BPF_REG_0, TCX_NEXT),
		BPF_EXIT_INSN(),
	};
	int fd[NR_PROGS], i;
	__u32 id[NR_PROGS];

	for (i = 0; i < NR_PROGS; i++) {
		fd[i] = bpf_prog_load(BPF_PROG_TYPE_SCHED_CLS, NULL, "GPL",
				      insns, ARRAY_SIZE(insns), NULL);
		if (!ASSERT_OK_FD(fd[i], "prog_load"))
			goto out;
		id[i] = id_from_prog_fd(fd[i]);
	}

	if (test__start_subtest("ingress"))
		test_tcx_attach(BPF_TCX_INGRESS, "tcx_ingress", fd, id);
	if (test__start_subtest("egress"))
		test_tcx_attach(BPF_TCX_EGRESS, "tcx_egress", fd, id);
out:
	while (i--)
		close(fd[i]);
}
