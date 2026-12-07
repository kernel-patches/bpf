// SPDX-License-Identifier: GPL-2.0
/* Ops that the verifier has to refuse. The test creates one map at a time. */
#if defined(__BPF_FEATURE_ADDR_SPACE_CAST) && \
	defined(__BPF_FEATURE_LOAD_ACQ_STORE_REL)
#include "bpf_nic/progs/driver.h"

SEC("struct_ops.s")
int BPF_PROG(xmit_sleeps, struct bpf_nic *nic, struct bpf_nic_tx *tx)
{
	return 0;
}

SEC("?.struct_ops.link")
struct bpf_nic_ops sleepable_xmit = { .xmit = (void *)xmit_sleeps };

SEC("struct_ops")
int BPF_PROG(poll_reads, struct bpf_nic *nic, struct bpf_nic_poll *poll)
{
	return bpf_nic_read32(nic, 0);
}

SEC("?.struct_ops.link")
struct bpf_nic_ops read_in_poll = { .poll = (void *)poll_reads };

SEC("struct_ops")
int BPF_PROG(poll_stores, struct bpf_nic *nic, struct bpf_nic_poll *poll)
{
	poll->budget = 1000;
	return 0;
}

SEC("?.struct_ops.link")
struct bpf_nic_ops store_to_budget = { .poll = (void *)poll_stores };

SEC("struct_ops")
int BPF_PROG(poll_stack, struct bpf_nic *nic, struct bpf_nic_poll *poll)
{
	u8 frame[ETH_ZLEN] = {};

	bpf_nic_rx(poll, (void __arena *)(long)frame, sizeof(frame), 0, 0);
	return 0;
}

SEC("?.struct_ops.link")
struct bpf_nic_ops rx_from_stack = { .poll = (void *)poll_stack };
#endif
