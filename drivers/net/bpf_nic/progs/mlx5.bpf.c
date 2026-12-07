// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/*
 * BPF driver for Ethernet on ConnectX-6 Dx, 7 and 8 and on BlueField-3, as a PF
 * or a VF:
 *
 *   control path:  ops that sleep ---> commands ---> firmware of the card
 *   data path:     xmit(), poll() <--> rings in the arena <--> card
 *
 * Derived from drivers/net/ethernet/mellanox/mlx5/core,
 * Copyright (c) 2013-2021, Mellanox Technologies. All rights reserved.
 * Copyright (c) 2021, NVIDIA CORPORATION & AFFILIATES.
 */
#include "mlx5.h"

static struct mlx5_dev __arena *mdev;

static u32 mlx5_read(struct bpf_nic *nic, u32 reg)
{
	return be32_to_cpu(bpf_nic_read32(nic, reg));
}

static void mlx5_write(struct bpf_nic *nic, u32 reg, u32 val)
{
	bpf_nic_write32(nic, reg, cpu_to_be32(val));
}

static u32 mlx5_uar(u32 reg)
{
	return mdev->uar.id * MLX5_ADAPTER_PAGE_SIZE + reg;
}

/* Health */

static u32 mlx5_get_nic_state(struct bpf_nic *nic)
{
	u32 val = mlx5_read(nic, MLX5_ISEG_CMDQ_ADDR_L_SZ);

	return FIELD_GET(MLX5_NIC_IFC, val);
}

static bool mlx5_wants_reset(struct bpf_nic *nic)
{
	return (mlx5_read(nic, MLX5_ISEG_HEALTH_RFR) & MLX5_RFR) &&
	       (mlx5_read(nic, MLX5_ISEG_HEALTH_SYND) & MLX5_SYND);
}

static bool mlx5_has_fatal_error(struct bpf_nic *nic)
{
	u32 state = mlx5_get_nic_state(nic);

	if (mlx5_read(nic, MLX5_ISEG_HEALTH_FW_VER) == ~0U)
		return true;
	if (state == MLX5_INITIAL_SEG_NIC_INTERFACE_DISABLED && mdev->enabled)
		return true;
	if (state == MLX5_INITIAL_SEG_NIC_INTERFACE_SW_RESET)
		return true;
	return mlx5_wants_reset(nic);
}

/*
 * The firmware changes a counter while it is alive. Returns the milliseconds
 * since the driver saw it change.
 */
static u64 mlx5_poll_heartbeat(struct bpf_nic *nic)
{
	u32 count = mlx5_read(nic, MLX5_ISEG_HEALTH_COUNTER);
	u64 now = bpf_ktime_get_ns();

	if (count != mdev->health_counter || !mdev->last_heartbeat)
		mdev->last_heartbeat = now;
	mdev->health_counter = count;
	return (now - mdev->last_heartbeat) / NSEC_PER_MSEC;
}

/*
 * Commands. The driver posts an entry of the command queue, and the firmware
 * clears the owner bit when it is done:
 *
 *   struct mlx5_cmd_layout
 *   +--------------------+
 *   | in_ptr  -----------|--> 512 bytes of input --> 512 bytes --> ...
 *   | 16 bytes of input  |
 *   | 16 bytes of output |
 *   | out_ptr -----------|--> 512 bytes of output --> 512 bytes --> ...
 *   | owner bit          |
 *   +--------------------+    mailbox: a list of struct mlx5_cmd_prot_block
 *
 * One op that can sleep runs at a time, so commands need no lock.
 */

static u32 mlx5_calc_cmd_blocks(u32 len)
{
	len -= MLX5_CMD_INLINE_SIZE;
	return DIV_ROUND_UP(len, MLX5_CMD_DATA_BLOCK_SIZE);
}

/* Returns the address of an empty mailbox for a message of @len bytes */
static u64 mlx5_cmd_mailbox(struct mlx5_cmd_prot_block __arena *blocks, u32 len)
{
	u32 nr = mlx5_calc_cmd_blocks(len);

	arena_memset(blocks, 0, nr * sizeof(*blocks));
	for (u32 i = 0; i < nr; i++) {
		u64 next = i + 1 < nr ? dma_addr(&blocks[i + 1]) : 0;

		blocks[i].next = cpu_to_be64(next);
		blocks[i].block_num = cpu_to_be32(i);
		blocks[i].token = mdev->token;
	}
	return nr ? dma_addr(blocks) : 0;
}

static u8 mlx5_xor8(const void __arena *buf, u32 len)
{
	const u8 __arena *bytes = buf;
	u8 sum = 0;

	for (u32 i = 0; i < len; i++)
		sum ^= bytes[i];
	return sum;
}

__weak __noinline void mlx5_cmd_post(struct bpf_nic *nic __arg_trusted,
				     struct mlx5_cmd __arena *cmd, u32 outlen)
{
	struct mlx5_cmd_layout __arena *lay = cmd->lay;
	u32 left = cmd->inlen - MLX5_CMD_INLINE_SIZE;

	mdev->token = mdev->token % 255 + 1;	/* never 0 */

	arena_memset(lay, 0, sizeof(*lay));
	lay->type = MLX5_CMD_QUEUE_ENTRY_TYPE_PCIE_CMD_IF_TRANSPORT;
	lay->inlen = cpu_to_be32(cmd->inlen);
	lay->in_ptr = cpu_to_be64(mlx5_cmd_mailbox(cmd->in_blocks, cmd->inlen));
	lay->outlen = cpu_to_be32(outlen);
	lay->out_ptr = cpu_to_be64(mlx5_cmd_mailbox(cmd->out_blocks, outlen));
	lay->token = mdev->token;

	arena_memcpy(lay->in, cmd->in.first, MLX5_CMD_INLINE_SIZE);
	for (u32 i = 0; left; i++) {
		u32 len = min(left, MLX5_CMD_DATA_BLOCK_SIZE);

		arena_memcpy(cmd->in_blocks[i].data, cmd->in.rest[i], len);
		left -= len;
	}

	lay->status_own = CMD_OWNER_HW;
	lay->sig = ~mlx5_xor8(lay, sizeof(*lay));
	mlx5_write(nic, MLX5_ISEG_CMD_DBELL, BIT(cmd->index));
}

__weak __noinline int mlx5_cmd_reply(struct mlx5_cmd __arena *cmd, u32 outlen)
{
	u32 nr = mlx5_calc_cmd_blocks(outlen);
	u8 delivery, status;

	bpf_nic_dma_rmb();	/* read the output after the owner */
	arena_memcpy(cmd->out.first, cmd->lay->out, MLX5_CMD_INLINE_SIZE);
	for (u32 i = 0; i < nr; i++)
		arena_memcpy(cmd->out.rest[i], cmd->out_blocks[i].data,
			     MLX5_CMD_DATA_BLOCK_SIZE);

	delivery = cmd->lay->status_own >> 1;
	status = MLX5_GET(cmd_out, &cmd->out, status);
	if (!delivery && !status)
		return 0;

	if (mdev->cmd_failures++ < MLX5_CMD_MAX_WARNINGS)
		bpf_printk("mlx5: opcode %x delivery %x status %x syndrome %x",
			   MLX5_GET(cmd_in, &cmd->in, opcode), delivery, status,
			   MLX5_GET(cmd_out, &cmd->out, syndrome));
	return -EIO;
}

static void mlx5_poll_events(struct bpf_nic *nic);

/*
 * The firmware can need pages to complete a command. It asks for them with an
 * event:
 *
 *   mlx5_cmd_run(cmd, poll_events = true)
 *     mlx5_poll_events()
 *       mlx5_cmd_run(pages_cmd, poll_events = false)
 *
 * This is inlined, or the verifier would see a recursion.
 */
static __always_inline int mlx5_cmd_run(struct bpf_nic *nic,
					struct mlx5_cmd __arena *cmd,
					u32 outlen, bool poll_events)
{
	u32 step = 10;

	if (mdev->lost)
		return -ETIME;

	mlx5_cmd_post(nic, cmd, outlen);
	for (u32 us = 0; us < MLX5_CMD_MS * USEC_PER_MSEC; us += step) {
		step = min(2 * step, MLX5_CMD_POLL_US);
		if (bpf_nic_sleep(nic, step))
			break;
		if (!(READ_ONCE(cmd->lay->status_own) & CMD_OWNER_HW))
			return mlx5_cmd_reply(cmd, outlen);

		if (poll_events)
			mlx5_poll_events(nic);
		if (mdev->lost)
			break;
		if (step < MLX5_CMD_POLL_US)
			continue;

		/* The command is slow. Do not wait for dead firmware. */
		if (mlx5_has_fatal_error(nic))
			break;
		if ((us / step + 1) % MLX5_POLLS_PER_HEARTBEAT == 0 &&
		    mlx5_poll_heartbeat(nic) >= MLX5_HEARTBEAT_MS)
			break;
	}

	/* The card still owns the entry. Only a reset gets it back. */
	mdev->lost = true;
	return -ETIME;
}

/* Add zeroed bytes to the input of the command, for the caller to fill in */
static void __arena *mlx5_cmd_put(u32 len)
{
	void __arena *tail = (void __arena *)&mdev->cmd.in + mdev->cmd.inlen;

	arena_memset(tail, 0, len);
	mdev->cmd.inlen += len;
	return tail;
}

/* Start a new command. Returns its input. */
static void __arena *mlx5_cmd_init(u16 opcode, u32 len)
{
	void __arena *in;

	mdev->cmd.inlen = 0;
	in = mlx5_cmd_put(len);
	MLX5_SET(cmd_in, in, opcode, opcode);
	return in;
}

/* Run the command. The next one overwrites its output in mdev->cmd.out. */
__weak __noinline int mlx5_cmd_query(struct bpf_nic *nic __arg_trusted,
				     u32 outlen)
{
	return mlx5_cmd_run(nic, &mdev->cmd, outlen, true);
}

/* Run a command whose output needs no mailbox */
static int mlx5_cmd_exec(struct bpf_nic *nic)
{
	return mlx5_cmd_query(nic, MLX5_CMD_INLINE_SIZE);
}

/* Start an ACCESS_REG command. Returns the register, to be filled in. */
static void __arena *mlx5_reg_init(u16 id, u32 size, bool write)
{
	void __arena *in;

	in = mlx5_cmd_init(MLX5_CMD_OP_ACCESS_REG,
			   MLX5_ST_SZ_BYTES(access_register_in));
	MLX5_SET(access_register_in, in, op_mod, !write);
	MLX5_SET(access_register_in, in, register_id, id);
	return mlx5_cmd_put(size);
}

static int mlx5_reg_exec(struct bpf_nic *nic)
{
	return mlx5_cmd_query(nic, mdev->cmd.inlen);
}

/*
 * Objects that the firmware creates, such as rings and tables. A new object can
 * use older ones. So they are on a stack, and the newest is destroyed first.
 */

/* Run a command that creates @obj */
__weak __noinline int mlx5_create_obj(struct bpf_nic *nic __arg_trusted,
				      struct mlx5_obj __arena *obj,
				      u16 destroy_opcode)
{
	int err;

	err = mlx5_cmd_exec(nic);
	if (err)
		return err;

	/* The ID is in the same place for all kinds of objects */
	obj->id = MLX5_GET(alloc_pd_out, &mdev->cmd.out, pd);
	obj->destroy_opcode = destroy_opcode;
	obj->exists = true;
	obj->prev = mdev->last_obj;
	mdev->last_obj = obj;
	return 0;
}

/* Create an object that has no parameters */
static int mlx5_alloc_obj(struct bpf_nic *nic, struct mlx5_obj __arena *obj,
			  u16 opcode, u16 destroy_opcode)
{
	mlx5_cmd_init(opcode, MLX5_CMD_INLINE_SIZE);
	return mlx5_create_obj(nic, obj, destroy_opcode);
}

static int mlx5_destroy_obj(struct bpf_nic *nic, struct mlx5_obj __arena *obj)
{
	u16 op = obj->destroy_opcode;
	void __arena *in;

	/* Commands poll EQs. This one must not poll the EQ that it destroys. */
	obj->exists = false;

	in = mlx5_cmd_init(op, MLX5_ST_SZ_BYTES(dealloc_pd_in));
	MLX5_SET(dealloc_pd_in, in, pd, obj->id);
	return mlx5_cmd_exec(nic);
}

/* Destroy all objects that were created after @keep */
static int mlx5_destroy_objs(struct bpf_nic *nic, struct mlx5_obj __arena *keep)
{
	int err;

	while (mdev->last_obj != keep) {
		struct mlx5_obj __arena *obj = mdev->last_obj;

		mdev->last_obj = obj->prev;
		err = mlx5_destroy_obj(nic, obj);
		if (err)
			return err;
	}
	return 0;
}

/*
 * Pages. The firmware keeps its state in memory of the host:
 *
 *   arena --reserve--> free_pages[] --give--> firmware
 *                           ^                    |
 *                           +------reclaim-------+
 */

__weak __noinline int mlx5_manage_pages(struct bpf_nic *nic __arg_trusted,
					u16 op_mod, u32 function, u32 npages)
{
	struct mlx5_cmd __arena *cmd = &mdev->pages_cmd;
	u32 outlen = MLX5_ST_SZ_BYTES(manage_pages_out);

	cmd->inlen = MLX5_ST_SZ_BYTES(manage_pages_in);
	if (op_mod == MLX5_PAGES_TAKE)
		outlen += npages * sizeof(__be64);
	else
		cmd->inlen += npages * sizeof(__be64);

	MLX5_SET(manage_pages_in, &cmd->in, opcode, MLX5_CMD_OP_MANAGE_PAGES);
	MLX5_SET(manage_pages_in, &cmd->in, op_mod, op_mod);
	MLX5_SET(manage_pages_in, &cmd->in, function_id, function);
	MLX5_SET(manage_pages_in, &cmd->in, embedded_cpu_function,
		 !!(function & EC_FUNCTION_MASK));
	MLX5_SET(manage_pages_in, &cmd->in, input_num_entries, npages);
	return mlx5_cmd_run(nic, cmd, outlen, false);
}

/* Make sure that free_pages[] has at least @npages */
static int mlx5_reserve_pages(struct bpf_nic *nic, u32 npages)
{
	u8 __arena *mem;

	if (npages > MLX5_MAX_FW_PAGES - mdev->fw_pages)
		return -ENOMEM;

	while (mdev->num_free_pages < npages) {
		mem = dma_alloc(nic, MLX5_FW_CHUNK);
		if (!mem)
			return -ENOMEM;
		for (u32 i = 0; i < MLX5_FW_CHUNK; i += MLX5_ADAPTER_PAGE_SIZE)
			mdev->free_pages[mdev->num_free_pages++] =
				cpu_to_be64(dma_addr(mem + i));
	}
	return 0;
}

static void mlx5_pop_pages(void __arena *pas, u32 npages)
{
	mdev->num_free_pages -= npages;
	mdev->fw_pages += npages;
	arena_memcpy(pas, &mdev->free_pages[mdev->num_free_pages],
		     npages * sizeof(__be64));
}

static void mlx5_push_pages(void __arena *pas, u32 npages)
{
	arena_memcpy(&mdev->free_pages[mdev->num_free_pages], pas,
		     npages * sizeof(__be64));
	mdev->num_free_pages += npages;
	mdev->fw_pages -= npages;
}

__weak __noinline int mlx5_give_pages(struct bpf_nic *nic __arg_trusted,
				      u32 function, u32 npages)
{
	void __arena *in = &mdev->pages_cmd.in;
	void __arena *pas = MLX5_ADDR_OF(manage_pages_in, in, pas);
	int err;

	err = mlx5_reserve_pages(nic, npages);
	if (err) {
		/* If the request is an event, the firmware needs a reply */
		if (mdev->pages_eq.obj.exists)
			mlx5_manage_pages(nic, MLX5_PAGES_CANT_GIVE, function,
					  0);
		return err;
	}

	while (npages) {
		u32 n = min(npages, MLX5_CMD_MAX_PAGES);

		mlx5_pop_pages(pas, n);
		if (mlx5_manage_pages(nic, MLX5_PAGES_GIVE, function, n)) {
			mlx5_push_pages(pas, n);
			return -EIO;
		}
		npages -= n;
	}
	return 0;
}

/* The firmware can return fewer pages than @npages */
static int mlx5_reclaim_pages(struct bpf_nic *nic, u32 function, u32 npages)
{
	void __arena *out = &mdev->pages_cmd.out;
	void __arena *pas = MLX5_ADDR_OF(manage_pages_out, out, pas);
	u32 n, claimed;
	int err;

	while (npages) {
		n = min(npages, MLX5_CMD_MAX_PAGES);
		err = mlx5_manage_pages(nic, MLX5_PAGES_TAKE, function, n);
		if (err)
			return err;

		claimed = MLX5_GET(manage_pages_out, out, output_num_entries);
		mlx5_push_pages(pas, min(claimed, n));
		if (claimed < n)
			break;
		npages -= n;
	}
	return 0;
}

static int mlx5_satisfy_startup_pages(struct bpf_nic *nic, bool boot)
{
	void __arena *in, *out = &mdev->cmd.out;
	s32 npages;
	int err;

	in = mlx5_cmd_init(MLX5_CMD_OP_QUERY_PAGES,
			   MLX5_ST_SZ_BYTES(query_pages_in));
	MLX5_SET(query_pages_in, in, op_mod,
		 boot ? MLX5_QUERY_PAGES_IN_OP_MOD_BOOT_PAGES :
			MLX5_QUERY_PAGES_IN_OP_MOD_INIT_PAGES);
	err = mlx5_cmd_exec(nic);
	if (err)
		return err;

	mdev->func_id = MLX5_GET(query_pages_out, out, function_id);
	npages = MLX5_GET(query_pages_out, out, num_pages);
	return npages > 0 ? mlx5_give_pages(nic, mdev->func_id, npages) : 0;
}

/* The reset after remove() takes the pages that do not come back in time */
static int mlx5_reclaim_all_pages(struct bpf_nic *nic)
{
	int err;

	for (u32 ms = 0; ms < MLX5_RECLAIM_MS && mdev->fw_pages; ms++) {
		err = mlx5_reclaim_pages(nic, mdev->func_id, mdev->fw_pages);
		if (err)
			return err;
		err = bpf_nic_sleep(nic, USEC_PER_MSEC);
		if (err)
			return err;
	}
	return 0;
}

/* Events. The card writes them into an event queue (EQ). */

/* Take the next event, if there is one */
static struct mlx5_eqe __arena *mlx5_eq_next(struct mlx5_eq __arena *eq)
{
	u32 ci = eq->cons_index;
	struct mlx5_eqe __arena *eqe = &eq->eqes[ci % MLX5_EQ_SIZE];

	/* The owner bit flips with each round */
	if ((READ_ONCE(eqe->owner) ^ (ci >> MLX5_LOG_EQ_SIZE)) & 1)
		return NULL;
	bpf_nic_dma_rmb();	/* read the event after the owner */
	eq->cons_index++;
	return eqe;
}

static __always_inline void
mlx5_eq_update_ci(struct bpf_nic *nic, struct mlx5_eq __arena *eq, bool arm)
{
	u32 reg = mlx5_uar(arm ? MLX5_EQ_DOORBELL_ARM : MLX5_EQ_DOORBELL);
	u32 ci = eq->cons_index & MLX5_CI_MASK;

	mlx5_write(nic, reg, eq->obj.id << MLX5_EQN_SHIFT | ci);
}

static void mlx5_handle_event(struct bpf_nic *nic, struct mlx5_eqe __arena *eqe)
{
	u32 function;
	s32 npages;

	switch (eqe->type) {
	case MLX5_EVENT_TYPE_PAGE_REQUEST:
		function = be32_to_cpu(eqe->function);
		npages = be32_to_cpu(eqe->num_pages);

		/* Ignore errors, since the firmware can drop its request */
		if (npages < 0)
			mlx5_reclaim_pages(nic, function, -(u32)npages);
		else
			mlx5_give_pages(nic, function, npages);
		break;
	}
}

__weak __noinline void mlx5_poll_eq(struct bpf_nic *nic __arg_trusted,
				    struct mlx5_eq __arena *eq, bool arm)
{
	struct mlx5_eqe __arena *eqe;
	u32 i;

	if (!eq->obj.exists)
		return;

	for (i = 0; i < MLX5_EQ_POLLING_BUDGET; i++) {
		eqe = mlx5_eq_next(eq);
		if (!eqe)
			break;
		mlx5_handle_event(nic, eqe);
	}
	if (i || arm)
		mlx5_eq_update_ci(nic, eq, arm);
}

static void mlx5_poll_events(struct bpf_nic *nic)
{
	mlx5_poll_eq(nic, &mdev->pages_eq, false);
}

/* A command that creates a ring ends with the list of its pages */
static void mlx5_cmd_put_pas(void __arena *ring, u32 size)
{
	u32 nr = DIV_ROUND_UP(size, MLX5_ADAPTER_PAGE_SIZE);
	__be64 __arena *pas = mlx5_cmd_put(nr * sizeof(*pas));
	u64 addr = dma_addr(ring);

	for (u32 i = 0; i < nr; i++)
		pas[i] = cpu_to_be64(addr + i * MLX5_ADAPTER_PAGE_SIZE);
}

static int mlx5_alloc_eq(struct bpf_nic *nic, struct mlx5_eq __arena *eq)
{
	eq->eqes = dma_alloc(nic, MLX5_EQ_SIZE * sizeof(*eq->eqes));
	return eq->eqes ? 0 : -ENOMEM;
}

static int mlx5_create_eq(struct bpf_nic *nic, struct mlx5_eq __arena *eq,
			  u32 vector, u64 events)
{
	void __arena *in, *eqc;

	eq->cons_index = 0;
	for (u32 i = 0; i < MLX5_EQ_SIZE; i++)
		eq->eqes[i].owner = MLX5_EQE_OWNER_INIT_VAL;

	in = mlx5_cmd_init(MLX5_CMD_OP_CREATE_EQ,
			   MLX5_ST_SZ_BYTES(create_eq_in));
	MLX5_ARRAY_SET64(create_eq_in, in, event_bitmask, 0, events);
	eqc = MLX5_ADDR_OF(create_eq_in, in, eq_context_entry);
	MLX5_SET(eqc, eqc, log_eq_size, MLX5_LOG_EQ_SIZE);
	MLX5_SET(eqc, eqc, uar_page, mdev->uar.id);
	MLX5_SET(eqc, eqc, intr, vector);
	mlx5_cmd_put_pas(eq->eqes, MLX5_EQ_SIZE * sizeof(*eq->eqes));
	return mlx5_create_obj(nic, &eq->obj, MLX5_CMD_OP_DESTROY_EQ);
}

static int mlx5_start_events(struct bpf_nic *nic)
{
	int err;

	err = mlx5_alloc_eq(nic, &mdev->pages_eq);
	if (err)
		return err;

	/* A UAR is a page of doorbells. One is enough for all rings. */
	err = mlx5_alloc_obj(nic, &mdev->uar, MLX5_CMD_OP_ALLOC_UAR,
			     MLX5_CMD_OP_DEALLOC_UAR);
	if (err)
		return err;

	err = mlx5_create_eq(nic, &mdev->pages_eq, 0,
			     BIT(MLX5_EVENT_TYPE_PAGE_REQUEST));
	if (err)
		return err;
	mlx5_eq_update_ci(nic, &mdev->pages_eq, false);
	return 0;
}

/* Setup and teardown of the function */

/* Another function can have asked for a reset of the whole card */
static int mlx5_wait_sw_reset(struct bpf_nic *nic)
{
	int err;

	if (mlx5_get_nic_state(nic) != MLX5_INITIAL_SEG_NIC_INTERFACE_SW_RESET)
		return 0;

	for (u32 ms = 0; ms < MLX5_SW_RESET_MS; ms += 20) {
		if (!mlx5_has_fatal_error(nic))
			break;
		err = bpf_nic_sleep(nic, 20 * USEC_PER_MSEC);
		if (err)
			return err;
	}
	/* That reset wipes config space. Fail, and the kernel restores it. */
	return -ENETRESET;
}

static int mlx5_wait_fw_init(struct bpf_nic *nic)
{
	u32 val;
	int err;

	for (u32 ms = 2; ms <= MLX5_FW_INIT_MS; ms += 2) {
		val = mlx5_read(nic, MLX5_ISEG_INITIALIZING);
		if (!(val & MLX5_INITIALIZING))
			return 0;
		err = bpf_nic_sleep(nic, 2 * USEC_PER_MSEC);
		if (err)
			return err;
		if (val == ~0U && ms >= MLX5_PCI_GONE_MS)
			break;
	}
	return -EBUSY;
}

/* Wait for a heartbeat. If there is none, let the first command time out. */
static int mlx5_wait_vital(struct bpf_nic *nic)
{
	u32 count, last = 0;
	int err;

	for (u32 ms = 0; ms < MLX5_VITAL_MS; ms += 5) {
		count = mlx5_read(nic, MLX5_ISEG_HEALTH_COUNTER);
		if (count != ~0U && mlx5_wants_reset(nic))
			return -ETIME;
		if (count && count != ~0U) {
			if (last && count != last)
				break;
			last = count;
		}
		err = bpf_nic_sleep(nic, 5 * USEC_PER_MSEC);
		if (err)
			return err;
	}
	return 0;
}

static int mlx5_alloc_cmd(struct bpf_nic *nic, struct mlx5_cmd __arena *cmd,
			  void __arena *cmdq, u32 index, u32 log_stride)
{
	u32 size = MLX5_CMD_BLOCKS * sizeof(struct mlx5_cmd_prot_block);

	cmd->index = index;
	cmd->lay = cmdq + (index << log_stride);
	cmd->in_blocks = dma_alloc(nic, size);
	cmd->out_blocks = dma_alloc(nic, size);
	return cmd->in_blocks && cmd->out_blocks ? 0 : -ENOMEM;
}

static int mlx5_cmd_enable(struct bpf_nic *nic, void __arena *cmdq)
{
	u32 val = mlx5_read(nic, MLX5_ISEG_CMDQ_ADDR_L_SZ);
	u32 log_stride = FIELD_GET(MLX5_LOG_CMDQ_STRIDE, val);
	u32 log_size = FIELD_GET(MLX5_LOG_CMDQ_SIZE, val);
	int err;

	val = mlx5_read(nic, MLX5_ISEG_CMDIF_REV_FW_SUB);
	if (FIELD_GET(MLX5_CMDIF_REV, val) != CMD_IF_REV ||
	    !log_size || log_size > MLX5_LOG_MAX_COMMANDS ||
	    BIT(log_stride) < sizeof(struct mlx5_cmd_layout) ||
	    log_size + log_stride > MLX5_ADAPTER_PAGE_SHIFT)
		return -EINVAL;

	err = mlx5_alloc_cmd(nic, &mdev->cmd, cmdq, 0, log_stride);
	if (err)
		return err;
	/* MANAGE_PAGES has an entry of its own, see mlx5_cmd_run() */
	err = mlx5_alloc_cmd(nic, &mdev->pages_cmd, cmdq, BIT(log_size) - 1,
			     log_stride);
	if (err)
		return err;

	mlx5_write(nic, MLX5_ISEG_CMDQ_ADDR_H, dma_addr(cmdq) >> 32);
	mlx5_write(nic, MLX5_ISEG_CMDQ_ADDR_L_SZ, dma_addr(cmdq));
	return 0;
}

/* Wait for the firmware, and set up the command queue */
static int mlx5_start_cmds(struct bpf_nic *nic, void __arena *cmdq)
{
	u32 val = mlx5_read(nic, MLX5_ISEG_INITIALIZING);
	int err;

	/* Refuse to run on the CPU of a BlueField: function 0 is the host */
	if (val != ~0U && (val & MLX5_EMBEDDED_CPU))
		return -ENODEV;

	err = mlx5_wait_sw_reset(nic);
	if (err)
		return err;
	err = mlx5_wait_fw_init(nic);
	if (err)
		return err;
	err = mlx5_wait_vital(nic);
	if (err)
		return err;
	err = mlx5_cmd_enable(nic, cmdq);
	if (err)
		return err;
	return mlx5_wait_fw_init(nic);
}

static int mlx5_set_issi(struct bpf_nic *nic)
{
	void __arena *in, *out = &mdev->cmd.out;
	u32 supported;
	int err;

	mlx5_cmd_init(MLX5_CMD_OP_QUERY_ISSI, MLX5_ST_SZ_BYTES(query_issi_in));
	err = mlx5_cmd_query(nic, MLX5_ST_SZ_BYTES(query_issi_out));
	if (err)
		return err;
	supported = MLX5_GET(query_issi_out, out, supported_issi_dw0);
	if (!(supported & BIT(MLX5_ISSI)))
		return -EOPNOTSUPP;

	in = mlx5_cmd_init(MLX5_CMD_OP_SET_ISSI, MLX5_ST_SZ_BYTES(set_issi_in));
	MLX5_SET(set_issi_in, in, current_issi, MLX5_ISSI);
	return mlx5_cmd_exec(nic);
}

static int mlx5_function_enable(struct bpf_nic *nic, bool is_vf)
{
	int err;

	mlx5_cmd_init(MLX5_CMD_OP_ENABLE_HCA, MLX5_ST_SZ_BYTES(enable_hca_in));
	err = mlx5_cmd_exec(nic);
	if (err)
		return err;
	mdev->enabled = true;

	err = mlx5_set_issi(nic);
	if (err)
		return err;
	err = mlx5_satisfy_startup_pages(nic, true);
	if (err || is_vf)
		return err;

	/* A register of zeroes means that the host is little endian */
	mlx5_reg_init(MLX5_REG_HOST_ENDIANNESS, MLX5_HOST_ENDIANNESS_SZ, true);
	return mlx5_reg_exec(nic);
}

static int mlx5_get_caps(struct bpf_nic *nic, u16 type, u16 mode,
			 void __arena *caps)
{
	void __arena *in, *out = &mdev->cmd.out;
	int err;

	in = mlx5_cmd_init(MLX5_CMD_OP_QUERY_HCA_CAP,
			   MLX5_ST_SZ_BYTES(query_hca_cap_in));
	MLX5_SET(query_hca_cap_in, in, op_mod, type << 1 | mode);
	err = mlx5_cmd_query(nic, MLX5_ST_SZ_BYTES(query_hca_cap_out));
	if (err)
		return err;

	arena_memcpy(caps, MLX5_ADDR_OF(query_hca_cap_out, out, capability),
		     sizeof(mdev->caps.gen));
	return 0;
}

static int mlx5_set_caps(struct bpf_nic *nic)
{
	void __arena *in, *cap;
	int err;

	err = mlx5_get_caps(nic, MLX5_CAP_GENERAL, HCA_CAP_OPMOD_GET_CUR,
			    mdev->caps.gen);
	if (err)
		return err;
	err = mlx5_get_caps(nic, MLX5_CAP_GENERAL, HCA_CAP_OPMOD_GET_MAX,
			    mdev->caps.gen_max);
	if (err)
		return err;

	in = mlx5_cmd_init(MLX5_CMD_OP_SET_HCA_CAP,
			   MLX5_ST_SZ_BYTES(set_hca_cap_in));
	cap = MLX5_ADDR_OF(set_hca_cap_in, in, capability);
	arena_memcpy(cap, mdev->caps.gen, sizeof(mdev->caps.gen));
	MLX5_SET(cmd_hca_cap, cap, cmdif_checksum, 0);
	MLX5_SET(cmd_hca_cap, cap, log_uar_page_sz, 0);
	MLX5_SET(cmd_hca_cap, cap, cache_line_128byte, 0);
	MLX5_SET(cmd_hca_cap, cap, abs_native_port_num,
		 MLX5_CAP_GEN_MAX(mdev, abs_native_port_num));
	if (MLX5_CAP_GEN_MAX(mdev, num_vhca_ports))
		MLX5_SET(cmd_hca_cap, cap, num_vhca_ports,
			 MLX5_CAP_GEN_MAX(mdev, num_vhca_ports));

	/* The driver has no RDMA. Do not spend pages on its tables. */
	MLX5_SET(cmd_hca_cap, cap, pkey_table_size, 0);
	MLX5_SET(cmd_hca_cap, cap, log_max_qp,
		 min(MLX5_CAP_GEN_MAX(mdev, log_max_qp), MLX5_LOG_MAX_QP));
	if (MLX5_CAP_GEN(mdev, roce_rw_supported))
		MLX5_SET(cmd_hca_cap, cap, roce, 0);
	return mlx5_cmd_exec(nic);
}

static int mlx5_init_hca(struct bpf_nic *nic)
{
	void __arena *in;

	in = mlx5_cmd_init(MLX5_CMD_OP_INIT_HCA, MLX5_ST_SZ_BYTES(init_hca_in));
	if (MLX5_CAP_GEN(mdev, sw_owner_id))
		arena_random(MLX5_ADDR_OF(init_hca_in, in, sw_owner_id),
			     MLX5_FLD_SZ_BYTES(init_hca_in, sw_owner_id));
	return mlx5_cmd_exec(nic);
}

static void mlx5_set_driver_version(struct bpf_nic *nic)
{
	static const char version[] = "Linux,bpf_nic,1.0.0";
	char __arena *string;
	void __arena *in;

	if (!MLX5_CAP_GEN(mdev, driver_version))
		return;

	in = mlx5_cmd_init(MLX5_CMD_OP_SET_DRIVER_VERSION,
			   MLX5_ST_SZ_BYTES(set_driver_version_in));
	string = MLX5_ADDR_OF(set_driver_version_in, in, driver_version);
	for (u32 i = 0; i < sizeof(version); i++)
		string[i] = version[i];
	mlx5_cmd_exec(nic);
}

/* The netdev has the same offloads for all cards, so check for them */
static int mlx5_check_caps(struct bpf_nic *nic)
{
	int err;

	err = mlx5_get_caps(nic, MLX5_CAP_GENERAL, HCA_CAP_OPMOD_GET_CUR,
			    mdev->caps.gen);
	if (err)
		return err;
	if (MLX5_CAP_GEN(mdev, port_type) != MLX5_CAP_PORT_TYPE_ETH ||
	    !MLX5_CAP_GEN(mdev, eth_net_offloads) ||
	    !MLX5_CAP_GEN(mdev, nic_flow_table))
		return -EOPNOTSUPP;

	err = mlx5_get_caps(nic, MLX5_CAP_ETHERNET_OFFLOADS,
			    HCA_CAP_OPMOD_GET_CUR, mdev->caps.eth);
	if (err)
		return err;
	if (!MLX5_CAP_ETH(mdev, csum_cap) || !MLX5_CAP_ETH(mdev, vlan_cap) ||
	    MLX5_CAP_ETH(mdev, max_lso_cap) < MLX5_LOG_MAX_LSO ||
	    !MLX5_CAP_ETH(mdev, rss_ind_tbl_cap) ||
	    !MLX5_CAP_GEN(mdev, striding_rq))
		return -EOPNOTSUPP;
	return 0;
}

static int mlx5_function_open(struct bpf_nic *nic)
{
	int err;

	err = mlx5_set_caps(nic);
	if (err)
		return err;
	err = mlx5_satisfy_startup_pages(nic, false);
	if (err)
		return err;
	err = mlx5_init_hca(nic);
	if (err)
		return err;
	mdev->initialized = true;

	mlx5_set_driver_version(nic);
	return mlx5_check_caps(nic);
}

/* TEARDOWN_HCA also destroys the objects that an error has left behind */
static int mlx5_function_teardown(struct bpf_nic *nic)
{
	int err;

	mdev->pages_eq.obj.exists = false;

	if (mdev->initialized) {
		mlx5_cmd_init(MLX5_CMD_OP_TEARDOWN_HCA,
			      MLX5_ST_SZ_BYTES(teardown_hca_in));
		err = mlx5_cmd_exec(nic);
		if (err)
			return err;
	}
	err = mlx5_reclaim_all_pages(nic);
	if (err)
		return err;

	mdev->enabled = false;
	mlx5_cmd_init(MLX5_CMD_OP_DISABLE_HCA,
		      MLX5_ST_SZ_BYTES(disable_hca_in));
	return mlx5_cmd_exec(nic);
}

/*
 * The data path. Rings and buffers are in the arena. WQEs are the descriptors,
 * and CQEs are the completions:
 *
 *   tx:  frame --xmit()--> SQ --tx_flush(), doorbell--> card --> wire
 *                                                         |
 *        bpf_nic_tx_done() <--poll()-- tx CQ <--CQE-------+
 *
 *   rx:  wire --> card --frame--> buffer of the RQ
 *                   |
 *                   +--CQE--> rx CQ --poll()--> bpf_nic_rx() --> stack
 *
 *   irq: CQE --> CQ --event--> EQ --MSI-X--> NAPI --> poll()
 *                ^                                      |
 *                +--arm-- irq_enable() <--no more work--+
 */

/*
 * Take the next completion, if there is one. Look for a whole batch at a time,
 * since a batch needs only one barrier.
 */
static struct mlx5_cqe64 __arena *mlx5_cq_next(struct mlx5_cq __arena *cq)
{
	u32 ci = cq->cons_index, size = cq->size, pi;
	struct mlx5_cqe64 __arena *cqes = cq->cqes;

	if (ci == cq->prod_index) {
		for (pi = ci; pi - ci < MLX5_CQ_BATCH; pi++) {
			u8 op_own = READ_ONCE(cqes[pi & (size - 1)].op_own);

			if ((op_own & MLX5_CQE_OWNER_MASK) != !!(pi & size))
				break;
		}
		if (pi == ci)
			return NULL;
		cq->prod_index = pi;
		/* Read the CQEs and their frames after the owner bits */
		bpf_nic_dma_rmb();
	}
	WRITE_ONCE(cq->cons_index, ci + 1);
	return &cqes[ci & (size - 1)];
}

static void mlx5_cq_set_ci(struct mlx5_cq __arena *cq)
{
	cq->db->set_ci = cpu_to_be32(cq->cons_index & MLX5_CI_MASK);
}

static void mlx5_cq_arm(struct bpf_nic *nic, struct mlx5_cq __arena *cq)
{
	u32 sn = READ_ONCE(cq->arm_sn) & MLX5_CQ_SN_MASK;
	u32 ci = READ_ONCE(cq->cons_index) & MLX5_CI_MASK;
	u64 val = sn << MLX5_CQ_SN_SHIFT | ci;

	cq->db->arm = cpu_to_be32(val);
	bpf_nic_write64(nic, mlx5_uar(MLX5_CQ_DOORBELL),
			cpu_to_be64(val << 32 | cq->obj.id));
}

/*
 * This can run beside the next poll(), so it only reads what poll() writes. The
 * card interrupts if it has CQEs that poll() has not seen.
 */
SEC("struct_ops")
int BPF_PROG(mlx5_irq_enable, struct bpf_nic *nic, u32 queue)
{
	struct mlx5_channel __arena *c = &mdev->channels[queue];

	mlx5_cq_arm(nic, &c->rx_cq);
	mlx5_cq_arm(nic, &c->tx_cq);
	return 0;
}

/* A CQ sends one event each time it is armed, so the EQ cannot fill up */
static void mlx5_poll_comp_eq(struct bpf_nic *nic,
			      struct mlx5_channel __arena *c)
{
	u32 ci = c->eq.cons_index;
	struct mlx5_eqe __arena *eqe;
	struct mlx5_cq __arena *cq;

	while ((eqe = mlx5_eq_next(&c->eq))) {
		u32 cqn = be32_to_cpu(eqe->cqn) & MLX5_CQN_MASK;

		cq = cqn == c->rx_cq.obj.id ? &c->rx_cq : &c->tx_cq;
		WRITE_ONCE(cq->arm_sn, cq->arm_sn + 1);
	}
	/*
	 * Arm the EQ here, not in irq_enable(). That can run beside the next
	 * poll(), and an old index could get to the card after a new one.
	 */
	if (c->eq.cons_index != ci)
		mlx5_eq_update_ci(nic, &c->eq, true);
}

static u8 mlx5_cqe_opcode(struct mlx5_cqe64 __arena *cqe)
{
	return cqe->op_own >> CQE_OPCODE_SHIFT;
}

static int mlx5_poll_tx_cq(struct mlx5_channel __arena *c,
			   struct bpf_nic_poll *poll)
{
	struct mlx5_cqe64 __arena *cqe;
	u32 index, frames;

	while ((cqe = mlx5_cq_next(&c->tx_cq))) {
		if (mlx5_cqe_opcode(cqe) != MLX5_CQE_REQ)
			return -EIO;

		index = be16_to_cpu(cqe->wqe_counter) % MLX5_SQ_SIZE;
		frames = c->sq.frames_at[index];
		bpf_nic_tx_done(poll, frames - c->frames_done);
		c->frames_done = frames;
	}
	mlx5_cq_set_ci(&c->tx_cq);
	return 0;
}

/* These errors stop the RQ. After others, such as a long frame, it goes on. */
static bool mlx5_rq_has_stopped(struct mlx5_cqe64 __arena *cqe)
{
	return mlx5_cqe_opcode(cqe) != MLX5_CQE_RESP_ERR ||
	       cqe->syndrome == MLX5_CQE_SYNDROME_LOCAL_QP_OP_ERR ||
	       cqe->syndrome == MLX5_CQE_SYNDROME_LOCAL_PROT_ERR ||
	       cqe->syndrome == MLX5_CQE_SYNDROME_WR_FLUSH_ERR;
}

static bool mlx5_csum_ok(struct mlx5_cqe64 __arena *cqe)
{
	/* In a tunnel the bits are about the inner headers */
	return (cqe->hds_ip_ext & CQE_L3_OK) && (cqe->hds_ip_ext & CQE_L4_OK) &&
	       (cqe->l4_l3_hdr_type & CQE_L4_HDR_TYPE) &&
	       !(cqe->tls_outer_l3_tunneled & CQE_TUNNELED);
}

/* Returns the number of frames, 0 or 1 */
static int mlx5_handle_rx_cqe(struct mlx5_rq __arena *rq,
			      struct mlx5_cqe64 __arena *cqe,
			      struct bpf_nic_poll *poll)
{
	u32 offset = be16_to_cpu(cqe->wqe_counter) * MLX5_STRIDE_SIZE;
	u32 strides = be16_to_cpu(cqe->filler_consumed_strides);
	u32 id = be16_to_cpu(cqe->wqe_id) % MLX5_RQ_SIZE;
	u32 flags = 0, hash = 0;

	rq->consumed_strides[id] += strides & CQE_CONSUMED_STRIDES;

	if (mlx5_cqe_opcode(cqe) != MLX5_CQE_RESP_SEND) {
		if (mlx5_rq_has_stopped(cqe))
			return -EIO;
		flags = BPF_NIC_RX_ERROR;
	} else if (strides & CQE_FILLER) {
		/* No frame: the next one did not fit into this buffer */
		return 0;
	}

	if (cqe->rss_hash_type & (CQE_RSS_HTYPE_IP | CQE_RSS_HTYPE_L4))
		hash = be32_to_cpu(cqe->rss_hash_result);
	if (cqe->rss_hash_type & CQE_RSS_HTYPE_L4)
		flags |= BPF_NIC_RX_HASH_L4;
	if (mlx5_csum_ok(cqe))
		flags |= BPF_NIC_RX_CSUM_OK;

	rx_buf_pass(&rq->bufs[id], poll, offset, be16_to_cpu(cqe->byte_cnt),
		    hash, flags);
	return 1;
}

/* The RQ is a linked list, so one WQE stays with the driver as its end */
static void mlx5_post_rx_wqes(struct mlx5_rq __arena *rq)
{
	rq->db->rcv = cpu_to_be32((u16)(rq->tail + MLX5_RQ_SIZE - 1));
}

static void mlx5_refill_rq(struct mlx5_rq __arena *rq)
{
	u32 tail = rq->tail;

	while (rq->consumed_strides[tail % MLX5_RQ_SIZE] >= MLX5_NUM_STRIDES) {
		u32 id = tail++ % MLX5_RQ_SIZE;
		u64 addr = dma_addr(rx_buf_post(&rq->bufs[id]));

		rq->wqes[id].data.addr = cpu_to_be64(addr);
		rq->consumed_strides[id] = 0;
	}
	if (tail == rq->tail)
		return;

	rq->tail = tail;
	bpf_nic_dma_rmb();	/* be done with a buffer before it goes back */
	bpf_nic_dma_wmb();	/* write the WQEs and free the CQEs first */
	mlx5_post_rx_wqes(rq);
}

static int mlx5_poll_rx_cq(struct mlx5_channel __arena *c,
			   struct bpf_nic_poll *poll)
{
	struct mlx5_cqe64 __arena *cqe;
	u32 frames = 0;
	int ret;

	while (frames < poll->budget && (cqe = mlx5_cq_next(&c->rx_cq))) {
		ret = mlx5_handle_rx_cqe(&c->rq, cqe, poll);
		if (ret < 0)
			return ret;
		frames += ret;
	}
	mlx5_cq_set_ci(&c->rx_cq);
	mlx5_refill_rq(&c->rq);
	return 0;
}

SEC("struct_ops")
int BPF_PROG(mlx5_poll, struct bpf_nic *nic, struct bpf_nic_poll *poll)
{
	struct mlx5_channel __arena *c = &mdev->channels[poll->queue];
	int err;

	mlx5_poll_comp_eq(nic, c);
	err = mlx5_poll_tx_cq(c, poll);
	if (err)
		return err;
	return mlx5_poll_rx_cq(c, poll);
}

static void mlx5_set_data_seg(struct mlx5_wqe_data_seg __arena *dseg,
			      void __arena *data, u32 len)
{
	dseg->byte_count = cpu_to_be32(len);
	dseg->lkey = cpu_to_be32(mdev->mkey.id << MLX5_MKEY_INDEX_SHIFT);
	dseg->addr = cpu_to_be64(dma_addr(data));
}

/* Add a WQE of @ds_cnt segments, and fill in its control segment */
static struct mlx5_tx_wqe __arena *mlx5_sq_push(struct mlx5_sq __arena *sq,
						u8 opcode, u32 ds_cnt)
{
	struct mlx5_tx_wqe __arena *wqe = &sq->wqes[sq->pc % MLX5_SQ_SIZE];
	u32 index = (u16)sq->pc << MLX5_WQE_CTRL_WQE_INDEX_SHIFT;
	u32 qpn = sq->obj.id << MLX5_WQE_CTRL_QPN_SHIFT;

	wqe->ctrl.opmod_idx_opcode = cpu_to_be32(index | opcode);
	wqe->ctrl.qpn_ds = cpu_to_be32(qpn | ds_cnt);
	wqe->ctrl.fm_ce_se = 0;
	wqe->ctrl.general_id = 0;
	sq->pc += DIV_ROUND_UP(ds_cnt, MLX5_SEND_WQEBB_NUM_DS);
	return wqe;
}

static void mlx5_set_eth_seg(struct mlx5_wqe_eth_seg __arena *eseg,
			     struct bpf_nic_tx *tx, u8 __arena *data, u32 ihs)
{
	u8 csum = MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM;
	u8 __arena *hdr = eseg->inline_hdr;

	eseg->swp_offsets = 0;
	eseg->cs_flags = tx->l4_offset ? csum : 0;
	eseg->swp_flags = 0;
	eseg->mss = cpu_to_be16(tx->mss);
	eseg->flow_table_metadata = 0;
	eseg->inline_hdr_sz = cpu_to_be16(ihs);
	eseg->inline_hdr[0] = 0;
	eseg->inline_hdr[1] = 0;

	for (u32 i = 0; i < ihs; i++)
		hdr[i] = data[i];
}

SEC("struct_ops")
int BPF_PROG(mlx5_xmit, struct bpf_nic *nic, struct bpf_nic_tx *tx)
{
	struct mlx5_sq __arena *sq = &mdev->channels[tx->queue].sq;
	u8 opcode = tx->mss ? MLX5_OPCODE_LSO : MLX5_OPCODE_SEND;
	u32 len = tx->len, ihs, ds_cnt_inl, ds_cnt, room;
	struct mlx5_tx_wqe __arena *wqe;
	u8 __arena *data;

	/*
	 * The SQ is never full. It has room for all frames that can be in
	 * flight, and for the NOPs below, which take less than one WQE.
	 */
	BUILD_BUG_ON((BPF_NIC_TX_FRAMES + 1) * MLX5_MAX_WQEBBS > MLX5_SQ_SIZE);

	data = tx_buf_copy(&sq->buf, tx);
	if (!data)
		return -EFAULT;

	/*
	 * The WQE has the headers that the card needs. The card fetches the
	 * rest of the frame from the copy:
	 *
	 *   | ctrl | eth | headers (ihs bytes) | address of the rest |
	 */
	ihs = tx->hdr_len ?: min(len, mdev->min_inline);
	ds_cnt_inl = DIV_ROUND_UP(MLX5_INLINE_OFFSET + ihs, MLX5_SEND_WQE_DS);
	ds_cnt = ds_cnt_inl + (len > ihs);

	/* A WQE does not wrap around the end of the ring */
	room = MLX5_SQ_SIZE - sq->pc % MLX5_SQ_SIZE;
	if (room * MLX5_SEND_WQEBB_NUM_DS < ds_cnt) {
		while (room--)
			mlx5_sq_push(sq, MLX5_OPCODE_NOP, 1);
	}

	wqe = mlx5_sq_push(sq, opcode, ds_cnt);
	mlx5_set_eth_seg(&wqe->eth, tx, data, ihs);
	if (len > ihs) {
		struct mlx5_wqe_data_seg __arena *segs = (void __arena *)wqe;

		mlx5_set_data_seg(&segs[ds_cnt_inl], data + ihs, len - ihs);
	}
	sq->last = wqe;
	sq->frames_sent++;
	return 0;
}

SEC("struct_ops")
int BPF_PROG(mlx5_tx_flush, struct bpf_nic *nic, u32 queue)
{
	struct mlx5_sq __arena *sq = &mdev->channels[queue].sq;
	struct mlx5_tx_wqe __arena *wqe = sq->last;

	if (!wqe)
		return 0;
	sq->last = NULL;

	/* One CQE completes the whole batch */
	sq->frames_at[wqe - sq->wqes] = sq->frames_sent;
	wqe->ctrl.fm_ce_se = cpu_to_be32(MLX5_WQE_CTRL_CQ_UPDATE);

	bpf_nic_dma_wmb();	/* write the WQEs before the doorbell record */
	sq->db->snd = cpu_to_be32((u16)sq->pc);

	/* Ring the doorbell with the first 8 bytes of the last WQE */
	bpf_nic_write64(nic, mlx5_uar(MLX5_BF_OFFSET), *(u64 __arena *)wqe);
	return 0;
}

/*
 * Queues. A channel has these rings, and each arrow is a report of the card:
 *
 *   SQ --CQE--> tx CQ --+
 *                       +--event--> EQ --> MSI-X vector of the queue
 *   RQ --CQE--> rx CQ --+
 *
 * A ring is created after the one that it reports to.
 */

/* WQEs need a memory key. One is enough, since the IOMMU limits the DMA. */
static int mlx5_create_mkey(struct bpf_nic *nic)
{
	void __arena *in, *mkc;

	in = mlx5_cmd_init(MLX5_CMD_OP_CREATE_MKEY,
			   MLX5_ST_SZ_BYTES(create_mkey_in));
	mkc = MLX5_ADDR_OF(create_mkey_in, in, memory_key_mkey_entry);
	MLX5_SET(mkc, mkc, access_mode_1_0, MLX5_MKC_ACCESS_MODE_PA);
	MLX5_SET(mkc, mkc, lw, 1);
	MLX5_SET(mkc, mkc, lr, 1);
	MLX5_SET(mkc, mkc, relaxed_ordering_read,
		 MLX5_CAP_GEN(mdev, relaxed_ordering_read));
	MLX5_SET(mkc, mkc, relaxed_ordering_write,
		 MLX5_CAP_GEN(mdev, relaxed_ordering_write));
	MLX5_SET(mkc, mkc, pd, mdev->pd.id);
	MLX5_SET_TO_ONES(mkc, mkc, qpn);
	MLX5_SET(mkc, mkc, length64, 1);
	return mlx5_create_obj(nic, &mdev->mkey, MLX5_CMD_OP_DESTROY_MKEY);
}

/* What all queues share */
static int mlx5_create_resources(struct bpf_nic *nic)
{
	void __arena *in;
	int err;

	err = mlx5_alloc_obj(nic, &mdev->pd, MLX5_CMD_OP_ALLOC_PD,
			     MLX5_CMD_OP_DEALLOC_PD);
	if (err)
		return err;
	err = mlx5_alloc_obj(nic, &mdev->td, MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN,
			     MLX5_CMD_OP_DEALLOC_TRANSPORT_DOMAIN);
	if (err)
		return err;
	err = mlx5_create_mkey(nic);
	if (err)
		return err;

	in = mlx5_cmd_init(MLX5_CMD_OP_CREATE_TIS,
			   MLX5_ST_SZ_BYTES(create_tis_in));
	MLX5_SET(create_tis_in, in, ctx.transport_domain, mdev->td.id);
	err = mlx5_create_obj(nic, &mdev->tis, MLX5_CMD_OP_DESTROY_TIS);
	if (err)
		return err;

	return mlx5_alloc_obj(nic, &mdev->q_counter,
			      MLX5_CMD_OP_ALLOC_Q_COUNTER,
			      MLX5_CMD_OP_DEALLOC_Q_COUNTER);
}

/* Set how much of each frame the card needs to find in the WQE */
static void mlx5_set_min_inline(void __arena *vport_ctx)
{
	u32 cap = MLX5_CAP_ETH(mdev, wqe_inline_mode);
	u32 mode = MLX5_INLINE_MODE_NONE;

	if (cap == MLX5_CAP_INLINE_MODE_L2)
		mode = MLX5_INLINE_MODE_L2;
	else if (cap == MLX5_CAP_INLINE_MODE_VPORT_CONTEXT)
		mode = MLX5_GET(nic_vport_context, vport_ctx,
				min_wqe_inline_mode);

	/* The card may take the priority from DSCP in the IP header */
	if (mode == MLX5_INLINE_MODE_L2 && MLX5_CAP_GEN(mdev, qcam_reg))
		mode = MLX5_INLINE_MODE_IP;

	mdev->inline_mode = mode;
	if (mode == MLX5_INLINE_MODE_L2)
		mdev->min_inline = MLX5_INLINE_L2_SIZE;
	else if (mode != MLX5_INLINE_MODE_NONE)
		mdev->min_inline = MLX5_INLINE_L4_SIZE;
}

static int mlx5_query_vport(struct bpf_nic *nic)
{
	u32 outlen = MLX5_ST_SZ_BYTES(query_nic_vport_context_out);
	void __arena *ctx, *out = &mdev->cmd.out;
	int err;

	mlx5_cmd_init(MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT,
		      MLX5_ST_SZ_BYTES(query_nic_vport_context_in));
	err = mlx5_cmd_query(nic, outlen);
	if (err)
		return err;

	ctx = MLX5_ADDR_OF(query_nic_vport_context_out, out, nic_vport_context);
	mlx5_set_min_inline(ctx);
	return 0;
}

static int mlx5_alloc_cq(struct bpf_nic *nic, struct mlx5_cq __arena *cq,
			 struct mlx5_cq_db __arena *db, u32 size)
{
	cq->db = db;
	cq->size = size;
	cq->cqes = dma_alloc(nic, size * sizeof(*cq->cqes));
	return cq->cqes ? 0 : -ENOMEM;
}

static int mlx5_alloc_channel(struct bpf_nic *nic,
			      struct mlx5_channel __arena *c)
{
	struct mlx5_db __arena *db;
	int err;

	db = dma_alloc(nic, sizeof(*db));
	c->rq.wqes = dma_alloc(nic, MLX5_RQ_SIZE * sizeof(*c->rq.wqes));
	c->sq.wqes = dma_alloc(nic, MLX5_SQ_SIZE * sizeof(*c->sq.wqes));
	c->sq.buf.mem = dma_alloc(nic, TX_BUF_SIZE);
	if (!db || !c->rq.wqes || !c->sq.wqes || !c->sq.buf.mem ||
	    rx_bufs_alloc(nic, c->rq.bufs, MLX5_RQ_SIZE, MLX5_RX_BUF_SIZE))
		return -ENOMEM;
	c->rq.db = &db->rq;
	c->sq.db = &db->sq;

	err = mlx5_alloc_cq(nic, &c->rx_cq, &db->rx_cq, MLX5_RX_CQ_SIZE);
	if (err)
		return err;
	err = mlx5_alloc_cq(nic, &c->tx_cq, &db->tx_cq, MLX5_TX_CQ_SIZE);
	if (err)
		return err;
	return mlx5_alloc_eq(nic, &c->eq);
}

/* The heap frees nothing, so probe() allocates rings, and open() reuses them */
static int mlx5_alloc_channels(struct bpf_nic *nic, u32 nr)
{
	u32 eqs = MLX5_CAP_GEN(mdev, max_num_eqs) ?:
		  BIT(MLX5_CAP_GEN(mdev, log_max_eq));
	int err;

	nr = min(nr, eqs - MLX5_NUM_ASYNC_EQS);
	nr = min(nr, BIT(MLX5_CAP_GEN(mdev, log_max_rq)));
	nr = min(nr, BIT(MLX5_CAP_GEN(mdev, log_max_sq)));
	mdev->num_channels = nr;

	for (u32 i = 0; i < nr; i++) {
		err = mlx5_alloc_channel(nic, &mdev->channels[i]);
		if (err)
			return err;
	}
	return 0;
}

static int mlx5_set_cq_moderation(struct bpf_nic *nic, u32 cqn, u32 period)
{
	void __arena *in, *cqc, *select;

	if (!MLX5_CAP_GEN(mdev, cq_moderation))
		return 0;

	in = mlx5_cmd_init(MLX5_CMD_OP_MODIFY_CQ,
			   MLX5_ST_SZ_BYTES(modify_cq_in));
	MLX5_SET(modify_cq_in, in, cqn, cqn);
	select = MLX5_ADDR_OF(modify_cq_in, in,
			      modify_field_select_resize_field_select);
	MLX5_SET(modify_field_select, select, modify_field_select,
		 MLX5_CQ_MODIFY_PERIOD | MLX5_CQ_MODIFY_COUNT);
	cqc = MLX5_ADDR_OF(modify_cq_in, in, cq_context);
	MLX5_SET(cqc, cqc, cq_period, period);
	MLX5_SET(cqc, cqc, cq_max_count, MLX5_CQ_MODERATION_PKTS);
	return mlx5_cmd_exec(nic);
}

static int mlx5_open_cq(struct bpf_nic *nic, struct mlx5_cq __arena *cq, u8 eqn,
			u32 period_mode, u32 period)
{
	u8 op_own = MLX5_CQE_INVALID << CQE_OPCODE_SHIFT | MLX5_CQE_OWNER_MASK;
	u32 i, size = cq->size;
	void __arena *in, *cqc;
	int err;

	cq->cons_index = 0;
	cq->prod_index = 0;
	cq->arm_sn = 0;
	cq->db->set_ci = 0;
	cq->db->arm = cpu_to_be32(MLX5_CQ_INIT_CMD_SN);

	bpf_for(i, 0, size) {	/* see arena_memset() */
		cq->cqes[i].validity_iteration_count = 0xff;
		cq->cqes[i].op_own = op_own;
	}

	in = mlx5_cmd_init(MLX5_CMD_OP_CREATE_CQ,
			   MLX5_ST_SZ_BYTES(create_cq_in));
	cqc = MLX5_ADDR_OF(create_cq_in, in, cq_context);
	MLX5_SET(cqc, cqc, cq_period_mode, period_mode);
	MLX5_SET(cqc, cqc, log_cq_size, __builtin_ctz(size));
	MLX5_SET(cqc, cqc, uar_page, mdev->uar.id);
	MLX5_SET(cqc, cqc, c_eqn_or_apu_element, eqn);
	MLX5_SET64(cqc, cqc, dbr_addr, dma_addr(cq->db));
	mlx5_cmd_put_pas(cq->cqes, size * sizeof(*cq->cqes));
	err = mlx5_create_obj(nic, &cq->obj, MLX5_CMD_OP_DESTROY_CQ);
	if (err)
		return err;
	return mlx5_set_cq_moderation(nic, cq->obj.id, period);
}

/* The WQ is the last field of its command. The list of pages follows it. */
static void mlx5_set_wq(void __arena *wq, void __arena *wqes,
			struct mlx5_wq_db __arena *db, u32 log_size,
			u32 log_stride)
{
	MLX5_SET(wq, wq, pd, mdev->pd.id);
	MLX5_SET(wq, wq, log_wq_sz, log_size);
	MLX5_SET(wq, wq, log_wq_stride, log_stride);
	MLX5_SET64(wq, wq, dbr_addr, dma_addr(db));
	mlx5_cmd_put_pas(wqes, BIT(log_size + log_stride));
}

/* Timestamps are not used, but the format must be one that the card has */
static u32 mlx5_ts_format(u32 cap)
{
	if (cap == MLX5_TIMESTAMP_FORMAT_CAP_FREE_RUNNING)
		return MLX5_TIMESTAMP_FORMAT_FREE_RUNNING;
	return MLX5_TIMESTAMP_FORMAT_REAL_TIME;
}

static int mlx5_open_sq(struct bpf_nic *nic, struct mlx5_sq __arena *sq,
			u32 cqn)
{
	u32 inline_cap = MLX5_CAP_ETH(mdev, wqe_inline_mode);
	void __arena *in, *sqc, *wq;
	int err;

	sq->last = NULL;
	sq->pc = 0;
	sq->frames_sent = 0;
	sq->db->snd = 0;

	in = mlx5_cmd_init(MLX5_CMD_OP_CREATE_SQ,
			   MLX5_ST_SZ_BYTES(create_sq_in));
	sqc = MLX5_ADDR_OF(create_sq_in, in, ctx);
	MLX5_SET(sqc, sqc, cqn, cqn);
	MLX5_SET(sqc, sqc, tis_lst_sz, 1);
	MLX5_SET(sqc, sqc, tis_num_0, mdev->tis.id);
	MLX5_SET(sqc, sqc, flush_in_error_en, 1);
	MLX5_SET(sqc, sqc, ts_format,
		 mlx5_ts_format(MLX5_CAP_GEN(mdev, sq_ts_format)));
	if (inline_cap == MLX5_CAP_INLINE_MODE_VPORT_CONTEXT)
		MLX5_SET(sqc, sqc, min_wqe_inline_mode, mdev->inline_mode);

	wq = MLX5_ADDR_OF(sqc, sqc, wq);
	MLX5_SET(wq, wq, wq_type, MLX5_WQ_TYPE_CYCLIC);
	MLX5_SET(wq, wq, uar_page, mdev->uar.id);
	mlx5_set_wq(wq, sq->wqes, sq->db, MLX5_LOG_SQ_SIZE,
		    MLX5_LOG_SEND_WQE_BB);
	err = mlx5_create_obj(nic, &sq->obj, MLX5_CMD_OP_DESTROY_SQ);
	if (err)
		return err;

	in = mlx5_cmd_init(MLX5_CMD_OP_MODIFY_SQ,
			   MLX5_ST_SZ_BYTES(modify_sq_in));
	MLX5_SET(modify_sq_in, in, sqn, sq->obj.id);
	MLX5_SET(modify_sq_in, in, sq_state, MLX5_SQC_STATE_RST);
	MLX5_SET(modify_sq_in, in, ctx.state, MLX5_SQC_STATE_RDY);
	return mlx5_cmd_exec(nic);
}

static void mlx5_init_rq(struct mlx5_rq __arena *rq)
{
	rq->tail = 0;
	rq->db->rcv = 0;
	for (u32 i = 0; i < MLX5_RQ_SIZE; i++) {
		struct mlx5_rx_wqe __arena *wqe = &rq->wqes[i];

		wqe->next_wqe_index = cpu_to_be16((i + 1) % MLX5_RQ_SIZE);
		mlx5_set_data_seg(&wqe->data, rx_buf_post(&rq->bufs[i]),
				  MLX5_RX_BUF_SIZE);
		rq->consumed_strides[i] = 0;
	}
}

static int mlx5_open_rq(struct bpf_nic *nic, struct mlx5_rq __arena *rq,
			u32 cqn)
{
	void __arena *in, *rqc, *wq;
	int err;

	mlx5_init_rq(rq);

	in = mlx5_cmd_init(MLX5_CMD_OP_CREATE_RQ,
			   MLX5_ST_SZ_BYTES(create_rq_in));
	rqc = MLX5_ADDR_OF(create_rq_in, in, ctx);
	MLX5_SET(rqc, rqc, cqn, cqn);
	MLX5_SET(rqc, rqc, vsd, 1);	/* VLAN tags stay in the frame */
	MLX5_SET(rqc, rqc, counter_set_id, mdev->q_counter.id);
	MLX5_SET(rqc, rqc, ts_format,
		 mlx5_ts_format(MLX5_CAP_GEN(mdev, rq_ts_format)));

	wq = MLX5_ADDR_OF(rqc, rqc, wq);
	MLX5_SET(wq, wq, wq_type, MLX5_WQ_TYPE_LINKED_LIST_STRIDING_RQ);
	MLX5_SET(wq, wq, end_padding_mode, MLX5_WQ_END_PAD_MODE_ALIGN);
	MLX5_SET(wq, wq, log_wqe_num_of_strides,
		 MLX5_LOG_NUM_STRIDES - MLX5_MPWQE_LOG_NUM_STRIDES_BASE);
	MLX5_SET(wq, wq, log_wqe_stride_size,
		 MLX5_LOG_STRIDE_SIZE - MLX5_MPWQE_LOG_STRIDE_SZ_BASE);
	mlx5_set_wq(wq, rq->wqes, rq->db, MLX5_LOG_RQ_SIZE,
		    MLX5_LOG_RX_WQE_SIZE);
	err = mlx5_create_obj(nic, &rq->obj, MLX5_CMD_OP_DESTROY_RQ);
	if (err)
		return err;

	in = mlx5_cmd_init(MLX5_CMD_OP_MODIFY_RQ,
			   MLX5_ST_SZ_BYTES(modify_rq_in));
	MLX5_SET(modify_rq_in, in, rqn, rq->obj.id);
	MLX5_SET(modify_rq_in, in, rq_state, MLX5_RQC_STATE_RST);
	MLX5_SET(modify_rq_in, in, ctx.state, MLX5_RQC_STATE_RDY);
	err = mlx5_cmd_exec(nic);
	if (err)
		return err;

	mlx5_post_rx_wqes(rq);
	return 0;
}

static int mlx5_open_channel(struct bpf_nic *nic,
			     struct mlx5_channel __arena *c)
{
	u32 mode = MLX5_CQ_PERIOD_MODE_START_FROM_EQE;
	int err;

	c->frames_done = 0;
	mlx5_eq_update_ci(nic, &c->eq, true);
	err = mlx5_open_cq(nic, &c->tx_cq, c->eq.obj.id, mode,
			   MLX5_TX_CQ_MODERATION_USEC);
	if (err)
		return err;

	if (MLX5_CAP_GEN(mdev, cq_period_start_from_cqe))
		mode = MLX5_CQ_PERIOD_MODE_START_FROM_CQE;
	err = mlx5_open_cq(nic, &c->rx_cq, c->eq.obj.id, mode,
			   MLX5_RX_CQ_MODERATION_USEC);
	if (err)
		return err;

	err = mlx5_open_sq(nic, &c->sq, c->tx_cq.obj.id);
	if (err)
		return err;
	return mlx5_open_rq(nic, &c->rq, c->rx_cq.obj.id);
}

static int mlx5_open_channels(struct bpf_nic *nic)
{
	u32 nr = mdev->num_channels;
	int err;

	for (u32 i = 0; i < nr; i++) {
		err = mlx5_create_eq(nic, &mdev->channels[i].eq, i + 1, 0);
		if (err)
			return err;
	}
	for (u32 i = 0; i < nr; i++) {
		err = mlx5_open_channel(nic, &mdev->channels[i]);
		if (err)
			return err;
	}
	return 0;
}

/* Count the frames that were dropped because an RQ had no room */
static void mlx5_update_missed(struct bpf_nic *nic)
{
	void __arena *in;
	u32 count;

	in = mlx5_cmd_init(MLX5_CMD_OP_QUERY_Q_COUNTER,
			   MLX5_ST_SZ_BYTES(query_q_counter_in));
	MLX5_SET(query_q_counter_in, in, counter_set_id, mdev->q_counter.id);
	if (mlx5_cmd_query(nic, MLX5_ST_SZ_BYTES(query_q_counter_out)))
		return;

	count = MLX5_GET(query_q_counter_out, &mdev->cmd.out, out_of_buffer);
	bpf_nic_rx_missed(nic, count - mdev->out_of_buffer);
	mdev->out_of_buffer = count;
}

/* The ops that sleep */

/* The cards of this driver, for probe() and for the loader */
const u16 pci_vendor = PCI_VENDOR_ID_MELLANOX;
const u16 pci_devices[] = {
	MLX5_DEV_ID_CONNECTX6_DX, MLX5_DEV_ID_CONNECTX7, MLX5_DEV_ID_CONNECTX8,
	MLX5_DEV_ID_BLUEFIELD3, MLX5_DEV_ID_VF,
};

static bool mlx5_is_supported(const struct bpf_nic_hw *hw)
{
	for (u32 i = 0; i < ARRAY_SIZE(pci_devices); i++)
		if (hw->device == pci_devices[i])
			return hw->vendor == pci_vendor;
	return false;
}

SEC("struct_ops.s")
int BPF_PROG(mlx5_probe, struct bpf_nic *nic, const struct bpf_nic_hw *hw)
{
	void __arena *cmdq;
	int err;

	mdev = NULL;
	if (!mlx5_is_supported(hw))
		return -ENODEV;

	heap_init(hw);
	cmdq = dma_alloc(nic, MLX5_ADAPTER_PAGE_SIZE);
	mdev = heap_alloc(sizeof(*mdev));
	if (!cmdq || !mdev)
		return -ENOMEM;

	err = mlx5_start_cmds(nic, cmdq);
	if (err)
		return err;
	err = mlx5_function_enable(nic, hw->device == MLX5_DEV_ID_VF);
	if (err)
		return err;
	err = mlx5_function_open(nic);
	if (err)
		return err;
	err = mlx5_start_events(nic);
	if (err)
		return err;

	err = mlx5_create_resources(nic);
	if (err)
		return err;
	mdev->last_probe_obj = mdev->last_obj;

	err = mlx5_query_vport(nic);
	if (err)
		return err;
	err = mlx5_alloc_channels(nic, hw->max_queues);
	if (err)
		return err;

	return 0;
}

SEC("struct_ops.s")
int BPF_PROG(mlx5_remove, struct bpf_nic *nic)
{
	if (!mdev || !mdev->enabled)
		return 0;

	mlx5_destroy_objs(nic, NULL);
	return mlx5_function_teardown(nic);
}

SEC("struct_ops.s")
int BPF_PROG(mlx5_open, struct bpf_nic *nic)
{
	int err;

	err = mlx5_open_channels(nic);
	if (err)
		return err;

	return 0;
}

SEC("struct_ops.s")
int BPF_PROG(mlx5_close, struct bpf_nic *nic)
{
	return mlx5_destroy_objs(nic, mdev->last_probe_obj);
}

SEC("struct_ops.s")
int BPF_PROG(mlx5_service, struct bpf_nic *nic)
{
	u64 now = bpf_ktime_get_ns();

	mlx5_poll_eq(nic, &mdev->pages_eq, false);

	if (now >= mdev->next_health_poll) {
		mdev->next_health_poll = now + MLX5_HEALTH_POLL_NS;
		if (mlx5_has_fatal_error(nic))
			mdev->lost = true;
		/* Note the last heartbeat. Only a slow command checks it. */
		mlx5_poll_heartbeat(nic);
		mlx5_update_missed(nic);
	}

	if (mdev->lost)
		return -ENETRESET;
	return 0;
}

SEC(".struct_ops.link")
struct bpf_nic_ops driver = {
	.probe		= (void *)mlx5_probe,
	.remove		= (void *)mlx5_remove,
	.open		= (void *)mlx5_open,
	.close		= (void *)mlx5_close,
	.service	= (void *)mlx5_service,
	.xmit		= (void *)mlx5_xmit,
	.tx_flush	= (void *)mlx5_tx_flush,
	.poll		= (void *)mlx5_poll,
	.irq_enable	= (void *)mlx5_irq_enable,
};
