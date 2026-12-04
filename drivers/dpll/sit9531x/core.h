/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SiTime SiT9531x DPLL core driver
 *
 * Copyright (C) 2026 SiTime Corp.
 * Author: Ali Rouhi <arouhi@sitime.com>
 * Author: Oleg Zadorozhnyi <Oleg.Zadorozhnyi@devoxsoftware.com>
 *
 * Device structure, register access helpers, and core function
 * declarations.
 */

#ifndef _SIT9531X_CORE_H
#define _SIT9531X_CORE_H

#include <linux/gpio/consumer.h>
#include <linux/i2c.h>
#include <linux/kthread.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/regmap.h>
#include <linux/types.h>

#include "regs.h"

#define SIT9531X_NUM_PLLS		4
#define SIT9531X_MAX_INPUTS		8
#define SIT9531X_NUM_INPUT_PAIRS	(SIT9531X_MAX_INPUTS / 2)
#define SIT9531X_MAX_OUTPUTS		12
/* Output phase-adjust range advertised to the core, +/-1 ms in ps */
#define SIT9531X_OUT_PHASE_ADJ_MAX_PS	1000000000
/*
 * Output rates of the datasheet, Table 6: continuous up to 800 MHz, above it
 * 61.44 MHz times 15, 20, 24, 30, 32, 40 or 48.
 */
#define SIT9531X_OUT_FREQ_CONT_MAX_HZ	800000000ULL
#define SIT9531X_OUT_FREQ_STEP_HZ	61440000ULL
#define SIT9531X_OUT_FREQ_MAX_HZ	(SIT9531X_OUT_FREQ_STEP_HZ * 48)
/* Datasheet Table 6: a single-ended (LVCMOS) output runs up to 250 MHz */
#define SIT9531X_OUT_FREQ_CMOS_MAX_HZ	250000000ULL
/*
 * INTSYNC, the inter-PLL sync line, is two pins: an input pin on the PLL that
 * locks to it, numbered after the inputs and the xtal, and an output pin on the
 * PLL that drives it, numbered after the outputs.
 */
#define SIT9531X_INTSYNC_PIN_ID		(SIT9531X_MAX_INPUTS + 1)
#define SIT9531X_INTSYNC_OUT_PIN_ID	SIT9531X_MAX_OUTPUTS
#define SIT9531X_STATUS_POLL_MS		500
/* TSTART: no I2C access is valid until 10 ms after the supplies are up */
#define SIT9531X_START_US		10000
/*
 * Consecutive polls with no answer after which the poll period stops doubling:
 * eight periods, 4 s.
 */
#define SIT9531X_POLL_STRETCH_MAX	3

/* routed_ref value when the PLL is fed no registered input */
#define SIT9531X_REF_INVALID		0xFF

/* SiTime IEEE OUI for EUI-64 generation */
#define SIT9531X_OUI			0x0090C2FFFEULL

struct sit9531x_dpll;

/*
 * struct sit9531x_chip_info - chip variant identification
 * @id: variant ID byte read from the device
 * @num_inputs: number of input clock pins
 * @num_outputs: number of output clock pins
 * @name: variant name
 * @clkout_map: physical slot of each output index
 */
struct sit9531x_chip_info {
	u8		id;
	u8		num_inputs;
	u8		num_outputs;
	const char	*name;
	const u8	*clkout_map;
};

/*
 * enum sit9531x_signal_mode - input signal electrical mode
 * @SIT9531X_MODE_SE: single-ended
 * @SIT9531X_MODE_DE: differential
 */
enum sit9531x_signal_mode {
	SIT9531X_MODE_SE = 0,
	SIT9531X_MODE_DE,
};

/*
 * struct sit9531x_ref - input reference state
 * @freq: configured frequency in Hz
 * @enabled: input receiver is on
 * @off_pending: receiver gate-off to retry while no PLL claims the input
 * @pll_mask: PLLs that list this input and select by priority, or that may
 *   use it on manual input select (bit 0 = PLLA)
 * @los: clock monitor reports loss of signal
 * @qual_fail: clock monitor reports frequency drift while the input has signal
 * @sig_mode: signal mode of the input pair, read from CLKINx_INPUT_MODE at
 *   probe and on resume
 */
struct sit9531x_ref {
	u64		freq;
	bool		enabled;
	bool		off_pending;
	u8		pll_mask;
	bool		los;
	bool		qual_fail;
	enum sit9531x_signal_mode	sig_mode;
};

/*
 * struct sit9531x_out - output state
 * @freq: output frequency in Hz
 * @enabled: output is driving, not forced into Hi-Z
 * @cmos: single-ended; the CMOS pad Hi-Z pairs apply, not the differential one
 * @state_stale: cached mute state must be read back before it is reported
 * @ntf_pending: pin change not yet notified; the poll notifies once the state
 *   is read
 * @part_muted: single-ended with one pad forced and the other not, where
 *   @hiz_mask and @hiz_state do not keep the forced pad forced; reported as
 *   driven. The driver's mute forces both pads.
 * @hiz_mask: bit per Hi-Z pair, the MASK bit an unmute writes back; read at
 *   probe and on resume, unless the output is muted both before and after
 *   the resume. On an output muted at that read, a pair forced to Hi-Z is
 *   taken as the mute, also one an earlier binding set, and its bit is
 *   cleared, so that an unmute drives the pair
 * @hiz_state: bit per Hi-Z pair, the STATE bit an unmute writes back
 * @routed: mapped to @pll_idx by the loaded configuration; an output
 *   unrouted at probe has no pin
 * @pll_idx: PLL driving this output (0-3)
 * @phase_stale: programmed delay may differ from @phase_adj
 * @phase_none: the last delay read found no valid Fvco on the PLL, so the
 *   output has no delay value and the getter leaves the attribute out; a
 *   delay or rate request that finds an Fvco clears it
 * @phase_armed: non-zero in-range delay programmed; a rate change re-times it
 * @phase_adj: realized delay in whole VCO cycles plus 30 ps steps, in the
 *   form nearer to zero; an out-of-range profile delay is held as the
 *   positive decode
 * @retime_pending: delay not yet applied, after a rate change or with its
 *   small-change update still to be issued; the poll applies @retime_ps
 * @retime_ps: delay to apply while @retime_pending
 */
struct sit9531x_out {
	u64		freq;
	bool		enabled;
	bool		cmos;
	bool		state_stale;
	bool		ntf_pending;
	bool		part_muted;
	u8		hiz_mask;
	u8		hiz_state;
	bool		routed;
	u8		pll_idx;
	s64		phase_adj;
	bool		phase_armed;
	bool		phase_stale;
	bool		phase_none;
	bool		retime_pending;
	s32		retime_ps;
};

/*
 * struct sit9531x_chan - per-PLL channel state
 * @active: PLL reached its active state; an unused PLL never does and its
 *   loss-of-lock bit stays clear
 * @locked: PLL is active and its outer loop reports lock
 * @stale: last state read failed; the fields hold an earlier sample, or
 *   part of a new one, and are not reported
 * @intsync_dropped: driver turned INTSYNC off after this sample; a lock to
 *   INTSYNC in it is not trusted
 * @mode: 0 = sync (outer loop enabled), 1 = free-run
 * @routed_ref: input the device routes to the PLL, as a logical index
 *   (INTSYNC: SIT9531X_INTSYNC_PIN_ID); SIT9531X_REF_INVALID if none
 * @inner_lol: inner loop loss of lock
 * @ho_freeze: holdover freeze active
 * @ho_valid: holdover memory holds a valid estimate
 * @manual_input: PLL uses its manual input select (pins or
 *   GPIO_INPUT_FUNC_CTRL5..8), which table writes do not change; reported
 *   as MANUAL
 * @manual_ref: logical input of a manual PLL: the register choice, else the
 *   input it last tracked; SIT9531X_REF_INVALID if unknown; its receiver
 *   stays claimed for the PLL
 * @manual_any: manual PLL whose input the driver cannot tell from the
 *   registers (select pins or the indirect choice); every receiver stays
 *   claimed for it
 * @ho_release_pending: forced holdover not yet released
 * @ho_kept: forced holdover left set by the driver for an empty table
 * @live_top: highest-priority listed source with signal at the last poll,
 *   or SIT9531X_PRIO_SRC_NONE; a change while the PLL tracks no source
 *   rewrites the table
 * @reselect_armed: the next poll rewrites the table of a PLL in holdover
 *   while a listed source has signal; set at probe, on resume, when a PLL
 *   that tracked a reference is found frozen and when @stall_polls reaches
 *   SIT9531X_RESELECT_STALL_POLLS doubled @stall_shift times
 * @tracked: a poll saw the PLL track a reference since its table was last
 *   latched
 * @stall_polls: polls that found the PLL frozen with @live_top unchanged
 *   since its table was last latched; cleared at each latch, when a poll sees
 *   the PLL track or finds @live_top changed, at probe and on resume
 * @stall_shift: doublings of the stall count, one per re-select it arms, up
 *   to SIT9531X_RESELECT_STALL_SHIFT_MAX; cleared when a poll sees the PLL
 *   track, when @live_top changes, at probe and on resume
 * @flush_pending: output divider realignment flush not yet triggered after
 *   a rate or delay commit
 * @table_pending: priority table partly written or not latched; the PLL
 *   stays in forced holdover
 * @table_back: table reported and to be rewritten while @table_pending
 * @key_pending: debug key of the PLL page not locked again
 * @tap_pending: debug taps not restored after a phase-offset read
 * @tap_write_code: tap selection to restore while @tap_pending
 * @tap_read_code: readback selection to restore while @tap_pending
 * @prio_srcs: cached priority table, a source code per slot
 * @prio_last: first slot of each source plus one, 0 if absent
 * @prio_mask: bit per canonical source in the priority table read back
 *   from hardware
 * @lane_code: code the table last listed each canonical source by; a
 *   differential pair may be listed by its N-lane code, and a table write
 *   keeps it
 * @lane_known: bit per canonical source that has a @lane_code
 * @cfg_prio: configured priority of each canonical source, listed or not;
 *   the table is built from it
 * @cfg_known: bit per canonical source that has a @cfg_prio
 * @seen_srcs: table last written or read into @cfg_prio; a read-back that
 *   differs reloads @cfg_prio from hardware
 * @seen_valid: @seen_srcs holds a table
 */
struct sit9531x_chan {
	bool		active;
	bool		locked;
	bool		stale;
	bool		intsync_dropped;
	u8		mode;
	u8		routed_ref;
	bool		inner_lol;
	bool		ho_freeze;
	bool		ho_valid;
	bool		manual_input;
	u8		manual_ref;
	bool		manual_any;
	bool		ho_release_pending;
	bool		ho_kept;
	u8		live_top;
	bool		reselect_armed;
	bool		tracked;
	u16		stall_polls;
	u8		stall_shift;
	bool		flush_pending;
	bool		table_pending;
	u8		table_back[SIT9531X_PRIO_MAX_SLOTS];
	bool		key_pending;
	bool		tap_pending;
	u8		tap_write_code;
	u8		tap_read_code;
	u8		prio_srcs[SIT9531X_PRIO_MAX_SLOTS];
	u8		prio_last[SIT9531X_PRIO_NUM_SRC];
	u16		prio_mask;
	u8		lane_code[SIT9531X_PRIO_NUM_SRC];
	u16		lane_known;
	u8		cfg_prio[SIT9531X_PRIO_NUM_SRC];
	u16		cfg_known;
	u8		seen_srcs[SIT9531X_PRIO_MAX_SLOTS];
	bool		seen_valid;
};

/*
 * struct sit9531x_dev - SiT9531x device instance
 * @info: chip variant info
 * @dev: parent device
 * @client: I2C client backing @regmap
 * @regmap: the 256-byte register window
 * @dplls: registered DPLL devices
 * @multiop_lock: serializes multi-register operations
 * @page_lock: held across a page select and its transfer; nests inside
 *   @multiop_lock
 * @page: current page, -1 when unknown
 * @ref: input reference states
 * @out: output states
 * @chan: per-PLL channel states
 * @xtal_freq: crystal frequency in Hz
 * @kworker: poll worker
 * @work: poll work
 * @poll_fails: consecutive failed polls, up to SIT9531X_POLL_STRETCH_MAX;
 *   each doubles the period
 * @clock_id: clock identifier, from the die ID or the I2C bus and address
 * @clock_id_node: entry in the list of the clock ids of the bound parts
 * @reset_gpio: optional reset line, NULL if absent
 * @irq: optional INTRB IRQ, 0 if not wired
 * @intsync_src: PLL sourcing INTSYNC, or -1
 * @intsync_partial: @intsync_src holds part of the source pattern, or the whole
 *   pattern under a clear global enable; not reported as the source. A
 *   readback keeps it over a scan that finds the whole pattern enabled on the
 *   same PLL, as the page reads the same whether the pattern was latched or not
 * @intsync_conflict: more than one PLL page holds the source pattern
 * @intsync_foreign: global enable set with no page holding the pattern
 * @intsync_stale: @intsync_src must be read back before use
 * @intsync_ntf_pending: the poll must send a source pin notification
 * @irq_ack_fails: consecutive failed INTRB acknowledgements
 * @fvco_band_warned: bit per PLL warned for Fref * DIVN outside its VCO
 *   band; written under @multiop_lock
 * @loops_open: output loops not yet re-locked
 * @bank_pending: output divider bank update still to be issued
 * @outsys_key_pending: output-system debug key not closed
 * @intsync_key_pending: bit per PLL whose EXT page debug key is not closed
 * @flush_ctrl_pending: @flush_ctrl still to be written back
 * @flush_ctrl: trigger register value to restore
 * @flush_arm_pending: bit per PLL whose flush enable is still to be restored
 * @flush_armed: of those, the PLLs the profile arms
 */
struct sit9531x_dev {
	struct device			*dev;
	struct i2c_client		*client;
	struct regmap			*regmap;
	const struct sit9531x_chip_info	*info;
	/* Serializes multi-register sequences */
	struct mutex			multiop_lock;
	/* Serializes a page select and its transfer */
	struct mutex			page_lock;
	int				page;

	u8			irq_ack_fails;
	u8			fvco_band_warned;
	struct sit9531x_ref	ref[SIT9531X_MAX_INPUTS + 1]; /* +1 for xtal */
	struct sit9531x_out	out[SIT9531X_MAX_OUTPUTS];
	struct sit9531x_chan	chan[SIT9531X_NUM_PLLS];
	u32			xtal_freq;

	struct list_head	dplls;

	struct kthread_worker		*kworker;
	struct kthread_delayed_work	work;
	u8				poll_fails;

	u64			clock_id;
	struct list_head	clock_id_node;

	struct gpio_desc	*reset_gpio;
	int			irq;

	s8			intsync_src;
	bool			intsync_partial;
	bool			intsync_conflict;
	bool			intsync_foreign;
	bool			intsync_stale;
	bool			intsync_ntf_pending;

	bool			loops_open;
	bool			bank_pending;
	bool			outsys_key_pending;
	u8			intsync_key_pending;
	bool			flush_ctrl_pending;
	u8			flush_ctrl;
	u8			flush_arm_pending;
	u8			flush_armed;
};

int sit9531x_read_u8(struct sit9531x_dev *sitdev, unsigned int reg,
		     u8 *val);
int sit9531x_write_u8(struct sit9531x_dev *sitdev, unsigned int reg,
		      u8 val);
int sit9531x_read_pll_u8(struct sit9531x_dev *sitdev, u8 pll_idx,
			 u8 offset, u8 *val);
int sit9531x_write_pll_u8(struct sit9531x_dev *sitdev, u8 pll_idx,
			  u8 offset, u8 val);
int sit9531x_update_pll_u8(struct sit9531x_dev *sitdev, u8 pll_idx,
			   u8 offset, u8 mask, u8 val);

int sit9531x_input_disable(struct sit9531x_dev *sitdev, u8 index);
int sit9531x_input_enable(struct sit9531x_dev *sitdev, u8 index);

bool sit9531x_input_prio_present(struct sit9531x_dev *sitdev,
				 u8 pll_idx, u8 input_idx);
int sit9531x_input_prio_set(struct sit9531x_dev *sitdev, u8 pll_idx,
			    u8 input_idx, u8 prio);
int sit9531x_input_prio_get(struct sit9531x_dev *sitdev, u8 pll_idx,
			    u8 input_idx, u8 *prio);
int sit9531x_input_prio_remove(struct sit9531x_dev *sitdev, u8 pll_idx,
			       u8 input_idx);
int sit9531x_input_prio_add(struct sit9531x_dev *sitdev, u8 pll_idx,
			    u8 input_idx);

int sit9531x_output_disable(struct sit9531x_dev *sitdev, u8 index);
int sit9531x_output_enable(struct sit9531x_dev *sitdev, u8 index);
int sit9531x_output_state_refresh(struct sit9531x_dev *sitdev,
				  u8 out_idx);

int sit9531x_output_freq_set(struct sit9531x_dev *sitdev, u8 out_idx,
			     u8 pll_idx, u64 frequency);
int sit9531x_output_freq_get(struct sit9531x_dev *sitdev, u8 out_idx,
			     u64 *frequency);

int sit9531x_output_phase_read(struct sit9531x_dev *sitdev, u8 out_idx,
			       s64 *phase_ps, bool *beyond);
int sit9531x_output_phase_adjust_set(struct sit9531x_dev *sitdev,
				     u8 out_idx, s32 phase_ps);

/*
 * Return the PLL driving INTSYNC with a complete source configuration, or -1.
 * Caller must hold sitdev->multiop_lock.
 */
static inline s8 sit9531x_intsync_owner(const struct sit9531x_dev *sitdev)
{
	return sitdev->intsync_partial ? -1 : sitdev->intsync_src;
}

int sit9531x_intsync_enable(struct sit9531x_dev *sitdev, u8 src_pll_idx,
			    bool *rollback_failed, bool *touched);
int sit9531x_intsync_disable(struct sit9531x_dev *sitdev, u8 src_pll_idx,
			     bool *owner_kept, bool *touched);
int sit9531x_intsync_src_detect(struct sit9531x_dev *sitdev);
int sit9531x_intsync_readback(struct sit9531x_dev *sitdev);
int sit9531x_intsync_refresh(struct sit9531x_dev *sitdev);
bool sit9531x_intsync_driven(const struct sit9531x_dev *sitdev);

int sit9531x_chan_routed_ref_read(struct sit9531x_dev *sitdev, u8 pll_idx,
				  u8 *ref);
int sit9531x_input_mon_fetch(struct sit9531x_dev *sitdev);
int sit9531x_phase_offset_read(struct sit9531x_dev *sitdev, u8 pll_idx,
			       s64 *phase_offset);

static inline u8 sit9531x_pll_page(u8 pll_idx)
{
	return SIT9531X_PAGE_PLLA + pll_idx;
}

/*
 * Input index 2n is the P lane and 2n + 1 the N lane of pair n; index
 * SIT9531X_MAX_INPUTS is the XO.
 */

static inline u8 sit9531x_input_pair(u8 index)
{
	return index >> 1;
}

static inline bool sit9531x_input_is_n(u8 index)
{
	return index & 1;
}

static inline u8 sit9531x_input_hw_src(u8 index)
{
	if (index == SIT9531X_MAX_INPUTS)
		return SIT9531X_PRIO_SRC_OCXO;
	if (index == SIT9531X_INTSYNC_PIN_ID)
		return SIT9531X_PRIO_SRC_INTSYNC;
	if (sit9531x_input_is_n(index))
		return SIT9531X_PRIO_SRC_N_BASE + sit9531x_input_pair(index);
	return sit9531x_input_pair(index);
}

static inline u8 sit9531x_hw_src_input(u8 src)
{
	if (src < SIT9531X_NUM_INPUT_PAIRS)
		return src * 2;
	if (src == SIT9531X_PRIO_SRC_OCXO)
		return SIT9531X_MAX_INPUTS;
	if (src == SIT9531X_PRIO_SRC_INTSYNC)
		return SIT9531X_INTSYNC_PIN_ID;
	if (src >= SIT9531X_PRIO_SRC_N_BASE &&
	    src < SIT9531X_PRIO_SRC_N_BASE + SIT9531X_NUM_INPUT_PAIRS)
		return (src - SIT9531X_PRIO_SRC_N_BASE) * 2 + 1;
	return SIT9531X_REF_INVALID;
}

static inline bool sit9531x_prio_src_usable(u8 src)
{
	return sit9531x_hw_src_input(src) != SIT9531X_REF_INVALID;
}

static inline const struct sit9531x_ref *
sit9531x_ref_state_get(const struct sit9531x_dev *sitdev, u8 index)
{
	return &sitdev->ref[index];
}

static inline const struct sit9531x_out *
sit9531x_out_state_get(const struct sit9531x_dev *sitdev, u8 index)
{
	return &sitdev->out[index];
}

static inline const struct sit9531x_chan *
sit9531x_chan_state_get(const struct sit9531x_dev *sitdev, u8 pll_idx)
{
	return &sitdev->chan[pll_idx];
}

static inline bool sit9531x_chan_tracking(const struct sit9531x_chan *chan)
{
	return chan->locked && !chan->inner_lol && !chan->mode &&
	       !chan->ho_freeze && !chan->stale;
}

#endif /* _SIT9531X_CORE_H */
