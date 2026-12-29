// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2026 Yongzhen Ren
 */

#include "vmlinux.h"
#include "hid_bpf.h"
#include "hid_bpf_helpers.h"
#include <bpf/bpf_tracing.h>

#define VID_BOSE		0x05A7
#define PID_BOSE_QC_2_HP	0x4083
#define BOSE_RDESC_SIZE		176
#define PLAY_INPUT_ITEM_OFFSET	42

HID_BPF_CONFIG(
	HID_DEVICE(BUS_USB, HID_GROUP_GENERIC, VID_BOSE, PID_BOSE_QC_2_HP)
);

/*
 * Bose QuietComfort Headphones (2nd Gen) in USB mode (05a7:4083) expose a
 * 176-byte Consumer Control + Telephony HID report descriptor on interface 1
 * (verified on bcdDevice 31.45 with Report ID 0x01 and 31.57 with 0x11).
 *
 * When pressing the headset's Play/Pause button:
 * - Pausing emits Play/Pause (0x0c00cd) = 1 followed ~1-8 ms later by 0.
 * - Resuming emits Play (0x0c00b0) = 1 without a matching release report,
 *   leaving KEY_PLAY stuck pressed until another button sends a new report.
 *   Under compositors that auto-repeat XF86AudioPlay (e.g. KDE Plasma
 *   Wayland), this causes rapid play/pause toggling.
 *
 * hid-recorder confirms that subsequent reports for other buttons (Volume Up,
 * Volume Down, Play/Pause, Next, Previous) all have bit 4 (Play) cleared to 0,
 * so marking this field Relative does not cause spurious KEY_PLAY events.
 * The headset has no physical Fast Forward/Rewind buttons (double-/triple-tap
 * emit Scan Next/Previous Track in the separate 0x81 0x02 field at 24..25),
 * so converting the shared 4-bit field (Play, Pause, Fast Forward, Rewind)
 * has no functional downside.
 *
 * Relevant Consumer Control portion of the original 176-byte descriptor
 * (bcdDevice 31.57; offset 7 is 0x01 on bcdDevice 31.45):
 *
 * 0x05, 0x0c,        // Usage Page (Consumer Devices)          0
 * 0x09, 0x01,        // Usage (Consumer Control)               2
 * 0xa1, 0x01,        // Collection (Application)               4
 * 0x85, 0x11,        //  Report ID (17)                        6
 * 0x15, 0x00,        //  Logical Minimum (0)                   8
 * 0x25, 0x01,        //  Logical Maximum (1)                  10
 * 0x09, 0xcd,        //  Usage (Play/Pause)                   12
 * 0x09, 0xb5,        //  Usage (Scan Next Track)              14
 * 0x09, 0xb6,        //  Usage (Scan Previous Track)          16
 * 0x09, 0xb7,        //  Usage (Stop)                         18
 * 0x75, 0x01,        //  Report Size (1)                      20
 * 0x95, 0x04,        //  Report Count (4)                     22
 * 0x81, 0x02,        //  Input (Data,Var,Abs)                 24
 * 0x15, 0x00,        //  Logical Minimum (0)                  26
 * 0x25, 0x01,        //  Logical Maximum (1)                  28
 * 0x09, 0xb0,        //  Usage (Play)                         30
 * 0x09, 0xb1,        //  Usage (Pause)                        32
 * 0x09, 0xb3,        //  Usage (Fast Forward)                 34
 * 0x09, 0xb4,        //  Usage (Rewind)                       36
 * 0x75, 0x01,        //  Report Size (1)                      38
 * 0x95, 0x04,        //  Report Count (4)                     40
 * 0x81, 0x22,        //  Input (Data,Var,Abs,NoPref)          42 (data byte 43 -> 0x06)
 * 0x15, 0x00,        //  Logical Minimum (0)                  44
 * 0x25, 0x01,        //  Logical Maximum (1)                  46
 * 0x09, 0xe9,        //  Usage (Volume Up)                    48
 * 0x09, 0xea,        //  Usage (Volume Down)                  50
 * 0x75, 0x01,        //  Report Size (1)                      52
 * 0x95, 0x02,        //  Report Count (2)                     54
 * 0x81, 0x02,        //  Input (Data,Var,Abs)                 56
 * 0x09, 0xe2,        //  Usage (Mute)                         58
 * 0x75, 0x01,        //  Report Size (1)                      60
 * 0x95, 0x01,        //  Report Count (1)                     62
 * 0x81, 0x06,        //  Input (Data,Var,Rel)                 64
 * 0x75, 0x01,        //  Report Size (1)                      66
 * 0x95, 0x05,        //  Report Count (5)                     68
 * 0x81, 0x01,        //  Input (Cnst,Arr,Abs)                 70
 * 0xc0,              // End Collection                        72
 *
 * Changing item at offset 42, data byte 43 from 0x22 to 0x06 (Data,Var,Rel,
 * also clearing NoPreferred to match Mute at offsets 64..65) instructs
 * hid-input to synthesize a key-release event immediately after each press.
 */

SEC(HID_BPF_RDESC_FIXUP)
int BPF_PROG(hid_rdesc_fixup_bose_qc2, struct hid_bpf_ctx *hctx)
{
	__u8 *data = hid_bpf_get_data(hctx, 0 /* offset */,
				      HID_MAX_DESCRIPTOR_SIZE);

	if (!data)
		return 0; /* EPERM check */

	if (hctx->size == BOSE_RDESC_SIZE &&
	    data[PLAY_INPUT_ITEM_OFFSET] == 0x81 &&
	    data[PLAY_INPUT_ITEM_OFFSET + 1] == 0x22)
		data[PLAY_INPUT_ITEM_OFFSET + 1] = 0x06;

	return 0;
}

HID_BPF_OPS(bose_qc2_hp) = {
	.hid_rdesc_fixup = (void *)hid_rdesc_fixup_bose_qc2,
};

SEC("syscall")
int probe(struct hid_bpf_probe_args *ctx)
{
	/*
	 * Only apply to interface 1 (176-byte Consumer Control descriptor),
	 * not interface 0 (126-byte vendor HID descriptor).
	 */
	if (ctx->rdesc_size == BOSE_RDESC_SIZE &&
	    ctx->rdesc[PLAY_INPUT_ITEM_OFFSET] == 0x81 &&
	    ctx->rdesc[PLAY_INPUT_ITEM_OFFSET + 1] == 0x22)
		ctx->retval = 0;
	else
		ctx->retval = -EINVAL;

	return 0;
}

char _license[] SEC("license") = "GPL";
