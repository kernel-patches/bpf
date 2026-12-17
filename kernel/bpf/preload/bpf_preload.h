/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _BPF_PRELOAD_H
#define _BPF_PRELOAD_H

#include <linux/list.h>

struct bpf_link;
struct bpf_map;
struct module;

struct bpf_preload_info {
	char link_name[16];
	struct bpf_link *link;
};

struct bpf_preload_ops {
	int (*preload)(struct bpf_preload_info *);
	struct module *owner;
};
extern struct bpf_preload_ops *bpf_preload_ops;
#define BPF_PRELOAD_LINKS 2

/*
 * Map entry filled by bpf_preload_map_ops->preload() for bpffs pinning.
 * @map_name must be a NUL-terminated single-component name; NULL @map entries
 * are skipped. @map is a borrowed pointer: bpffs takes its own uref via
 * bpf_map_inc_with_uref() and never puts the provider's reference.
 */
struct bpf_preload_map_info {
	char map_name[32];
	struct bpf_map *map;
};

/*
 * Provider of maps pinned into newly mounted init_user_ns bpffs instances.
 * @preload receives a zeroed array of @num_maps entries while holding an
 * internal mutex and sb->s_umount, so it must not register/unregister
 * providers, mount bpffs, or take locks held across unregistration. Both the
 * ops struct and any returned maps must remain valid until
 * bpf_preload_maps_unregister() returns.
 */
struct bpf_preload_map_ops {
	struct list_head list;
	int (*preload)(struct bpf_preload_map_info *);
	struct module *owner;
	unsigned int num_maps;
};
void bpf_preload_maps_register(struct bpf_preload_map_ops *ops);
void bpf_preload_maps_unregister(struct bpf_preload_map_ops *ops);
#endif
