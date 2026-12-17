# SPDX-License-Identifier: GPL-2.0

LIBBPF_INCLUDE = $(srctree)/tools/lib

obj-$(CONFIG_BPF_PRELOAD_UMD) += bpf_preload.o
CFLAGS_bpf_preload_kern.o += -I$(LIBBPF_INCLUDE)
bpf_preload-objs += bpf_preload_kern.o

obj-$(CONFIG_BPF_PRELOAD_OOMD_REACTIVE) += bpf_preload_oomd_reactive.o
CFLAGS_bpf_preload_oomd_reactive.o += -I$(LIBBPF_INCLUDE)

obj-$(CONFIG_BPF_PRELOAD_OOMD_THRESHOLD) += bpf_preload_oomd_threshold.o
CFLAGS_bpf_preload_oomd_threshold.o += -I$(LIBBPF_INCLUDE)

obj-$(CONFIG_BPF_PRELOAD_OOMD_PSI) += bpf_preload_oomd_psi.o
CFLAGS_bpf_preload_oomd_psi.o += -I$(LIBBPF_INCLUDE)
