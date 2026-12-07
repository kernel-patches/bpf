# SPDX-License-Identifier: GPL-2.0
# Build each NIC driver in BPF into a binary that loads it:
#
#   igb.bpf.c --> igb.bpf.o --> igb.bpf.o.skel --+--> bpf_nic_igb
#                                       load.c --+
#
# make -C drivers/net/bpf_nic/progs [OUTPUT=dir] [CLANG=clang] [CROSS_COMPILE=]
srctree := $(abspath ../../../..)
out := $(abspath $(or $(OUTPUT),.))
tools := $(out)/bpftool/bootstrap

CC := $(CROSS_COMPILE)gcc
CLANG ?= clang

INCLUDES := -I$(tools)/libbpf/include -I$(srctree)/tools/include/uapi
BPF_CFLAGS := --target=bpfel -mcpu=v4 -O2 -g -Wall -Werror -Wno-gnu \
	-fno-builtin -fno-jump-tables -fno-strict-aliasing $(INCLUDES) \
	-iquote $(srctree)/drivers/net -iquote $(srctree)/include \
	-idirafter /usr/include/$(shell uname -m)-linux-gnu

all: $(patsubst %.bpf.c,$(out)/bpf_nic_%,$(wildcard *.bpf.c))

$(out)/%.bpf.o: %.bpf.c $(wildcard *.[ch]) ../ops.h | $(tools)/bpftool
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(out)/bpf_nic_%: $(out)/%.bpf.o load.c
	$(tools)/bpftool gen skeleton -L $< name drv > $<.skel
	$(CC) $(CFLAGS) -O2 -Wall -I$(srctree)/tools/include $(INCLUDES) \
		-DSKEL='"$<.skel"' load.c $(LDFLAGS) -o $@

# bpftool runs on the host. Keep the flags of the target away from it.
MAKEOVERRIDES :=
$(tools)/bpftool:
	mkdir -p $(@D)
	CFLAGS= LDFLAGS= $(MAKE) -C $(srctree)/tools/bpf/bpftool \
		OUTPUT=$(out)/bpftool/ SKIP_CRYPTO=1 bootstrap

clean:
	rm -rf $(out)/*.bpf.o* $(out)/bpf_nic_* $(out)/bpftool

.PHONY: all clean
.SECONDARY:
