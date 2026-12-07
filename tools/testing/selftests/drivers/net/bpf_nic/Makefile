# SPDX-License-Identifier: GPL-2.0

TEST_PROGS := bpf_nic.sh

TEST_GEN_FILES := \
	bpf_nic_bad_probe \
	bpf_nic_buggy \
	bpf_nic_igb \
# end of TEST_GEN_FILES

TEST_INCLUDES := \
	$(wildcard ../../../net/lib/sh/*.sh) \
	../../../net/lib.sh \
# end of TEST_INCLUDES

EXTRA_CLEAN = $(OUTPUT)/*.bpf.o* $(OUTPUT)/bpftool

include ../../../lib.mk

export CLANG ?= clang
PROGS := $(top_srcdir)/drivers/net/bpf_nic/progs

# The Makefile of the drivers builds them all, and bpftool with the first one
$(TEST_GEN_FILES): $(wildcard *.c $(PROGS)/*.[ch] $(PROGS)/../ops.h)
	$(MAKE) -C $(PROGS) CC="$(CC)" OUTPUT=$(@D) VPATH=$(CURDIR) $@

.NOTPARALLEL:
