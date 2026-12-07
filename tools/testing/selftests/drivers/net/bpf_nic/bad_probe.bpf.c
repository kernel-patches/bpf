// SPDX-License-Identifier: GPL-2.0
/* igb with too little memory. Its probe() fails half way. */
#define HEAP_END	(HEAP_START + BIT(20))
#include "bpf_nic/progs/igb.bpf.c"
