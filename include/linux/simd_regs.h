/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SIMD_REGS_H
#define _LINUX_SIMD_REGS_H

#include <linux/errno.h>
#include <linux/types.h>

/**
 * arch_read_user_simd_reg - Read one of the current task's user SIMD registers
 * @regno: architecture-defined SIMD register number
 * @dst: destination buffer, at least @len bytes
 * @len: architecture-defined number of bytes to read
 *
 * Copy the low-order @len bytes of the register's in-memory representation.
 * Aliases such as XMM, YMM and ZMM share a register number. Each architecture
 * defines the register numbers, supported lengths and CPU requirements.
 * Validate the request before writing. Leave @dst untouched on error.
 *
 * The caller must be handling a user breakpoint or return probe for the
 * current task, with interrupts enabled. A probe on kernel code is not
 * a valid caller: the task may be in the middle of restoring user state.
 *
 * Return: number of bytes written on success, -EINVAL for an invalid
 * register or length, -EAGAIN if user state cannot be read on this
 * call, or -EOPNOTSUPP when the architecture has no implementation.
 */
#ifdef CONFIG_HAVE_USER_SIMD_REG_ACCESS
int arch_read_user_simd_reg(u32 regno, void *dst, u32 len);
#else
static inline int arch_read_user_simd_reg(u32 regno, void *dst, u32 len)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* _LINUX_SIMD_REGS_H */
