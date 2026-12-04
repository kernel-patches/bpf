// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <errno.h>
#include <bpf/bpf_tracing.h>
#include "bpf_kfuncs.h"
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

__u32 monitored_pid;

const char xattr_foo[] = "security.bpf.foo";
const char xattr_bar[] = "security.bpf.bar";
char value_bar[] = "world";

char mkdir_value[32];
char link_value[32];
int mkdir_ret = -1;
int link_ret = -1;
int set_acl_ret = -1;
int remove_acl_ret = -1;
int file_setattr_ret = -1;

static bool monitored(void)
{
	return bpf_get_current_pid_tgid() >> 32 == monitored_pid;
}

static int read_dir_foo(struct inode *dir, char *value, __u32 size)
{
	struct bpf_dynptr value_ptr;

	bpf_dynptr_from_mem(value, size, 0, &value_ptr);
	return bpf_get_inode_xattr(dir, xattr_foo, &value_ptr);
}

static int set_bar(struct dentry *dentry)
{
	struct bpf_dynptr value_ptr;

	bpf_dynptr_from_mem(value_bar, sizeof(value_bar), 0, &value_ptr);
	return bpf_set_dentry_xattr(dentry, xattr_bar, &value_ptr, 0);
}

SEC("lsm.s/inode_mkdir")
int BPF_PROG(test_inode_mkdir, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, umode_t mode)
{
	if (monitored())
		mkdir_ret = read_dir_foo(dir, mkdir_value, sizeof(mkdir_value));
	return 0;
}

SEC("lsm.s/inode_link")
int BPF_PROG(test_inode_link, struct mnt_idmap *idmap, struct dentry *old_dentry,
	     struct inode *dir, struct dentry *new_dentry)
{
	if (monitored())
		link_ret = read_dir_foo(dir, link_value, sizeof(link_value));
	return 0;
}

/* The verifier calls the _locked setters on these three hooks. */
SEC("lsm.s/inode_set_acl")
int BPF_PROG(test_inode_set_acl, struct mnt_idmap *idmap, struct dentry *dentry,
	     const char *acl_name, struct posix_acl *kacl)
{
	if (monitored())
		set_acl_ret = set_bar(dentry);
	return 0;
}

SEC("lsm.s/inode_remove_acl")
int BPF_PROG(test_inode_remove_acl, struct mnt_idmap *idmap, struct dentry *dentry,
	     const char *acl_name)
{
	if (monitored())
		remove_acl_ret = bpf_remove_dentry_xattr(dentry, xattr_bar);
	return 0;
}

SEC("lsm.s/inode_file_setattr")
int BPF_PROG(test_inode_file_setattr, struct dentry *dentry, struct file_kattr *fa)
{
	if (monitored())
		file_setattr_ret = set_bar(dentry);
	return 0;
}
