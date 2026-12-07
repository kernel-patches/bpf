// SPDX-License-Identifier: GPL-2.0

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <linux/nsfs.h>
#include <linux/runfd.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* <linux/wait.h> conflicts with the libc wait flags. */
#ifndef P_RUNFD
#define P_RUNFD 4
#endif

static long check(long ret, const char *what)
{
	if (ret < 0) {
		perror(what);
		exit(EXIT_FAILURE);
	}
	return ret;
}

static void install_init(int root_fd)
{
	int src = check(open("/proc/self/exe", O_RDONLY | O_CLOEXEC), "open self");
	int dst = check(openat(root_fd, "init", O_WRONLY | O_CREAT | O_EXCL |
			     O_CLOEXEC, 0755), "create /init");
	ssize_t n;

	do {
		n = sendfile(dst, src, NULL, 1 << 20);
	} while (n > 0 || (n < 0 && errno == EINTR));
	check(n, "copy /init");
	check(close(dst), "close /init");
	check(close(src), "close self");
}

int main(int argc, char **argv)
{
	struct userns_idmap_extent uid = {
		.lower_first = geteuid(),
		.count = 1,
	};
	struct userns_idmap_extent gid = {
		.lower_first = getegid(),
		.count = 1,
	};
	struct userns_idmap ids = {
		.nr_uid_extents = 1,
		.nr_gid_extents = 1,
		.uid_extents = (uintptr_t)&uid,
		.gid_extents = (uintptr_t)&gid,
	};
	struct clone_args args = {
		.flags = CLONE_INTO_RUNFD,
		.exit_signal = SIGCHLD,
	};
	int run_fd, user_fd, mnt_fd, fs_fd, root_fd;
	siginfo_t info = {};
	int status;
	pid_t pid;
	long ret;

	if (argc == 2 && !strcmp(argv[1], "--init")) {
		if (getpid() != 1)
			return EXIT_FAILURE;
		puts("Hello from PID 1");
		return EXIT_SUCCESS;
	}

	run_fd = check(syscall(__NR_runfd, RUNFD_AUTOKILL), "runfd");
	user_fd = check(ioctl(run_fd, RUNFD_GET_NSFD, CLONE_NEWUSER), "user ns");
	check(ioctl(user_fd, NS_SET_IDMAP, &ids), "NS_SET_IDMAP");
	check(close(user_fd), "close user ns");

	fs_fd = check(syscall(__NR_fsopen, "tmpfs", FSOPEN_CLOEXEC), "fsopen");
	check(syscall(__NR_fsconfig, fs_fd, FSCONFIG_SET_RUNFD, NULL, NULL,
		      run_fd), "FSCONFIG_SET_RUNFD");
	check(syscall(__NR_fsconfig, fs_fd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
	      "FSCONFIG_CMD_CREATE");
	root_fd = check(syscall(__NR_fsmount, fs_fd, FSMOUNT_CLOEXEC, 0),
			"fsmount");
	check(close(fs_fd), "close fs context");
	install_init(root_fd);
	mnt_fd = check(ioctl(run_fd, RUNFD_GET_NSFD, CLONE_NEWNS), "mount ns");
	check(syscall(__NR_move_mount, root_fd, "", mnt_fd, "/",
		      MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_MNTNS), "move_mount");
	check(close(root_fd), "close root mount");
	check(close(mnt_fd), "close mount ns");

	args.runfd = run_fd;
	pid = check(syscall(__NR_clone3, &args, sizeof(args)), "clone3");
	if (!pid) {
		execl("/init", "init", "--init", (char *)NULL);
		perror("exec /init");
		_exit(127);
	}

	do {
		ret = syscall(__NR_waitid, P_RUNFD, run_fd, &info, WEXITED, NULL);
	} while (ret < 0 && errno == EINTR);
	check(ret, "waitid(P_RUNFD)");
	do {
		ret = waitpid(pid, &status, 0);
	} while (ret < 0 && errno == EINTR);
	check(ret, "reap init");
	check(close(run_fd), "close runfd");

	if (info.si_pid != pid || info.si_code != CLD_EXITED ||
	    !WIFEXITED(status) || info.si_status != WEXITSTATUS(status)) {
		fputs("Unexpected init status\n", stderr);
		return EXIT_FAILURE;
	}
	printf("Run exited with status %d; init reaped\n", info.si_status);
	return info.si_status;
}
