/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __MEMORY_HOLDER_H
#define __MEMORY_HOLDER_H

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "cgroup_helpers.h"


struct memory_holder {
	pid_t pid;
	int start_fd;
	int done_fd;
};

static inline void memory_holder_init(struct memory_holder *w)
{
	w->pid = -1;
	w->start_fd = -1;
	w->done_fd = -1;
}

static inline void memory_holder_cleanup(struct memory_holder *w)
{
	if (w->start_fd >= 0) {
		close(w->start_fd);
		w->start_fd = -1;
	}
	if (w->done_fd >= 0) {
		close(w->done_fd);
		w->done_fd = -1;
	}
	if (w->pid > 0) {
		kill(w->pid, SIGKILL);
		waitpid(w->pid, NULL, 0);
		w->pid = -1;
	}
}

/*
 * Fork a child that sets /proc/self/oom_score_adj, waits for a byte on
 * start_fd (after the parent places it into a cgroup), faults in @target
 * bytes of anonymous memory (in @chunk-byte chunks if @chunk > 0), writes a
 * byte to done_fd, and either exits (if @exit_after_alloc is true) or sleeps
 * until killed.
 */
static inline int memory_holder_spawn(struct memory_holder *w, size_t target,
				   size_t chunk, int oom_score_adj,
				   bool exit_after_alloc)
{
	int start_pipe[2] = { -1, -1 };
	int done_pipe[2] = { -1, -1 };
	pid_t parent_pid = getpid();
	int ret = 0;
	pid_t pid;
	char c;

	memory_holder_init(w);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, start_pipe) < 0)
		return -errno;
	if (pipe(done_pipe) < 0) {
		ret = -errno;
		goto err_pipes;
	}

	pid = fork();
	if (pid < 0) {
		ret = -errno;
		goto err_pipes;
	}

	if (pid > 0) {
		w->pid = pid;
		w->start_fd = start_pipe[1];
		w->done_fd = done_pipe[0];
		close(start_pipe[0]);
		close(done_pipe[1]);
		return 0;
	}

	if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent_pid)
		_exit(1);

	close(start_pipe[1]);
	close(done_pipe[0]);

	{
		char buf[16];
		int fd = open("/proc/self/oom_score_adj", O_WRONLY);

		if (fd < 0)
			_exit(1);
		snprintf(buf, sizeof(buf), "%d", oom_score_adj);
		if (write(fd, buf, strlen(buf)) < 0)
			_exit(1);
		close(fd);
	}

	/* Wait for parent to place us in the target cgroup and release us */
	if (read(start_pipe[0], &c, 1) != 1)
		_exit(1);
	close(start_pipe[0]);

	if (target) {
		size_t step = chunk ?: target;
		size_t done = 0;

		while (done < target) {
			size_t sz = target - done < step ? target - done : step;
			char *ptr = malloc(sz);

			if (!ptr)
				_exit(ENOMEM);
			memset(ptr, 'a', sz);
			/* Prevent -O2 dead-store elimination before _exit() */
			asm volatile("" : : "r"(ptr) : "memory");
			done += sz;
		}
	}

	if (write(done_pipe[1], "d", 1) != 1)
		_exit(1);
	close(done_pipe[1]);

	if (exit_after_alloc)
		_exit(0);

	for (;;)
		sleep(1000);

err_pipes:
	if (start_pipe[0] >= 0)
		close(start_pipe[0]);
	if (start_pipe[1] >= 0)
		close(start_pipe[1]);
	if (done_pipe[0] >= 0)
		close(done_pipe[0]);
	if (done_pipe[1] >= 0)
		close(done_pipe[1]);
	return ret;
}

static inline int memory_holder_start(struct memory_holder *w)
{
	return send(w->start_fd, "g", 1, MSG_NOSIGNAL) == 1 ? 0 : -EIO;
}

static inline int memory_holder_wait_ready(struct memory_holder *w)
{
	char c;

	return read(w->done_fd, &c, 1) == 1 ? 0 : -EIO;
}

static inline unsigned long long
memory_holder_read_cg_pgscan(const char *cg_path)
{
	char stat_buf[8192] = {};
	char *p;

	if (read_cgroup_file(cg_path, "memory.stat", stat_buf,
			     sizeof(stat_buf) - 1))
		return 0;

	p = strstr(stat_buf, "\npgscan ");
	if (p)
		return strtoull(p + strlen("\npgscan "), NULL, 10);
	if (!strncmp(stat_buf, "pgscan ", strlen("pgscan ")))
		return strtoull(stat_buf + strlen("pgscan "), NULL, 10);
	return 0;
}

/*
 * Fault clean file page cache from /proc/self/exe into @cg_path via mmap()
 * (which populates the page cache even on filesystems where read() bypasses
 * it, such as 9p cache=none), then reclaim part of it via memory.reclaim so
 * @cg_path records a deterministic PGSCAN_PROACTIVE spike before evicting any
 * remaining file cache. Returns -EOPNOTSUPP if the environment cannot reclaim
 * clean file cache (e.g. tmpfs-only initramfs without swap).
 */
static inline int memory_holder_trigger_pgscan(const char *cg_path)
{
	int ready_pipe[2] = { -1, -1 };
	int done_pipe[2] = { -1, -1 };
	unsigned long long before, after;
	char pbuf[32], c;
	pid_t pid;
	int fd;

	before = memory_holder_read_cg_pgscan(cg_path);

	if (pipe(ready_pipe) < 0)
		return -errno;
	if (pipe(done_pipe) < 0) {
		int err = -errno;

		close(ready_pipe[0]);
		close(ready_pipe[1]);
		return err;
	}

	pid = fork();
	if (pid < 0) {
		int err = -errno;

		close(ready_pipe[0]);
		close(ready_pipe[1]);
		close(done_pipe[0]);
		close(done_pipe[1]);
		return err;
	}

	if (pid == 0) {
		struct stat st;
		size_t page_sz = (size_t)getpagesize();
		size_t len, off;
		void *map;

		close(ready_pipe[0]);
		close(done_pipe[1]);
		if (read(done_pipe[0], &c, 1) != 1)
			_exit(1);

		fd = open("/proc/self/exe", O_RDONLY);
		if (fd >= 0 && !fstat(fd, &st) && st.st_size > 0) {
			len = (size_t)st.st_size;
			if (len > 16UL * 1024 * 1024)
				len = 16UL * 1024 * 1024;
			len &= ~(page_sz - 1);
			if (len > 0) {
				posix_fadvise(fd, 0, len, POSIX_FADV_DONTNEED);
				map = mmap(NULL, len, PROT_READ, MAP_PRIVATE,
					   fd, 0);
				if (map != MAP_FAILED) {
					volatile unsigned char *p = map;
					unsigned char sum = 0;

					for (off = 0; off < len; off += page_sz)
						sum += p[off];
					asm volatile("" : : "r"(sum) : "memory");
					munmap(map, len);
				}
			}
			close(fd);
		}

		if (write(ready_pipe[1], "r", 1) != 1)
			_exit(1);
		_exit(0);
	}

	close(ready_pipe[1]);
	close(done_pipe[0]);
	snprintf(pbuf, sizeof(pbuf), "%d", pid);
	if (write_cgroup_file(cg_path, "cgroup.procs", pbuf) ||
	    write(done_pipe[1], "g", 1) != 1 ||
	    read(ready_pipe[0], &c, 1) != 1) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		close(ready_pipe[0]);
		close(done_pipe[1]);
		return -EIO;
	}
	waitpid(pid, NULL, 0);
	close(ready_pipe[0]);
	close(done_pipe[1]);

	write_cgroup_file(cg_path, "memory.reclaim", "4194304");

	/* Evict leftover clean cache so memory.current reflects anon usage. */
	fd = open("/proc/self/exe", O_RDONLY);
	if (fd >= 0) {
		posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
		close(fd);
	}

	after = memory_holder_read_cg_pgscan(cg_path);
	return after > before ? 0 : -EOPNOTSUPP;
}

#endif /* __MEMORY_HOLDER_H */
