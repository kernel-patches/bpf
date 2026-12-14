// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2025 Meta Platforms, Inc. and affiliates. */

#include <test_progs.h>
#include <network_helpers.h>
#include "file_reader.skel.h"
#include "file_reader_fail.skel.h"
#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>

const char *user_ptr = "hello world";
char file_contents[256000];
void *addr;
__u64 beyond_eof_offset;

void *get_executable_base_addr(void)
{
	Dl_info info;

	if (!dladdr((void *)&get_executable_base_addr, &info)) {
		fprintf(stderr, "dladdr failed\n");
		return NULL;
	}

	return info.dli_fbase;
}

static int initialize_file_contents(void)
{
	struct stat st;
	int fd, page_sz = sysconf(_SC_PAGESIZE);
	ssize_t n = 0, cur;

	fd = open("/proc/self/exe", O_RDONLY);
	if (!ASSERT_OK_FD(fd, "Open /proc/self/exe\n"))
		return 1;
	if (!ASSERT_OK(fstat(fd, &st), "fstat /proc/self/exe")) {
		close(fd);
		return 1;
	}
	beyond_eof_offset = st.st_size + (1ULL << 30);

	do {
		cur = read(fd, file_contents + n, sizeof(file_contents) - n);
		if (!ASSERT_GT(cur, 0, "read success"))
			break;
		n += cur;
	} while (n < sizeof(file_contents));

	close(fd);

	if (!ASSERT_EQ(n, sizeof(file_contents), "Read /proc/self/exe\n"))
		return 1;

	addr = get_executable_base_addr();
	if (!ASSERT_NEQ(addr, NULL, "get executable address"))
		return 1;

	/* page-align base file address */
	addr = (void *)((unsigned long)addr & ~(page_sz - 1));

	return 0;
}

static void run_test(const char *prog_name)
{
	struct file_reader *skel;
	struct bpf_program *prog;
	int err, fd;

	err = initialize_file_contents();
	if (!ASSERT_OK(err, "initialize file contents"))
		return;

	skel = file_reader__open();
	if (!ASSERT_OK_PTR(skel, "file_reader__open"))
		return;

	bpf_object__for_each_program(prog, skel->obj) {
		bpf_program__set_autoload(prog, strcmp(bpf_program__name(prog), prog_name) == 0);
	}

	memcpy(skel->bss->user_buf, file_contents, sizeof(file_contents));
	skel->bss->pid = getpid();
	skel->bss->beyond_eof_offset = beyond_eof_offset;

	err = file_reader__load(skel);
	if (!ASSERT_OK(err, "file_reader__load"))
		goto cleanup;

	/*
	 * Page out range 0..512K, use 0..256K for positive tests and
	 * 256K..512K for negative tests expecting page faults
	 */
	if (!ASSERT_OK(madvise(addr, sizeof(file_contents) * 2, MADV_PAGEOUT),
		       "madvise pageout"))
		goto cleanup;

	err = file_reader__attach(skel);
	if (!ASSERT_OK(err, "file_reader__attach"))
		goto cleanup;

	fd = open("/proc/self/exe", O_RDONLY);
	if (fd >= 0)
		close(fd);

	ASSERT_EQ(skel->bss->err, 0, "err");
	ASSERT_EQ(skel->bss->run_success, 1, "run_success");
cleanup:
	file_reader__destroy(skel);
}

/* How many of the pages of @map are in the page cache */
static int resident_pages(void *map, size_t len)
{
	unsigned char vec[(sizeof(file_contents) + 4095) / 4096] = {};
	int i, nr = 0, page_sz = sysconf(_SC_PAGESIZE);

	if (!ASSERT_OK(mincore(map, len, vec), "mincore"))
		return -1;
	for (i = 0; i < (len + page_sz - 1) / page_sz; i++)
		nr += vec[i] & 1;
	return nr;
}

/*
 * Make the test's file in @dir and try its file system: the pages have to go
 * when they are dropped, come in when read-ahead is asked for from here, and
 * stay when the file is mapped, which is how the program is run. Return the
 * file with its pages dropped, *@ino its inode number and *@whole a mapping of
 * it for mincore(), or -1 and *@why.
 */
static int readahead_test_file(const char *dir, void **whole, __u64 *ino, const char **why)
{
	struct statfs sfs;
	struct stat st;
	char path[64];
	void *map;
	int fd, i;
	bool ok;

	*whole = MAP_FAILED;
	snprintf(path, sizeof(path), "%s/file_reader_readahead_XXXXXX", dir);
	fd = mkstemp(path);
	if (fd < 0) {
		*why = "can't make a file";
		return -1;
	}
	/*
	 * Ask about the file while it has a name. QEMU's 9p server used to look
	 * an open file up by its name, so that fstat() failed with ENOENT after
	 * unlink().
	 */
	*why = "can't write or stat the file";
	ok = write(fd, file_contents, sizeof(file_contents)) == sizeof(file_contents) &&
	     !fsync(fd) && !fstatfs(fd, &sfs) && !fstat(fd, &st);
	unlink(path);
	if (!ok)
		goto unsuitable;
	*ino = st.st_ino;
	/* the program is given an overlayfs file, whose own mapping never holds a page */
	*why = "overlayfs stores a file's pages in the underlying file";
	if (sfs.f_type == OVERLAYFS_SUPER_MAGIC)
		goto unsuitable;

	/* never touched, so it keeps no page in memory; it is there for mincore() */
	*why = "can't map the file";
	*whole = mmap(NULL, sizeof(file_contents), PROT_READ, MAP_PRIVATE, fd, 0);
	if (*whole == MAP_FAILED)
		goto unsuitable;

	*why = "the file system didn't drop the file's pages";
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	if (resident_pages(*whole, sizeof(file_contents)))
		goto unsuitable;

	/* one call reads a part of the file at most, which is enough to tell */
	*why = "the file system doesn't read pages ahead into the page cache";
	posix_fadvise(fd, 0, 0, POSIX_FADV_WILLNEED);
	for (i = 0; i < 100 && !resident_pages(*whole, sizeof(file_contents)); i++)
		usleep(10000);
	if (resident_pages(*whole, sizeof(file_contents)) <= 0)
		goto unsuitable;

	*why = "the file system drops a file's pages when it is mapped";
	map = mmap(NULL, 1, PROT_READ, MAP_PRIVATE, fd, 0);
	if (map != MAP_FAILED)
		munmap(map, 1);
	if (map == MAP_FAILED || resident_pages(*whole, sizeof(file_contents)) <= 0)
		goto unsuitable;

	/* read it all, so that no read-ahead is under way when the pages are dropped */
	*why = "the file system didn't drop the file's pages";
	if (pread(fd, file_contents, sizeof(file_contents), 0) != sizeof(file_contents))
		goto unsuitable;
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	if (resident_pages(*whole, sizeof(file_contents)))
		goto unsuitable;
	return fd;

unsuitable:
	if (*whole != MAP_FAILED)
		munmap(*whole, sizeof(file_contents));
	*whole = MAP_FAILED;
	close(fd);
	return -1;
}

/*
 * Write a file, have its pages dropped, and map it until the program's read of
 * the page cache stops failing with -EFAULT. The program asks for read-ahead
 * after each failure, so the pages have to come in.
 */
static void run_readahead_test(void)
{
	static const char * const dirs[] = { ".", "/tmp" };
	int page_sz = sysconf(_SC_PAGESIZE);
	int nr_pages = (sizeof(file_contents) + page_sz - 1) / page_sz;
	int err = 0, fd = -1, i, asked = 0;
	struct file_reader *skel = NULL;
	void *map, *whole = MAP_FAILED;
	struct bpf_program *prog;
	const char *why = "";
	__u64 ino = 0;

	if (!ASSERT_OK(initialize_file_contents(), "initialize file contents"))
		return;

	for (i = 0; i < ARRAY_SIZE(dirs) && fd < 0; i++)
		fd = readahead_test_file(dirs[i], &whole, &ino, &why);
	if (fd < 0) {
		printf("%s:SKIP:no file system to test on, the last because %s\n", __func__, why);
		test__skip();
		return;
	}

	skel = file_reader__open();
	if (!ASSERT_OK_PTR(skel, "file_reader__open"))
		goto cleanup;

	bpf_object__for_each_program(prog, skel->obj)
		bpf_program__set_autoload(prog,
					  !strcmp(bpf_program__name(prog), "on_mmap_readahead"));

	memcpy(skel->bss->user_buf, file_contents, sizeof(file_contents));
	skel->bss->pid = getpid();
	skel->bss->readahead_ino = ino;

	if (!ASSERT_OK(file_reader__load(skel), "file_reader__load") ||
	    !ASSERT_OK(file_reader__attach(skel), "file_reader__attach"))
		goto cleanup;

	for (i = 0; i < 1000; i++) {
		map = mmap(NULL, 1, PROT_READ, MAP_PRIVATE, fd, 0);
		if (!ASSERT_NEQ(map, MAP_FAILED, "mmap"))
			goto cleanup;
		munmap(map, 1);
		err = skel->bss->readahead_read_err;
		if (err != -EFAULT)
			break;
		/* its work item is still in use, or others have the superblock's share */
		if (skel->bss->readahead_err != -EALREADY && skel->bss->readahead_err != -EBUSY &&
		    !ASSERT_OK(skel->bss->readahead_err, "bpf_file_readahead"))
			goto cleanup;
		asked++;
		usleep(10000);
	}

	ASSERT_EQ(skel->bss->err, 0, "err");
	ASSERT_EQ(err, 0, "readahead_read_err");
	ASSERT_GT(asked, 0, "times read-ahead was asked for");
	ASSERT_EQ(resident_pages(whole, sizeof(file_contents)), nr_pages, "resident pages");
	ASSERT_EQ(skel->bss->run_success, 1, "run_success");
cleanup:
	file_reader__destroy(skel);
	munmap(whole, sizeof(file_contents));
	close(fd);
}

void test_file_reader(void)
{
	if (test__start_subtest("on_open_expect_fault"))
		run_test("on_open_expect_fault");

	if (test__start_subtest("on_open_validate_file_read"))
		run_test("on_open_validate_file_read");

	if (test__start_subtest("on_open_non_sleepable_first"))
		run_test("on_open_non_sleepable_first");

	if (test__start_subtest("on_open_sleepable_first"))
		run_test("on_open_sleepable_first");

	if (test__start_subtest("on_open_readahead_too_early"))
		run_test("on_open_readahead_too_early");

	if (test__start_subtest("on_mmap_readahead"))
		run_readahead_test();

	if (test__start_subtest("negative"))
		RUN_TESTS(file_reader_fail);
}
