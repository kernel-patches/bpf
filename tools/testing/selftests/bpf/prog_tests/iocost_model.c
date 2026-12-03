// SPDX-License-Identifier: GPL-2.0
/* Copyright (C) 2026 KylinSoft Corporation. */

#define _GNU_SOURCE
#include <test_progs.h>
#include <fcntl.h>
#include <malloc.h>
#include <sched.h>
#include <sys/statfs.h>
#include <linux/magic.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "iocost_model.skel.h"
#include "iocost_ms.skel.h"
#include "cgroup_helpers.h"

/*
 * Write val to the file at path (configfs or cgroupfs), returning the
 * errno of the write negated (0 on success).
 */
static int write_file(const char *path, const char *val)
{
	FILE *fp;
	int err = 0;

	fp = fopen(path, "w");
	if (!fp)
		return -errno;
	if (fwrite(val, 1, strlen(val), fp) != strlen(val))
		err = ferror(fp) ? (errno ? -errno : -EIO) : -EIO;
	if (fclose(fp) && !err)
		err = -errno;
	return err;
}

/*
 * Read the first token of the file at path, for the dev attribute.
 */
static int read_file_token(const char *path, char *tok, size_t tok_sz)
{
	char fmt[16];
	FILE *fp;

	fp = fopen(path, "r");
	if (!fp)
		return -errno;
	snprintf(fmt, sizeof(fmt), "%%%zus", tok_sz - 1);
	if (fscanf(fp, fmt, tok) != 1) {
		fclose(fp);
		return -EIO;
	}
	fclose(fp);
	return 0;
}

/*
 * Create a null_blk instance through configfs and copy its maj:min
 * into @dev. The device appears only once power is written, and is
 * removed by rmdir of the instance directory; the maj:min comes from
 * the sysfs directory of the created disk, which is named after the
 * instance.
 */
static int nullb_create(const char *name, char *dev, size_t dev_sz)
{
	char path[128];
	char p2[128];
	int err;

	snprintf(path, sizeof(path), "/sys/kernel/config/nullb/%s", name);
	if (mkdir(path, 0755)) {
		if (errno != EEXIST)
			return -errno;
		/*
		 * a leftover instance from an earlier crashed run may
		 * still be powered: tear it down before reusing the
		 * name
		 */
		snprintf(p2, sizeof(p2),
			 "/sys/kernel/config/nullb/%s/power", name);
		write_file(p2, "0");
		if (rmdir(path) && errno != ENOENT)
			return -errno;
		if (mkdir(path, 0755) && errno != EEXIST)
			return -errno;
	}

	snprintf(path, sizeof(path), "/sys/kernel/config/nullb/%s/size", name);
	err = write_file(path, "128");
	if (err)
		goto err_rmdir;

	snprintf(path, sizeof(path), "/sys/kernel/config/nullb/%s/power", name);
	err = write_file(path, "1");
	if (err)
		goto err_rmdir;

	snprintf(path, sizeof(path), "/sys/block/%s/dev", name);
	err = read_file_token(path, dev, dev_sz);
	if (err) {
		/* do not leave a powered instance behind */
		snprintf(path, sizeof(path),
			 "/sys/kernel/config/nullb/%s/power", name);
		write_file(path, "0");
		snprintf(path, sizeof(path),
			 "/sys/kernel/config/nullb/%s", name);
		rmdir(path);
	}
	return err;

	/*
	 * roll the half-created instance back: power it off in case the
	 * failure left it on, then remove the directory
	 */
err_rmdir:
	snprintf(p2, sizeof(p2), "/sys/kernel/config/nullb/%s/power", name);
	write_file(p2, "0");
	snprintf(path, sizeof(path), "/sys/kernel/config/nullb/%s", name);
	rmdir(path);
	return err;
}

static int nullb_remove(const char *name)
{
	char path[128];

	/* a powered instance cannot be removed */
	snprintf(path, sizeof(path), "/sys/kernel/config/nullb/%s/power", name);
	write_file(path, "0");
	snprintf(path, sizeof(path), "/sys/kernel/config/nullb/%s", name);
	if (rmdir(path))
		return -errno;
	return 0;
}

#define IOCOST_NULLB	"iocost_model_test"
#define IOCOST_NULLB2	"iocost_model_test2"

/*
 * Probe a file for a substring. Returns 1 if found, 0 if definitively
 * not, -1 on probe errors (transient: callers that cache don't cache
 * errors).
 *
 * Reads until EOF instead of trusting st_size: /proc files report
 * st_size 0.
 */
static int file_contains(const char *path, const char *needle)
{
	char *buf = NULL, *tmp;
	size_t cap = 0;
	ssize_t got;
	size_t total = 0;
	bool on;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;

	/* reads may come up short; keep going until EOF */
	while (true) {
		if (total == cap) {
			cap = cap ? cap * 2 : 1 << 16;
			tmp = realloc(buf, cap);
			if (!tmp) {
				free(buf);
				close(fd);
				return -1;
			}
			buf = tmp;
		}
		got = read(fd, buf + total, cap - total);
		if (got < 0) {
			free(buf);
			close(fd);
			return -1;
		}
		if (!got)
			break;
		total += got;
	}
	close(fd);

	if (!buf)
		return -1;

	on = memmem(buf, total, needle, strlen(needle)) != NULL;
	free(buf);
	return on;
}

/*
 * register_bpf_struct_ops() emits the "bpf_struct_ops_iocost_model_ops"
 * wrapper type into /sys/kernel/btf/vmlinux only when the struct_ops
 * registration is compiled in. The bare "iocost_model_ops" struct is
 * no such signal: blk-iocost.c defines it outside the config guard and
 * its name lands in the BTF whenever the file is built, even if the
 * registration itself is compiled out. Probing the wrapper name is
 * what makes this definitive.
 */
static int iocost_bpf_supported(void)
{
	static int cached = -1;

	if (cached >= 0)
		return cached;

	cached = file_contains("/sys/kernel/btf/vmlinux",
			       "bpf_struct_ops_iocost_model_ops");
	return cached;
}


/* open the nullb device node, creating it manually when udev hasn't */
static int open_nullb_dev(const char *name, int flags)
{
	char path[32], syspath[64], devtok[32];
	unsigned int maj, min;
	dev_t dev;
	struct stat st;
	int fd;

	snprintf(syspath, sizeof(syspath), "/sys/block/%s/dev", name);
	if (read_file_token(syspath, devtok, sizeof(devtok)) ||
	    sscanf(devtok, "%u:%u", &maj, &min) != 2)
		return errno ? -errno : -ENOENT;
	dev = makedev(maj, min);

	snprintf(path, sizeof(path), "/dev/%s", name);
	fd = open(path, flags);
	if (fd >= 0 && fstat(fd, &st) == 0 && S_ISBLK(st.st_mode) &&
	    st.st_rdev == dev)
		return fd;
	if (fd >= 0) {
		/* a stale node from a previous run, drop and recreate */
		close(fd);
		fd = -1;
	}
	if (unlink(path) && errno != ENOENT)
		return -errno;
	if (mknod(path, S_IFBLK | 0600, dev))
		return -errno;
	fd = open(path, flags);
	if (fd < 0)
		unlink(path);
	return fd;
}

/*
 * True if the named controller is available on the cgroup2 hierarchy
 * mounted at /sys/fs/cgroup, that is, it shows up in the root
 * cgroup.controllers list. Tokens are compared whole so that "io"
 * does not match inside another controller's name.
 */
static bool cgroupfs_has_controller(const char *name)
{
	char line[512], *tok;
	FILE *fp;
	bool found = false;

	fp = fopen("/sys/fs/cgroup/cgroup.controllers", "r");
	if (!fp)
		return false;
	while (!found && fgets(line, sizeof(line), fp)) {
		for (tok = strtok(line, " \t\n"); tok;
		     tok = strtok(NULL, " \t\n")) {
			if (!strcmp(tok, name)) {
				found = true;
				break;
			}
		}
	}
	fclose(fp);
	return found;
}

/*
 * The tests run against their own null_blk instance created through
 * configfs, so they need root, configfs and the null_blk driver.  The
 * BPF cost model further needs cgroup v2 at /sys/fs/cgroup and
 * CONFIG_BLK_CGROUP_IOCOST_BPF in the running kernel; both are
 * environment properties, so their absence is a skip.
 */
static bool iocost_test_env(void)
{
	static bool ready;
	struct statfs sf;
	int orig_ns = -1, orig_cwd = -1, supported;
	bool ok = false;

	if (geteuid() != 0) {
		printf("%s:SKIP:needs root\n", __func__);
		test__skip();
		return false;
	}

	/*
	 * The private mount namespace and the configfs and cgroup2
	 * mounts are process-wide: set them up once so serial tests do
	 * not stack namespaces and pile mounts on top of each other.
	 * Mounting cgroup2 in the namespace shadows whatever the host
	 * or an earlier test left at /sys/fs/cgroup (tmpfs, cgroup v1),
	 * so the checks below run against a clean hierarchy regardless
	 * of the mount state the process inherited.
	 */
	if (!ready) {
		orig_cwd = open(".", O_RDONLY | O_DIRECTORY);
		orig_ns = open("/proc/self/ns/mnt", O_RDONLY);
		if (unshare(CLONE_NEWNS) ||
		    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
			printf("%s:SKIP:cannot make mounts private: %s\n",
			       __func__, strerror(errno));
			test__skip();
			goto out;
		}
		mkdir("/sys/kernel/config", 0755);
		(void)mount("none", "/sys/kernel/config", "configfs", 0, NULL);
		if (mount("none", "/sys/fs/cgroup", "cgroup2", 0, NULL)) {
			/*
			 * EBUSY means a cgroup2 mount is already there: that
			 * is the common case and the inherited mount is fine
			 * to use. Any other failure, or an underlying mount
			 * that is not cgroup2 (tmpfs, cgroup v1 left by an
			 * earlier test), is handled by dropping what is there
			 * in the private namespace and trying once more.
			 */
			if (!(errno == EBUSY &&
			      statfs("/sys/fs/cgroup", &sf) == 0 &&
			      sf.f_type == CGROUP2_SUPER_MAGIC) &&
			    (umount("/sys/fs/cgroup") ||
			     mount("none", "/sys/fs/cgroup",
				   "cgroup2", 0, NULL))) {
				printf("%s:SKIP:cannot mount cgroup2: %s\n",
				       __func__, strerror(errno));
				test__skip();
				goto out;
			}
		}
	}

	if (statfs("/sys/fs/cgroup", &sf) ||
	    sf.f_type != CGROUP2_SUPER_MAGIC) {
		printf("%s:SKIP:needs cgroup v2 at /sys/fs/cgroup\n",
		       __func__);
		test__skip();
		goto out;
	}

	/*
	 * The io controller can be missing from cgroup.controllers even
	 * with cgroup2 mounted: cgroup_disable=io leaves it out, and so
	 * does a cgroup v1 hierarchy claiming it. The io.* files the
	 * tests write do not exist then, so skip with a clear reason
	 * instead of failing on the first io.weight write.
	 */
	if (!cgroupfs_has_controller("io")) {
		printf("%s:SKIP:needs the io controller in cgroup.controllers\n",
		       __func__);
		test__skip();
		goto out;
	}

	supported = iocost_bpf_supported();
	if (supported < 0) {
		printf("%s:SKIP:cannot probe /sys/kernel/btf/vmlinux: %s\n",
		       __func__, strerror(errno));
		test__skip();
		goto out;
	}
	if (!supported) {
		printf("%s:SKIP:needs CONFIG_BLK_CGROUP_IOCOST_BPF\n",
		       __func__);
		test__skip();
		goto out;
	}

	/*
	 * the tp_btf attach goes through the raw-tracepoint syscall and
	 * needs no tracefs mount; probe the tracepoint by its kallsyms
	 * entry instead. A probe error skips like an absent tracepoint:
	 * transient failures are retried on the next run.
	 */
	if (file_contains("/proc/kallsyms",
			  "__tracepoint_iocost_ioc_tick") <= 0) {
		printf("%s:SKIP:needs the iocost_ioc_tick tracepoint\n",
		       __func__);
		test__skip();
		goto out;
	}
	SYS_NOFAIL("modprobe null_blk nr_devices=0");
	if (access("/sys/kernel/config/nullb", W_OK)) {
		printf("%s:SKIP:needs null_blk with configfs support\n",
		       __func__);
		test__skip();
		goto out;
	}

	ok = true;
	ready = true;

out:
	if (!ok)
		ready = false;
	if (orig_ns >= 0) {
		if (!ok)
			setns(orig_ns, CLONE_NEWNS);
		close(orig_ns);
	}
	if (orig_cwd >= 0)
		fchdir(orig_cwd);
	close(orig_cwd);
	return ok;
}

/*
 * Read back the io.cost.model line of dev and copy the model= value into
 * @model. Returns 0 on success.
 */
static int readback_model(const char *dev, char *model, size_t model_sz)
{
	char line[256], word[256], *m, *end;
	FILE *fp;
	int found = 0;

	fp = fopen("/sys/fs/cgroup/io.cost.model", "r");
	if (!fp)
		return -1;
	while (fgets(line, sizeof(line), fp)) {
		if (sscanf(line, "%255s", word) == 1 && !strcmp(word, dev)) {
			found = 1;
			break;
		}
	}
	fclose(fp);
	if (!found)
		return -1;

	m = strstr(line, "model=");
	if (!m)
		return -1;
	m += strlen("model=");
	end = m;
	while (*end && *end != ' ')
		end++;
	snprintf(model, model_sz, "%.*s", (int)(end - m), m);
	return 0;
}

/*
 * Read the cost.usage accumulator of dev from the cgroup's io.stat. Returns 0
 * on success, -ENODEV when the device has no line yet (no charge recorded).
 */
static int read_cost_usage(const char *cgroup, const char *dev,
			   unsigned long long *usage)
{
	char buf[4096], *save = NULL, *linep, *tok, *word;
	int found = 0, ret;

	ret = read_cgroup_file(cgroup, "io.stat", buf, sizeof(buf));
	if (ret)
		return ret;
	for (linep = strtok_r(buf, "\n", &save); linep;
	     linep = strtok_r(NULL, "\n", &save)) {
		char *wsave = NULL;

		tok = strtok_r(linep, " \t", &wsave);
		if (!tok || strcmp(tok, dev))
			continue;
		found = 1;
		while ((word = strtok_r(NULL, " \t", &wsave))) {
			if (!strncmp(word, "cost.usage=", 11)) {
				*usage = strtoull(word + 11, NULL, 0);
				return 0;
			}
		}
	}
	return found ? -ENOENT : -ENODEV;
}

/*
 * Write a line to io.cost.model for dev and return the errno of the write
 * negated (0 on success), as ASSERT_ERR() expects.
 */
static int write_cost_model(const char *dev, const char *what)
{
	char buf[128];
	FILE *fp;
	int err = 0;

	snprintf(buf, sizeof(buf), "%s %s", dev, what);
	fp = fopen("/sys/fs/cgroup/io.cost.model", "w");
	if (!fp)
		return errno ? -errno : -EACCES;
	if (fwrite(buf, 1, strlen(buf), fp) != strlen(buf))
		err = ferror(fp) ? (errno ? -errno : -EIO) : -EIO;
	if (fclose(fp) && !err)
		err = -errno;
	return err;
}

/*
 * Attach the example model to the null_blk instance the test creates: the dev
 * member is written through the struct_ops map's initial value before load,
 * and attaching the struct_ops attaches the model to the device. Detaching the
 * struct_ops restores the builtin model.
 *
 * Requires root, cgroup v2 and null_blk with configfs support.
 */
void serial_test_iocost_model(void)
{
	struct iocost_model *skel, *second, *bad;
	unsigned int maj, min;
	char buf[4096], qbuf[160], dev2[32];
	int devfd, i, err, cg;
	char model[32], dev[32];
	unsigned long long u1 = 0, u2 = 0;

	if (!iocost_test_env())
		return;
	if (!ASSERT_OK(nullb_create(IOCOST_NULLB, dev, sizeof(dev)),
		       "nullb_create"))
		return;
	if (sscanf(dev, "%u:%u", &maj, &min) != 2) {
		ASSERT_TRUE(false, "dev_parse");
		nullb_remove(IOCOST_NULLB);
		return;
	}

	skel = iocost_model__open();
	if (!ASSERT_OK_PTR(skel, "skel_open")) {
		nullb_remove(IOCOST_NULLB);
		return;
	}

	/*
	 * a model with a zero coefficient must fail to attach instead of
	 * silently zeroing the completion sizing (validate rejects it on
	 * the map update the attach performs; the link form of the
	 * struct_ops only reaches it there)
	 */
	bad = iocost_model__open();
	if (!ASSERT_OK_PTR(bad, "bad_open")) {
		iocost_model__destroy(skel);
		nullb_remove(IOCOST_NULLB);
		return;
	}
	bad->struct_ops.iocost_2x->dev = (__u32)makedev(maj, min);
	bad->struct_ops.iocost_2x->write_vtime_per_page = 0;
	if (ASSERT_OK(iocost_model__load(bad), "bad_load"))
		ASSERT_EQ(iocost_model__attach(bad), -EINVAL,
			  "attach_rejects_zero_coeff");
	iocost_model__destroy(bad);

	/* same for the read-side transfer coefficient */
	bad = iocost_model__open();
	if (!ASSERT_OK_PTR(bad, "bad_read_open")) {
		iocost_model__destroy(skel);
		nullb_remove(IOCOST_NULLB);
		return;
	}
	bad->struct_ops.iocost_2x->dev = (__u32)makedev(maj, min);
	bad->struct_ops.iocost_2x->read_vtime_per_page = 0;
	if (ASSERT_OK(iocost_model__load(bad), "bad_read_load"))
		ASSERT_EQ(iocost_model__attach(bad), -EINVAL,
			  "attach_rejects_zero_read");
	iocost_model__destroy(bad);

	/* and the upper bound of the transfer coefficient range */
	bad = iocost_model__open();
	if (!ASSERT_OK_PTR(bad, "bad_bound_open")) {
		iocost_model__destroy(skel);
		nullb_remove(IOCOST_NULLB);
		return;
	}
	bad->struct_ops.iocost_2x->dev = (__u32)makedev(maj, min);
	bad->struct_ops.iocost_2x->write_vtime_per_page = ~0ULL;
	if (ASSERT_OK(iocost_model__load(bad), "bad_bound_load"))
		ASSERT_EQ(iocost_model__attach(bad), -EINVAL,
			  "attach_rejects_upper_bound");
	iocost_model__destroy(bad);

	skel->struct_ops.iocost_2x->dev = (__u32)makedev(maj, min);
	/*
	 * cgroup_setup_and_join() creates the priced-IO cgroup with the
	 * available controllers enabled, so the cgroup has
	 * io.weight/io.stat and the iocg activates.
	 * cleanup_cgroup_environment() removes it from every exit path
	 * below. io.cost.qos and io.cost.model are root-only cgroupfs
	 * files: they are written at the hierarchy root and reverted on
	 * exit.
	 */
	cg = cgroup_setup_and_join("/iocost_pairing");
	if (!ASSERT_GE(cg, 0, "setup_cg")) {
		iocost_model__destroy(skel);
		nullb_remove(IOCOST_NULLB);
		return;
	}
	close(cg);
	devfd = open_nullb_dev(IOCOST_NULLB, O_RDONLY);
	if (!ASSERT_GE(devfd, 0, "open_dev")) {
		cleanup_cgroup_environment();
		iocost_model__destroy(skel);
		nullb_remove(IOCOST_NULLB);
		return;
	}
	/* drop stale page cache so that the warm reads issue real bios */
	(void)posix_fadvise(devfd, 0, 0, POSIX_FADV_DONTNEED);
	for (i = 0; i < 32; i++)
		(void)read(devfd, buf, sizeof(buf));
	close(devfd);

	err = iocost_model__load(skel);
	if (!ASSERT_OK(err, "skel_load")) {
		iocost_model__destroy(skel);
		cleanup_cgroup_environment();
		nullb_remove(IOCOST_NULLB);
		return;
	}

	err = iocost_model__attach(skel);
	if (ASSERT_OK(err, "attach")) {
		/*
		 * attached: the read path reports model=bpf until the
		 * struct_ops is detached; ctrl keeps describing the
		 * builtin coefficients
		 */
		err = readback_model(dev, model, sizeof(model));
		if (ASSERT_OK(err, "readback"))
			ASSERT_STREQ(model, "bpf", "model_bpf");

		/* a second model on the same device fails with -EBUSY */
		second = iocost_model__open();
		if (ASSERT_OK_PTR(second, "second_open")) {
			second->struct_ops.iocost_2x->dev =
				(__u32)makedev(maj, min);
			err = iocost_model__load(second);
			if (ASSERT_OK(err, "second_load")) {
				struct bpf_link *l2;

				/*
				 * the kernel rejects attaching a second
				 * model to the device with EBUSY
				 */
				l2 = bpf_map__attach_struct_ops(
						second->maps.iocost_2x);
				if (!ASSERT_ERR_PTR(l2, "second_ebusy"))
					bpf_link__destroy(l2);
				else
					ASSERT_EQ(libbpf_get_error(l2), -EBUSY,
						  "second_ebusy_errno");
			}
			iocost_model__destroy(second);
		}

		/*
		 * pricing coverage: root cgroup IOs bypass the model, so
		 * move into the pairing cgroup, enable the controller
		 * and verify IOs actually go through calc_cost() and get
		 * charged
		 */
		ASSERT_OK(join_cgroup("/iocost_pairing"), "join_pairing");
		snprintf(qbuf, sizeof(qbuf), "%s 1000", dev);
		ASSERT_OK(write_cgroup_file("/iocost_pairing", "io.weight",
				     qbuf), "weight_pairing");
		snprintf(qbuf, sizeof(qbuf),
			 "%s enable=1 ctrl=user min=100.00 max=100.00", dev);
		ASSERT_OK(write_file("/sys/fs/cgroup/io.cost.qos", qbuf),
			  "qos_enable");

		devfd = open_nullb_dev(IOCOST_NULLB, O_RDONLY);
		if (!ASSERT_GE(devfd, 0, "open_dev_priced")) {
			iocost_model__destroy(skel);
			snprintf(qbuf, sizeof(qbuf), "%s enable=0", dev);
			(void)write_file("/sys/fs/cgroup/io.cost.qos", qbuf);
			nullb_remove(IOCOST_NULLB);
			ASSERT_OK(join_root_cgroup(), "join_root_fail");
			cleanup_cgroup_environment();
			return;
		}
		ASSERT_OK(read_cost_usage("/iocost_pairing",
					  dev, &u1), "cost_usage_pre");
		/* drop stale page cache so that the reads issue real bios */
		(void)posix_fadvise(devfd, 0, 0, POSIX_FADV_DONTNEED);
		for (i = 0; i < 500; i++)
			(void)read(devfd, buf, sizeof(buf));
		close(devfd);
		ASSERT_GT(skel->bss->calc_costs, 0, "model_priced");
		/*
		 * the usage stat is flushed by the iocost timer, give
		 * the current period a chance to end before reading
		 */
		sleep(3);
		ASSERT_OK(read_cost_usage("/iocost_pairing",
					  dev, &u2), "cost_usage_post");
		ASSERT_GT(u2, u1, "cost_charged");
		ASSERT_GT(skel->bss->ioc_ticks, 0, "tick_seen");

		/*
		 * a second device is independent: enabling it shows
		 * the builtin model, not the one attached to the
		 * first
		 */
		if (ASSERT_OK(nullb_create(IOCOST_NULLB2, dev2,
					   sizeof(dev2)), "nullb_create2")) {
			snprintf(qbuf, sizeof(qbuf),
				 "%s enable=1 ctrl=auto", dev2);
			ASSERT_OK(write_file(
					"/sys/fs/cgroup/io.cost.qos", qbuf),
				  "qos_nullb2");
			err = readback_model(dev2, model, sizeof(model));
			if (ASSERT_OK(err, "readback_nullb2"))
				ASSERT_STREQ(model, "linear",
					     "model_linear_nullb2");
			snprintf(qbuf, sizeof(qbuf), "%s enable=0", dev2);
			ASSERT_OK(write_file(
					"/sys/fs/cgroup/io.cost.qos", qbuf),
				  "qos_nullb2_off");
		}
		nullb_remove(IOCOST_NULLB2);

		/*
		 * attachment and model selection are independent:
		 * ctrl=bpf is never accepted, model=linear switches
		 * back to the builtin without detaching, model=bpf
		 * switches to the attached model again
		 */
		err = write_cost_model(dev, "ctrl=bpf");
		ASSERT_ERR(err, "ctrl_bpf_rejected");

		err = write_cost_model(dev, "model=linear");
		ASSERT_OK(err, "model_linear_write");
		err = readback_model(dev, model, sizeof(model));
		if (ASSERT_OK(err, "readback_linear"))
			ASSERT_STREQ(model, "linear", "model_linear");

		/* still attached: the switch must not free the slot */
		second = iocost_model__open();
		if (ASSERT_OK_PTR(second, "second_open2")) {
			second->struct_ops.iocost_2x->dev =
				(__u32)makedev(maj, min);
			err = iocost_model__load(second);
			if (ASSERT_OK(err, "second_load2")) {
				struct bpf_link *l2;

				l2 = bpf_map__attach_struct_ops(
						second->maps.iocost_2x);
				if (!ASSERT_ERR_PTR(l2, "second_ebusy2"))
					bpf_link__destroy(l2);
				else
					ASSERT_EQ(libbpf_get_error(l2), -EBUSY,
						  "second_ebusy2_errno");
			}
			iocost_model__destroy(second);
		}

		/* still attached: switching back to the model works */
		err = write_cost_model(dev, "model=bpf");
		ASSERT_OK(err, "model_bpf_write");
		err = readback_model(dev, model, sizeof(model));
		if (ASSERT_OK(err, "readback_bpf"))
			ASSERT_STREQ(model, "bpf", "model_bpf");

		bpf_link__destroy(skel->links.iocost_2x);
		skel->links.iocost_2x = NULL;

		/* after detach, model=bpf fails: nothing is attached */
		err = write_cost_model(dev, "model=bpf");
		ASSERT_ERR(err, "model_bpf_after_detach");

		err = readback_model(dev, model, sizeof(model));
		if (ASSERT_OK(err, "readback_after_detach"))
			ASSERT_STREQ(model, "linear", "model_linear");

	}

	iocost_model__destroy(skel);
	snprintf(qbuf, sizeof(qbuf), "%s enable=0", dev);
	(void)write_file("/sys/fs/cgroup/io.cost.qos", qbuf);
	nullb_remove(IOCOST_NULLB);
	ASSERT_OK(join_root_cgroup(), "procs_back");
	cleanup_cgroup_environment();
}
/*
 * Same check for the multi-stream example model. Only one model can be
 * attached to a device at a time and the tests run serially: they reuse
 * the same configfs instance name (with stale instances torn down on
 * entry) except for the removal test, which uses a second device.
 */
void serial_test_iocost_model_streams(void)
{
	struct iocost_ms *skel;
	unsigned int maj, min;
	int devfd, i, err, cg;
	char model[32], dev[32], qbuf[160];

	if (!iocost_test_env())
		return;
	if (!ASSERT_OK(nullb_create(IOCOST_NULLB, dev, sizeof(dev)),
		       "nullb_create"))
		return;
	if (sscanf(dev, "%u:%u", &maj, &min) != 2) {
		ASSERT_TRUE(false, "dev_parse");
		nullb_remove(IOCOST_NULLB);
		return;
	}

	skel = iocost_ms__open();
	if (!ASSERT_OK_PTR(skel, "skel_open")) {
		nullb_remove(IOCOST_NULLB);
		return;
	}

	skel->struct_ops.iocost_ms->dev = (__u32)makedev(maj, min);

	err = iocost_ms__load(skel);
	if (!ASSERT_OK(err, "skel_load")) {
		iocost_ms__destroy(skel);
		nullb_remove(IOCOST_NULLB);
		return;
	}

	err = iocost_ms__attach(skel);
	if (ASSERT_OK(err, "attach")) {
		err = readback_model(dev, model, sizeof(model));
		if (ASSERT_OK(err, "readback"))
			ASSERT_STREQ(model, "bpf", "model_bpf");

		/*
		 * drive IO through the model: enable the controller, price
		 * from a cgroup, and check the model actually charged them
		 */
		cg = cgroup_setup_and_join("/iocost_ms");
		if (!ASSERT_GE(cg, 0, "setup_cg_ms")) {
			iocost_ms__destroy(skel);
			nullb_remove(IOCOST_NULLB);
			cleanup_cgroup_environment();
			return;
		}
		close(cg);
		snprintf(qbuf, sizeof(qbuf), "%s 1000", dev);
		ASSERT_OK(write_cgroup_file("/iocost_ms", "io.weight", qbuf),
			  "weight_ms");
		snprintf(qbuf, sizeof(qbuf),
				 "%s enable=1 ctrl=user min=100.00 max=100.00", dev);
		ASSERT_OK(write_file("/sys/fs/cgroup/io.cost.qos", qbuf),
			  "qos_enable");
		devfd = open_nullb_dev(IOCOST_NULLB, O_RDONLY | O_DIRECT);
		if (ASSERT_GE(devfd, 0, "open_dev_ms")) {
			void *iobuf = NULL;
			unsigned long long u1 = 0, u2 = 0;
			__u64 seq0, rand0;

			/*
			 * O_DIRECT so every read issues real bios: cached
			 * reads would never reach iocost_ms_calc_cost().
			 */
			if (!ASSERT_OK(posix_memalign(&iobuf, 4096, 4096),
				       "memalign_iobuf")) {
				printf("%s:SKIP:cannot allocate the aligned IO buffer\n",
				       __func__);
				test__skip();
			} else {
				ASSERT_OK(read_cost_usage("/iocost_ms",
							  dev, &u1), "cost_usage_pre");
				for (i = 0; i < 500; i++)
					(void)read(devfd, iobuf, 4096);
				/*
				 * Two interleaved sequential streams: exercise
				 * the stream table, not just a single cursor.
				 * Snapshot the decision counters first: the
				 * single-stream loop above already moved both
				 * off zero, so the assertions must cover this
				 * phase alone.
				 */
				seq0 = skel->bss->seq_hits;
				rand0 = skel->bss->rand_allocs;
				for (i = 0; i < 200; i++) {
					(void)pread(devfd, iobuf, 4096,
								    (i + 1) * 4096);
					(void)pread(devfd, iobuf, 4096,
								    (1 << 20) +
								    (i + 1) * 4096);
				}
				free(iobuf);
				sleep(3);
				ASSERT_OK(read_cost_usage("/iocost_ms",
							  dev, &u2), "cost_usage_post");
				ASSERT_GT(u2, u1, "ms_cost_charged");
				ASSERT_GT(skel->bss->calc_costs, 0,
					  "ms_model_priced");
				/*
				 * the interleaved pattern must exercise
				 * both stream-table decisions: regressions
				 * that price everything as one class leave
				 * one counter at its snapshot
				 */
				ASSERT_GT(skel->bss->seq_hits, seq0,
					  "ms_stream_seq");
				ASSERT_GT(skel->bss->rand_allocs, rand0,
					  "ms_stream_rand");
			}
			close(devfd);
		}
		ASSERT_OK(join_root_cgroup(), "procs_back");
		snprintf(qbuf, sizeof(qbuf), "%s enable=0", dev);
		(void)write_file("/sys/fs/cgroup/io.cost.qos", qbuf);
		bpf_link__destroy(skel->links.iocost_ms);
		skel->links.iocost_ms = NULL;

		err = readback_model(dev, model, sizeof(model));
		if (ASSERT_OK(err, "readback_after_detach"))
			ASSERT_STREQ(model, "linear", "model_linear");

		cleanup_cgroup_environment();
	}

	iocost_ms__destroy(skel);
	nullb_remove(IOCOST_NULLB);
}

/*
 * Removal of the device while a model is attached: the test builds
 * its own null_blk instance through configfs like the other tests,
 * attaches to it, then removes the device out from under the model.
 * The ejection must drop the device from the cgroup interface,
 * down, and a recreated device must be attachable again.
 */
void serial_test_iocost_model_removal(void)
{
	struct iocost_model *skel, *skel2;
	unsigned int maj, min;
	char dev[32], model[32];
	int err;

	if (!iocost_test_env())
		return;

	skel = iocost_model__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	err = nullb_create("iocost_removal", dev, sizeof(dev));
	if (!ASSERT_OK(err, "nullb_create"))
		goto out;
	if (sscanf(dev, "%u:%u", &maj, &min) != 2) {
		ASSERT_TRUE(false, "dev_parse");
		goto out;
	}

	skel->struct_ops.iocost_2x->dev = (__u32)makedev(maj, min);
	err = iocost_model__load(skel);
	if (!ASSERT_OK(err, "skel_load"))
		goto out;

	err = iocost_model__attach(skel);
	if (!ASSERT_OK(err, "attach"))
		goto out;

	err = readback_model(dev, model, sizeof(model));
	if (ASSERT_OK(err, "readback"))
		ASSERT_STREQ(model, "bpf", "model_bpf");

	/* remove the device out from under the attached model */
	if (!ASSERT_OK(nullb_remove("iocost_removal"), "nullb_remove"))
		goto detach;

	/* the ejection drops the device from the cgroup files */
	err = readback_model(dev, model, sizeof(model));
	ASSERT_ERR(err, "readback_after_removal");

	err = write_cost_model(dev, "model=bpf");
	ASSERT_ERR(err, "model_bpf_after_removal");

detach:
	/*
	 * detaching after the device is gone must be a clean no-op;
	 * this exercises the eject-then-detach ordering in the kernel
	 */
	bpf_link__destroy(skel->links.iocost_2x);
	skel->links.iocost_2x = NULL;

	/* the same attach and detach against a recreated device */
	skel2 = iocost_model__open();
	if (!ASSERT_OK_PTR(skel2, "skel2_open"))
		goto out;

	err = nullb_create("iocost_removal", dev, sizeof(dev));
	if (!ASSERT_OK(err, "nullb_create_again"))
		goto out2;
	if (sscanf(dev, "%u:%u", &maj, &min) != 2) {
		ASSERT_TRUE(false, "dev_parse_again");
		goto out2;
	}

	skel2->struct_ops.iocost_2x->dev = (__u32)makedev(maj, min);
	err = iocost_model__load(skel2);
	if (!ASSERT_OK(err, "skel2_load"))
		goto out2;

	err = iocost_model__attach(skel2);
	if (!ASSERT_OK(err, "attach_again"))
		goto out2;

	err = readback_model(dev, model, sizeof(model));
	if (ASSERT_OK(err, "readback_again"))
		ASSERT_STREQ(model, "bpf", "model_bpf_again");

	bpf_link__destroy(skel2->links.iocost_2x);
	skel2->links.iocost_2x = NULL;

	err = readback_model(dev, model, sizeof(model));
	if (ASSERT_OK(err, "readback_after_detach_again"))
		ASSERT_STREQ(model, "linear", "model_linear_again");

out2:
	iocost_model__destroy(skel2);
out:
	nullb_remove("iocost_removal");
	iocost_model__destroy(skel);
}
