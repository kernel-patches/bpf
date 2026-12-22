// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2022-2024 Red Hat */
#include "hid.skel.h"
#include "hid_common.h"
#include <bpf/bpf.h>

struct hid_hw_request_syscall_args {
	__u8 data[MAX_BUF_SIZE];
	unsigned int hid;
	int retval;
	size_t size;
	enum hid_report_type type;
	__u8 request_type;
};

FIXTURE(hid_bpf) {
	struct uhid_device hid;
	int hidraw_fd;
	struct hid *skel;
	struct bpf_link *hid_links[3]; /* max number of programs loaded in a single test */
};
static void detach_bpf(FIXTURE_DATA(hid_bpf) * self)
{
	int i;

	if (self->hidraw_fd)
		close(self->hidraw_fd);
	self->hidraw_fd = 0;

	if (!self->skel)
		return;

	hid__detach(self->skel);

	for (i = 0; i < ARRAY_SIZE(self->hid_links); i++) {
		if (self->hid_links[i])
			bpf_link__destroy(self->hid_links[i]);
	}

	hid__destroy(self->skel);
	self->skel = NULL;
}

FIXTURE_TEARDOWN(hid_bpf) {
	void *uhid_err;

	uhid_destroy(_metadata, &self->hid);

	detach_bpf(self);
	pthread_join(self->hid.tid, &uhid_err);
}
#define TEARDOWN_LOG(fmt, ...) do { \
	TH_LOG(fmt, ##__VA_ARGS__); \
	hid_bpf_teardown(_metadata, self, variant); \
} while (0)

FIXTURE_VARIANT(hid_bpf) {
	__u8 *rdesc;
	size_t rdesc_size;
};

FIXTURE_VARIANT_ADD(hid_bpf, numbered) {
	.rdesc = rdesc,
	.rdesc_size = sizeof(rdesc),
};

FIXTURE_VARIANT_ADD(hid_bpf, unnumbered) {
	.rdesc = fido2_rdesc,
	.rdesc_size = sizeof(fido2_rdesc),
};

FIXTURE_SETUP(hid_bpf)
{
	int err;

	err = setup_uhid(_metadata, &self->hid, BUS_USB, 0x0001, 0x0a36,
			 variant->rdesc, variant->rdesc_size);
	ASSERT_OK(err);
}

struct test_program {
	const char *name;
	int insert_head;
};
#define LOAD_PROGRAMS(progs) \
	load_programs(progs, ARRAY_SIZE(progs), false, _metadata, self, variant)
#define LOAD_PROGRAMS_MAY_FAIL(progs) \
	load_programs(progs, ARRAY_SIZE(progs), true, _metadata, self, variant)
#define LOAD_BPF \
	load_programs(NULL, 0, false, _metadata, self, variant)
static int load_programs(const struct test_program programs[],
			 const size_t progs_count,
			 bool load_may_fail,
			 struct __test_metadata *_metadata,
			 FIXTURE_DATA(hid_bpf) * self,
			 const FIXTURE_VARIANT(hid_bpf) * variant)
{
	struct bpf_map *iter_map;
	int err = -EINVAL;

	ASSERT_LE(progs_count, ARRAY_SIZE(self->hid_links))
		TH_LOG("too many programs are to be loaded");

	/* open the bpf file */
	self->skel = hid__open();
	ASSERT_OK_PTR(self->skel) TEARDOWN_LOG("Error while calling hid__open");

	/*
	 * Disable all struct_ops maps by default so libbpf does not autoload
	 * programs referenced by maps that are unrelated to the current test.
	 */
	bpf_object__for_each_map(iter_map, *self->skel->skeleton->obj) {
		if (bpf_map__type(iter_map) == BPF_MAP_TYPE_STRUCT_OPS) {
			err = bpf_map__set_autocreate(iter_map, false);
			ASSERT_OK(err) TH_LOG("can not disable struct_ops map '%s'",
					      bpf_map__name(iter_map));
		}

		bpf_map__set_autoattach(iter_map, false);
	}

	for (int i = 0; i < progs_count; i++) {
		struct bpf_program *prog;
		struct bpf_map *map;
		int *ops_hid_id;

		prog = bpf_object__find_program_by_name(*self->skel->skeleton->obj,
							programs[i].name);
		ASSERT_OK_PTR(prog) TH_LOG("can not find program by name '%s'", programs[i].name);

		bpf_program__set_autoload(prog, true);

		map = bpf_object__find_map_by_name(*self->skel->skeleton->obj,
							  programs[i].name + 4);
		ASSERT_OK_PTR(map) TH_LOG("can not find struct_ops by name '%s'",
					  programs[i].name + 4);

		err = bpf_map__set_autocreate(map, true);
		ASSERT_OK(err) TH_LOG("can not enable struct_ops map '%s'",
				      programs[i].name + 4);

		/* hid_id is the first field of struct hid_bpf_ops */
		ops_hid_id = bpf_map__initial_value(map, NULL);
		ASSERT_OK_PTR(ops_hid_id) TH_LOG("unable to retrieve struct_ops data");

		*ops_hid_id = self->hid.hid_id;
	}

	err = hid__load(self->skel);
	if (err && load_may_fail)
		return err;

	ASSERT_OK(err) TH_LOG("hid_skel_load failed: %d", err);

	for (int i = 0; i < progs_count; i++) {
		struct bpf_map *map;

		map = bpf_object__find_map_by_name(*self->skel->skeleton->obj,
							  programs[i].name + 4);
		ASSERT_OK_PTR(map) TH_LOG("can not find struct_ops by name '%s'",
					  programs[i].name + 4);

		self->hid_links[i] = bpf_map__attach_struct_ops(map);
		ASSERT_OK_PTR(self->hid_links[i]) TH_LOG("failed to attach struct ops '%s'",
							 programs[i].name + 4);
	}

	hid__attach(self->skel);

	self->hidraw_fd = open_hidraw(&self->hid);
	ASSERT_GE(self->hidraw_fd, 0) TH_LOG("open_hidraw");
	return 0;
}

/*
 * A simple test to see if the fixture is working fine.
 * If this fails, none of the other tests will pass.
 */
TEST_F(hid_bpf, test_create_uhid)
{
}

/*
 * Attach hid_first_event to the given uhid device,
 * retrieve and open the matching hidraw node,
 * inject one event in the uhid device,
 * check that the program sees it and can change the data
 */
TEST_F(hid_bpf, raw_event)
{
	const struct test_program progs[] = {
		{ .name = "hid_first_event" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* check that the program is correctly loaded */
	ASSERT_EQ(self->skel->data->callback_check, 52) TH_LOG("callback_check1");
	ASSERT_EQ(self->skel->data->callback2_check, 52) TH_LOG("callback2_check1");

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* check that hid_first_event() was executed */
	ASSERT_EQ(self->skel->data->callback_check, 42) TH_LOG("callback_check1");

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[2], 47);

	/* inject another event */
	memset(buf, 0, sizeof(buf));
	buf[0] = 1;
	buf[1] = 47;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* check that hid_first_event() was executed */
	ASSERT_EQ(self->skel->data->callback_check, 47) TH_LOG("callback_check1");

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[2], 52);
}

/*
 * Attach hid_first_event to the given uhid device,
 * retrieve and open the matching hidraw node,
 * inject one event in the uhid device,
 * check that the program sees it and can change the data
 */
TEST_F(hid_bpf, subprog_raw_event)
{
	const struct test_program progs[] = {
		{ .name = "hid_subprog_first_event" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[2], 47);

	/* inject another event */
	memset(buf, 0, sizeof(buf));
	buf[0] = 1;
	buf[1] = 47;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[2], 52);
}

/*
 * Attach hid_first_event to the given uhid device,
 * attempt at re-attaching it, we should not lock and
 * return an invalid struct bpf_link
 */
TEST_F(hid_bpf, multiple_attach)
{
	const struct test_program progs[] = {
		{ .name = "hid_first_event" },
	};
	struct bpf_link *link;

	LOAD_PROGRAMS(progs);

	link = bpf_map__attach_struct_ops(self->skel->maps.first_event);
	ASSERT_NULL(link) TH_LOG("unexpected return value when re-attaching the struct_ops");
}

/*
 * Ensures that we can attach/detach programs
 */
TEST_F(hid_bpf, test_attach_detach)
{
	const struct test_program progs[] = {
		{ .name = "hid_first_event" },
		{ .name = "hid_second_event" },
	};
	struct bpf_link *link;
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err, link_fd;

	LOAD_PROGRAMS(progs);

	link = self->hid_links[0];
	ASSERT_OK_PTR(link) TH_LOG("HID-BPF link not created");

	link_fd = bpf_link__fd(link);
	ASSERT_GE(link_fd, 0) TH_LOG("HID-BPF link FD not valid");

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[2], 47);

	/* make sure both programs are run */
	ASSERT_EQ(buf[3], 52);

	/* pin the first program and immediately unpin it */
#define PIN_PATH "/sys/fs/bpf/hid_first_event"
	err = bpf_obj_pin(link_fd, PIN_PATH);
	ASSERT_OK(err) TH_LOG("error while calling bpf_obj_pin");
	remove(PIN_PATH);
#undef PIN_PATH
	usleep(100000);

	/* detach the program */
	detach_bpf(self);

	self->hidraw_fd = open_hidraw(&self->hid);
	ASSERT_GE(self->hidraw_fd, 0) TH_LOG("open_hidraw");

	/* inject another event */
	memset(buf, 0, sizeof(buf));
	buf[0] = 1;
	buf[1] = 47;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw_no_bpf");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[1], 47);
	ASSERT_EQ(buf[2], 0);
	ASSERT_EQ(buf[3], 0);

	/* re-attach our program */

	LOAD_PROGRAMS(progs);

	/* inject one event */
	memset(buf, 0, sizeof(buf));
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[2], 47);
	ASSERT_EQ(buf[3], 52);
}

/*
 * Attach hid_change_report_id to the given uhid device,
 * retrieve and open the matching hidraw node,
 * inject one event in the uhid device,
 * check that the program sees it and can change the data
 */
TEST_F(hid_bpf, test_hid_change_report)
{
	const struct test_program progs[] = {
		{ .name = "hid_change_report_id" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 9) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 2);
	ASSERT_EQ(buf[1], 42);
	ASSERT_EQ(buf[2], 0) TH_LOG("leftovers_from_previous_test");
}

/*
 * Call hid_bpf_input_report against the given uhid device,
 * check that the program is called and does the expected.
 */
TEST_F(hid_bpf, test_hid_user_input_report_call)
{
	struct hid_hw_request_syscall_args args = {
		.retval = -1,
		.size = MAX_BUF_SIZE,
	};
	DECLARE_LIBBPF_OPTS(bpf_test_run_opts, tattrs,
			    .ctx_in = &args,
			    .ctx_size_in = sizeof(args),
	);
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err, prog_fd;

	LOAD_BPF;

	args.hid = self->hid.hid_id;
	args.data[0] = 1; /* report ID */
	args.data[1] = 2;
	args.data[2] = 42;

	if (variant->rdesc == fido2_rdesc)
		args.data[0] = 0;

	prog_fd = bpf_program__fd(self->skel->progs.hid_user_input_report);

	/* check that there is no data to read from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, -1) TH_LOG("read_hidraw");

	err = bpf_prog_test_run_opts(prog_fd, &tattrs);

	ASSERT_OK(err) TH_LOG("error while calling bpf_prog_test_run_opts");

	ASSERT_EQ(args.retval, 0);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	if (variant->rdesc == rdesc) {
		ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	} else {
		ASSERT_EQ(err, 64)
		TH_LOG("read_hidraw");
	}
	ASSERT_EQ(buf[0], args.data[0]);
	ASSERT_EQ(buf[1], 2);
	ASSERT_EQ(buf[2], 42);
}

/*
 * Call hid_bpf_hw_output_report against the given uhid device,
 * check that the program is called and does the expected.
 */
TEST_F(hid_bpf, test_hid_user_output_report_call)
{
	struct hid_hw_request_syscall_args args = {
		.retval = -1,
		.size = MAX_BUF_SIZE,
	};
	DECLARE_LIBBPF_OPTS(bpf_test_run_opts, tattrs,
			    .ctx_in = &args,
			    .ctx_size_in = sizeof(args),
	);
	int err, cond_err, prog_fd;
	struct timespec time_to_wait;

	LOAD_BPF;

	args.hid = self->hid.hid_id;
	args.data[0] = 1; /* report ID */
	args.data[1] = 2;
	args.data[2] = 42;

	if (variant->rdesc == fido2_rdesc)
		args.data[0] = 0;

	prog_fd = bpf_program__fd(self->skel->progs.hid_user_output_report);

	pthread_mutex_lock(&uhid_output_mtx);

	memset(output_report, 0, sizeof(output_report));
	clock_gettime(CLOCK_REALTIME, &time_to_wait);
	time_to_wait.tv_sec += 2;

	err = bpf_prog_test_run_opts(prog_fd, &tattrs);
	cond_err = pthread_cond_timedwait(&uhid_output_cond, &uhid_output_mtx, &time_to_wait);

	ASSERT_OK(err) TH_LOG("error while calling bpf_prog_test_run_opts");
	ASSERT_OK(cond_err) TH_LOG("error while calling waiting for the condition");

	if (variant->rdesc == rdesc) {
		ASSERT_EQ(args.retval, 3);
	} else if (variant->rdesc == fido2_rdesc) {
		ASSERT_EQ(args.retval, 65)
		TH_LOG("report size error, should have 64 + 1 extra byte for the report ID 0");
	}

	ASSERT_EQ(output_report[0], args.data[0]);
	ASSERT_EQ(output_report[1], 2);
	ASSERT_EQ(output_report[2], 42);

	pthread_mutex_unlock(&uhid_output_mtx);
}

/*
 * Call hid_hw_raw_request against the given uhid device,
 * check that the program is called and does the expected.
 */
TEST_F(hid_bpf, test_hid_user_raw_request_call)
{
	struct hid_hw_request_syscall_args args = {
		.retval = -1,
		.type = HID_FEATURE_REPORT,
		.request_type = HID_REQ_GET_REPORT,
		.size = MAX_BUF_SIZE,
	};
	DECLARE_LIBBPF_OPTS(bpf_test_run_opts, tattrs,
			    .ctx_in = &args,
			    .ctx_size_in = sizeof(args),
	);
	int err, prog_fd;

	LOAD_BPF;

	args.hid = self->hid.hid_id;
	args.data[0] = 1; /* report ID */

	prog_fd = bpf_program__fd(self->skel->progs.hid_user_raw_request);

	err = bpf_prog_test_run_opts(prog_fd, &tattrs);
	ASSERT_OK(err) TH_LOG("error while calling bpf_prog_test_run_opts");

	ASSERT_EQ(args.retval, 2);

	ASSERT_EQ(args.data[1], 2);
}

/*
 * Call hid_hw_raw_request against the given uhid device,
 * check that the program is called and does the expected.
 */
TEST_F(hid_bpf, test_hid_user_raw_request_call_eio)
{
	struct hid_hw_request_syscall_args args = {
		.retval = -1,
		.type = HID_FEATURE_REPORT,
		.request_type = HID_REQ_GET_PROTOCOL,
		.size = MAX_BUF_SIZE,
	};
	DECLARE_LIBBPF_OPTS(bpf_test_run_opts, tattrs,
			    .ctx_in = &args,
			    .ctx_size_in = sizeof(args),
	);
	int err, prog_fd;

	LOAD_BPF;

	args.hid = self->hid.hid_id;
	args.data[0] = 1; /* report ID */

	prog_fd = bpf_program__fd(self->skel->progs.hid_user_raw_request);

	err = bpf_prog_test_run_opts(prog_fd, &tattrs);
	ASSERT_OK(err) TH_LOG("error while calling bpf_prog_test_run_opts");

	ASSERT_EQ(args.retval, -EIO);
}

/*
 * Call hid_hw_raw_request against the given uhid device,
 * check that the program is called and prevents the
 * call to uhid.
 */
TEST_F(hid_bpf, test_hid_filter_raw_request_call)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_filter_raw_request" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* first check that we did not attach to device_event */

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[1], 42);
	ASSERT_EQ(buf[2], 0) TH_LOG("leftovers_from_previous_test");

	/* now check that our program is preventing hid_hw_raw_request() */

	/* emit hid_hw_raw_request from hidraw */
	/* Get Feature */
	memset(buf, 0, sizeof(buf));
	buf[0] = 0x1; /* Report Number */
	err = ioctl(self->hidraw_fd, HIDIOCGFEATURE(sizeof(buf)), buf);
	ASSERT_LT(err, 0) TH_LOG("unexpected success while reading HIDIOCGFEATURE: %d", err);
	ASSERT_EQ(errno, 20) TH_LOG("unexpected error code while reading HIDIOCGFEATURE: %d",
				    errno);

	/* remove our bpf program and check that we can now emit commands */

	/* detach the program */
	detach_bpf(self);

	self->hidraw_fd = open_hidraw(&self->hid);
	ASSERT_GE(self->hidraw_fd, 0) TH_LOG("open_hidraw");

	err = ioctl(self->hidraw_fd, HIDIOCGFEATURE(sizeof(buf)), buf);
	ASSERT_GE(err, 0) TH_LOG("error while reading HIDIOCGFEATURE: %d", err);
}

/*
 * Call hid_hw_raw_request against the given uhid device,
 * check that the program is called and can issue the call
 * to uhid and transform the answer.
 */
TEST_F(hid_bpf, test_hid_change_raw_request_call)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_hidraw_raw_request" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* emit hid_hw_raw_request from hidraw */
	/* Get Feature */
	memset(buf, 0, sizeof(buf));
	buf[0] = 0x1; /* Report Number */
	err = ioctl(self->hidraw_fd, HIDIOCGFEATURE(sizeof(buf)), buf);
	ASSERT_EQ(err, 3) TH_LOG("unexpected returned size while reading HIDIOCGFEATURE: %d", err);

	ASSERT_EQ(buf[0], 2);
	ASSERT_EQ(buf[1], 3);
	ASSERT_EQ(buf[2], 4);
}

/*
 * Call hid_hw_raw_request against the given uhid device,
 * check that the program is not making infinite loops.
 */
TEST_F(hid_bpf, test_hid_infinite_loop_raw_request_call)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_infinite_loop_raw_request" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* emit hid_hw_raw_request from hidraw */
	/* Get Feature */
	memset(buf, 0, sizeof(buf));
	buf[0] = 0x1; /* Report Number */
	err = ioctl(self->hidraw_fd, HIDIOCGFEATURE(sizeof(buf)), buf);
	ASSERT_EQ(err, 3) TH_LOG("unexpected returned size while reading HIDIOCGFEATURE: %d", err);
}

/*
 * Call hid_hw_output_report against the given uhid device,
 * check that the program is called and prevents the
 * call to uhid.
 */
TEST_F(hid_bpf, test_hid_filter_output_report_call)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_filter_output_report" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* first check that we did not attach to device_event */

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[1], 42);
	ASSERT_EQ(buf[2], 0) TH_LOG("leftovers_from_previous_test");

	/* now check that our program is preventing hid_hw_output_report() */

	buf[0] = 1; /* report ID */
	buf[1] = 2;
	buf[2] = 42;

	err = write(self->hidraw_fd, buf, 3);
	ASSERT_LT(err, 0) TH_LOG("unexpected success while sending hid_hw_output_report: %d", err);
	ASSERT_EQ(errno, 25) TH_LOG("unexpected error code while sending hid_hw_output_report: %d",
				    errno);

	/* remove our bpf program and check that we can now emit commands */

	/* detach the program */
	detach_bpf(self);

	self->hidraw_fd = open_hidraw(&self->hid);
	ASSERT_GE(self->hidraw_fd, 0) TH_LOG("open_hidraw");

	err = write(self->hidraw_fd, buf, 3);
	ASSERT_GE(err, 0) TH_LOG("error while sending hid_hw_output_report: %d", err);
}

/*
 * Call hid_hw_output_report against the given uhid device,
 * check that the program is called and can issue the call
 * to uhid and transform the answer.
 */
TEST_F(hid_bpf, test_hid_change_output_report_call)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_hidraw_output_report" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* emit hid_hw_output_report from hidraw */
	buf[0] = 1; /* report ID */
	buf[1] = 2;
	buf[2] = 42;

	err = write(self->hidraw_fd, buf, 10);
	ASSERT_EQ(err, 2) TH_LOG("unexpected returned size while sending hid_hw_output_report: %d",
				 err);
}

/*
 * Call hid_hw_output_report against the given uhid device,
 * check that the program is not making infinite loops.
 */
TEST_F(hid_bpf, test_hid_infinite_loop_output_report_call)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_infinite_loop_output_report" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* emit hid_hw_output_report from hidraw */
	buf[0] = 1; /* report ID */
	buf[1] = 2;
	buf[2] = 42;

	err = write(self->hidraw_fd, buf, 8);
	ASSERT_EQ(err, 2) TH_LOG("unexpected returned size while sending hid_hw_output_report: %d",
				 err);
}

/*
 * Attach hid_multiply_event_wq to the given uhid device,
 * retrieve and open the matching hidraw node,
 * inject one event in the uhid device,
 * check that the program sees it and can add extra data
 */
TEST_F(hid_bpf, test_multiply_events_wq)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_multiply_events_wq" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[1], 47);

	usleep(100000);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 9) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 2);
	ASSERT_EQ(buf[1], 3);
}

/*
 * Attach hid_multiply_event to the given uhid device,
 * retrieve and open the matching hidraw node,
 * inject one event in the uhid device,
 * check that the program sees it and can add extra data
 */
TEST_F(hid_bpf, test_multiply_events)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_multiply_events" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 9) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 2);
	ASSERT_EQ(buf[1], 47);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 9) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 2);
	ASSERT_EQ(buf[1], 52);
}

/*
 * Call hid_bpf_input_report against the given uhid device,
 * check that the program is not making infinite loops.
 */
TEST_F(hid_bpf, test_hid_infinite_loop_input_report_call)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_infinite_loop_input_report" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* emit hid_hw_output_report from hidraw */
	buf[0] = 1; /* report ID */
	buf[1] = 2;
	buf[2] = 42;

	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[1], 3);

	/* read the data from hidraw: hid_bpf_try_input_report should work exactly one time */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[1], 4);

	/* read the data from hidraw: there should be none */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, -1) TH_LOG("read_hidraw");
}

/*
 * Attach hid_insert{0,1,2} to the given uhid device,
 * retrieve and open the matching hidraw node,
 * inject one event in the uhid device,
 * check that the programs have been inserted in the correct order.
 */
TEST_F(hid_bpf, test_hid_attach_flags)
{
	const struct test_program progs[] = {
		{
			.name = "hid_test_insert2",
			.insert_head = 0,
		},
		{
			.name = "hid_test_insert1",
			.insert_head = 1,
		},
		{
			.name = "hid_test_insert3",
			.insert_head = 0,
		},
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* inject one event */
	buf[0] = 1;
	uhid_send_event(_metadata, &self->hid, buf, 6);

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 6) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[1], 1);
	ASSERT_EQ(buf[2], 2);
	ASSERT_EQ(buf[3], 3);
}

/*
 * Attach hid_rdesc_fixup to the given uhid device,
 * retrieve and open the matching hidraw node,
 * check that the hidraw report descriptor has been updated.
 */
TEST_F(hid_bpf, test_rdesc_fixup)
{
	struct hidraw_report_descriptor rpt_desc = {0};
	const struct test_program progs[] = {
		{ .name = "hid_rdesc_fixup" },
	};
	int err, desc_size;

	if (variant->rdesc != rdesc)
		SKIP(return, "not compatible report descriptor");

	LOAD_PROGRAMS(progs);

	/* check that hid_rdesc_fixup() was executed */
	ASSERT_EQ(self->skel->data->callback2_check, 0x21);

	/* read the exposed report descriptor from hidraw */
	err = ioctl(self->hidraw_fd, HIDIOCGRDESCSIZE, &desc_size);
	ASSERT_GE(err, 0) TH_LOG("error while reading HIDIOCGRDESCSIZE: %d", err);

	/* ensure the new size of the rdesc is bigger than the old one */
	ASSERT_GT(desc_size, sizeof(rdesc));

	rpt_desc.size = desc_size;
	err = ioctl(self->hidraw_fd, HIDIOCGRDESC, &rpt_desc);
	ASSERT_GE(err, 0) TH_LOG("error while reading HIDIOCGRDESC: %d", err);

	ASSERT_EQ(rpt_desc.value[4], 0x42);
}

TEST_F(hid_bpf, test_rdesc_fixup_get_data_overflow)
{
	const struct test_program progs[] = {
		{ .name = "hid_rdesc_fixup_get_data_overflow" },
	};

	/* newer verifier can detect the overflow at load time */
	if (LOAD_PROGRAMS_MAY_FAIL(progs))
		return;

	ASSERT_EQ(self->skel->bss->get_data_overflow_check, 1);
}

TEST_F(hid_bpf, test_rdesc_fixup_change_uniq_name_phys)
{
	const struct test_program progs[] = {
		{ .name = "hid_rdesc_fixup_change_uniq_name_phys" },
	};
	char expected[256], buf[256] = {};
	int err;

	LOAD_PROGRAMS(progs);

	err = ioctl(self->hidraw_fd, HIDIOCGRAWNAME(sizeof(buf)), buf);
	ASSERT_GE(err, 0) TH_LOG("HIDIOCGRAWNAME");
	ASSERT_STREQ("name coming from bpf", buf);

	snprintf(expected, sizeof(expected), "%d phys:coming:from:bpf", self->hid.dev_id);

	err = ioctl(self->hidraw_fd, HIDIOCGRAWPHYS(sizeof(buf)), buf);
	ASSERT_GE(err, 0) TH_LOG("HIDIOCGRAWPHYS");
	ASSERT_STREQ(expected, buf);

	err = ioctl(self->hidraw_fd, HIDIOCGRAWUNIQ(sizeof(buf)), buf);
	ASSERT_GE(err, 0) TH_LOG("HIDIOCGRAWUNIQ");
	ASSERT_STREQ("uniq:coming:from:bpf", buf);

}

struct race_thread_args {
	struct __test_metadata *_metadata;
	FIXTURE_DATA(hid_bpf) * self;
	bool done;
	int ret;
};

/* wait up to @ms milliseconds for *flag, set by another thread */
static bool wait_for_flag(bool *flag, int ms)
{
	for (int i = 0; i < ms && !__atomic_load_n(flag, __ATOMIC_ACQUIRE); i++)
		usleep(1000);

	return __atomic_load_n(flag, __ATOMIC_ACQUIRE);
}

static void set_flag(bool *flag)
{
	__atomic_store_n(flag, true, __ATOMIC_RELEASE);
}

static void *raw_request_thread(void *arg)
{
	struct race_thread_args *args = arg;
	struct hid_hw_request_syscall_args req = {
		.retval = -1,
		.type = HID_FEATURE_REPORT,
		.request_type = HID_REQ_GET_REPORT,
		.size = MAX_BUF_SIZE,
	};
	DECLARE_LIBBPF_OPTS(bpf_test_run_opts, tattrs,
			    .ctx_in = &req,
			    .ctx_size_in = sizeof(req),
	);
	int err;

	req.hid = args->self->hid.hid_id;
	req.data[0] = 1; /* report ID */

	err = bpf_prog_test_run_opts(bpf_program__fd(args->self->skel->progs.hid_user_raw_request),
				     &tattrs);
	args->ret = err ?: req.retval;
	set_flag(&args->done);

	return NULL;
}

static int unbind_hid_device(struct uhid_device *hid)
{
	char path[PATH_MAX], name[32];
	int fd, len, ret = 0;

	len = snprintf(name, sizeof(name), "%04X:%04X:%04X.%04X",
		       hid->bus, hid->vid, hid->pid, hid->hid_id);
	snprintf(path, sizeof(path), "/sys/bus/hid/devices/%s/driver/unbind", name);

	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -errno;

	if (write(fd, name, len) != len)
		ret = -errno;

	close(fd);
	return ret;
}

static void *unbind_thread(void *arg)
{
	struct race_thread_args *args = arg;

	args->ret = unbind_hid_device(&args->self->hid);
	set_flag(&args->done);

	return NULL;
}

/*
 * Unbind the device while hid_bpf_hw_request() is in flight.
 *
 * Unbinding the driver (or reprobing the device) frees the reports in
 * hid_close_report(), and hid_bpf_hw_request() uses them: the unbind must
 * wait for the HID-BPF calls in flight.
 *
 * The request is held in the transport: uhid waits for userspace to answer
 * UHID_GET_REPORT. The unbind must not complete before the answer.
 */
TEST_F(hid_bpf, test_unbind_race_raw_request)
{
	struct race_thread_args request = {
		._metadata = _metadata,
		.self = self,
	};
	struct race_thread_args unbind = {
		._metadata = _metadata,
		.self = self,
	};
	pthread_t request_tid, unbind_tid;
	bool unbound_during_request;
	int err;

	LOAD_BPF;

	uhid_hold_get_report(&self->hid);

	err = pthread_create(&request_tid, NULL, raw_request_thread, &request);
	ASSERT_EQ(err, 0) TH_LOG("could not start the request thread: %d", err);

	ASSERT_TRUE(uhid_wait_get_report(&self->hid)) TH_LOG("the request never reached uhid");

	err = pthread_create(&unbind_tid, NULL, unbind_thread, &unbind);
	ASSERT_EQ(err, 0) TH_LOG("could not start the unbind thread: %d", err);

	/* give the unbind one second to (wrongly) complete */
	unbound_during_request = wait_for_flag(&unbind.done, 1000);

	ASSERT_OK(uhid_get_report_reply(_metadata, &self->hid));

	pthread_join(request_tid, NULL);
	pthread_join(unbind_tid, NULL);

	ASSERT_EQ(unbind.ret, 0) TH_LOG("unbind failed: %d", unbind.ret);
	ASSERT_FALSE(unbound_during_request)
		TH_LOG("the device was unbound under hid_bpf_hw_request()");
	ASSERT_EQ(request.ret, 2);
}

static void *input_event_thread(void *arg)
{
	struct race_thread_args *args = arg;
	struct __test_metadata *_metadata = args->_metadata;
	__u8 buf[3] = { 1, 2, 3 };

	args->ret = uhid_send_event(_metadata, &args->self->hid, buf, sizeof(buf));
	set_flag(&args->done);

	return NULL;
}

/*
 * Detach a hid_device_event program while it runs.
 *
 * Once the detach returned, the program must not run anymore. The program
 * (test_slow_event) keeps running until userspace tells it the detach
 * returned, or for one second, and records which came first.
 */
TEST_F(hid_bpf, test_unreg_race_device_event)
{
	const struct test_program progs[] = {
		{ .name = "hid_test_slow_event" },
	};
	struct race_thread_args event = {
		._metadata = _metadata,
		.self = self,
	};
	pthread_t tid;
	int err;

	LOAD_PROGRAMS(progs);

	self->skel->bss->slow_event_armed = 1;

	err = pthread_create(&tid, NULL, input_event_thread, &event);
	ASSERT_EQ(err, 0) TH_LOG("could not start the event thread: %d", err);

	for (int i = 0; i < 2000 && !self->skel->bss->slow_event_entered; i++)
		usleep(1000);
	ASSERT_TRUE(self->skel->bss->slow_event_entered)
		TH_LOG("the program never ran");

	err = bpf_link__detach(self->hid_links[0]);
	self->skel->bss->slow_event_detached = 1;

	pthread_join(tid, NULL);

	ASSERT_OK(err) TH_LOG("detach failed: %d", err);
	ASSERT_OK(event.ret) TH_LOG("sending the event failed: %d", event.ret);
	ASSERT_EQ(self->skel->bss->slow_event_ran_after_detach, 0)
		TH_LOG("the program was still running after its detach returned");
}

/*
 * A device may send a report longer than its report descriptor declares,
 * and so longer than the buffer HID-BPF gives its programs: the programs
 * get what fits, and so does hidraw.
 */
TEST_F(hid_bpf, test_device_event_oversized_report)
{
	const struct test_program progs[] = {
		{ .name = "hid_first_event" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* inject one event, longer than any report the descriptor declares */
	buf[0] = 1;
	buf[1] = 42;
	memset(&buf[3], 0xaa, sizeof(buf) - 3);
	uhid_send_event(_metadata, &self->hid, buf, sizeof(buf));

	/* check that hid_first_event() was executed */
	ASSERT_EQ(self->skel->data->callback_check, 42) TH_LOG("callback_check1");

	/* read the data from hidraw: cut to the buffer */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_GT(err, 0) TH_LOG("read_hidraw");
	ASSERT_LT(err, sizeof(buf)) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[2], 47);
	ASSERT_EQ(buf[err - 1], 0xaa);
}

/*
 * Same, with a program that sets ctx->size to 0, which keeps the size the
 * report came with: that size must be the one cut to the buffer, not the
 * device's. Otherwise the HID core gets the buffer with the device's size:
 * hid_report_raw_event() drops the report, so hidraw gets nothing, but
 * hid_dump_report() and a driver's raw_event() read past the buffer.
 */
TEST_F(hid_bpf, test_device_event_oversized_report_zero_size)
{
	const struct test_program progs[] = {
		{ .name = "hid_zero_size_event" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	int err;

	LOAD_PROGRAMS(progs);

	/* inject one event, longer than any report the descriptor declares */
	buf[0] = 1;
	buf[1] = 42;
	memset(&buf[3], 0xaa, sizeof(buf) - 3);
	uhid_send_event(_metadata, &self->hid, buf, sizeof(buf));

	/* check that hid_zero_size_event() was executed */
	ASSERT_EQ(self->skel->data->callback_check, 42) TH_LOG("callback_check1");

	/* read the data from hidraw: cut to the buffer */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_GT(err, 0) TH_LOG("read_hidraw");
	ASSERT_LT(err, sizeof(buf)) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[2], 47);
	ASSERT_EQ(buf[err - 1], 0xaa);
}

/*
 * A report descriptor the kernel refuses: a report size over 256 bits
 */
static __u8 refused_rdesc[] = {
	0x06, 0x00, 0xff,	/* Usage Page (Vendor Defined Page 1) */
	0x09, 0x01,		/* Usage (Vendor Usage 1) */
	0xa1, 0x01,		/* COLLECTION (Application) */
	0x85, 0x01,			/* REPORT_ID (1) */
	0x09, 0x01,			/* Usage (Vendor Usage 1) */
	0x15, 0x00,			/* LOGICAL_MINIMUM (0) */
	0x26, 0xff, 0x00,		/* LOGICAL_MAXIMUM (255) */
	0x95, 0x01,			/* REPORT_COUNT (1) */
	0x76, 0x00, 0x04,		/* REPORT_SIZE (1024) */
	0x81, 0x02,			/* INPUT (Data,Var,Abs) */
	0xc0,			/* END_COLLECTION */
};

/*
 * A device whose own report descriptor the kernel refuses has no reports
 * until a HID-BPF program fixes it. Attach one that fixes it and also
 * has a hid_device_event hook, then inject an event: the program must see
 * it and be able to change it.
 */
TEST_F(hid_bpf, test_rdesc_fixup_refused_device_event)
{
	const struct test_program progs[] = {
		{ .name = "hid_rdesc_fixup_refused" },
	};
	__u8 buf[MAX_BUF_SIZE] = {0};
	void *uhid_err;
	int err;

	if (variant->rdesc != rdesc)
		SKIP(return, "not compatible report descriptor");

	/*
	 * The fixture's device replaced with one the kernel refuses. It starts
	 * only once the program fixed its descriptor, so the uhid events are
	 * listened to after that.
	 */
	uhid_destroy(_metadata, &self->hid);
	pthread_join(self->hid.tid, &uhid_err);
	close(self->hid.uhid_fd);
	self->hid.pid = 0x0a37;
	self->hid.uhid_fd = open("/dev/uhid", O_RDWR | O_CLOEXEC);
	ASSERT_GE(self->hid.uhid_fd, 0) TH_LOG("open uhid-cdev failed");
	err = uhid_create(_metadata, self->hid.uhid_fd, self->hid.dev_id, self->hid.bus,
			  self->hid.vid, self->hid.pid, refused_rdesc, sizeof(refused_rdesc));
	ASSERT_OK(err) TH_LOG("create uhid device failed");
	self->hid.hid_id = get_hid_id(&self->hid);
	ASSERT_GT(self->hid.hid_id, 0) TH_LOG("Could not locate uhid device id");

	LOAD_PROGRAMS(progs);

	err = uhid_start_listener(_metadata, &self->hid);
	ASSERT_OK(err) TH_LOG("could not start udev listener");

	/* inject one event */
	buf[0] = 1;
	buf[1] = 42;
	uhid_send_event(_metadata, &self->hid, buf, 9);

	/* check that hid_refused_event() was executed */
	ASSERT_EQ(self->skel->data->callback_check, 42) TH_LOG("callback_check1");

	/* read the data from hidraw */
	memset(buf, 0, sizeof(buf));
	err = read(self->hidraw_fd, buf, sizeof(buf));
	ASSERT_EQ(err, 9) TH_LOG("read_hidraw");
	ASSERT_EQ(buf[0], 1);
	ASSERT_EQ(buf[2], 47);
}

static int libbpf_print_fn(enum libbpf_print_level level,
			   const char *format, va_list args)
{
	char buf[1024];

	if (level == LIBBPF_DEBUG)
		return 0;

	snprintf(buf, sizeof(buf), "# %s", format);

	vfprintf(stdout, buf, args);
	return 0;
}

int main(int argc, char **argv)
{
	/* Use libbpf 1.0 API mode */
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	libbpf_set_print(libbpf_print_fn);

	return test_harness_run(argc, argv);
}
