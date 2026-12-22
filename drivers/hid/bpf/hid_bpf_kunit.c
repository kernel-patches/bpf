// SPDX-License-Identifier: GPL-2.0-only
/*
 * KUnit tests for HID-BPF
 *
 * Included at the end of hid_bpf_struct_ops.c, to reach hid_bpf_reg().
 *
 * The struct_ops and kfuncs are called directly, with a struct hid_bpf_ops
 * filled from C: no BPF program is involved.
 */

#include <kunit/static_stub.h>
#include <kunit/test.h>

/* a vendor defined device with a single 1-byte feature report, ID 1 */
static const u8 hid_bpf_test_rdesc[] = {
	0x06, 0x00, 0xff,	/* Usage Page (Vendor Defined Page 1) */
	0x09, 0x01,		/* Usage (Vendor Usage 1) */
	0xa1, 0x01,		/* Collection (Application) */
	0x85, 0x01,		/*  Report ID (1) */
	0x09, 0x01,		/*  Usage (Vendor Usage 1) */
	0x15, 0x00,		/*  Logical Minimum (0) */
	0x26, 0xff, 0x00,	/*  Logical Maximum (255) */
	0x75, 0x08,		/*  Report Size (8) */
	0x95, 0x01,		/*  Report Count (1) */
	0xb1, 0x02,		/*  Feature (Data,Var,Abs) */
	0xc0,			/* End Collection */
};

static int hid_bpf_test_parse(struct hid_device *hdev)
{
	return hid_parse_report(hdev, hid_bpf_test_rdesc, sizeof(hid_bpf_test_rdesc));
}

static int hid_bpf_test_start(struct hid_device *hdev)
{
	return 0;
}

static void hid_bpf_test_stop(struct hid_device *hdev)
{
}

static int hid_bpf_test_open(struct hid_device *hdev)
{
	return 0;
}

static void hid_bpf_test_close(struct hid_device *hdev)
{
}

#define HID_BPF_TEST_FEATURE_VALUE 0x42

/* answers GET_REPORT of feature 1 with HID_BPF_TEST_FEATURE_VALUE */
static int hid_bpf_test_raw_request(struct hid_device *hdev, unsigned char reportnum,
				    __u8 *buf, size_t len, unsigned char rtype,
				    int reqtype)
{
	if (reportnum != 1 || rtype != HID_FEATURE_REPORT ||
	    reqtype != HID_REQ_GET_REPORT || len < 2)
		return -EIO;

	buf[1] = HID_BPF_TEST_FEATURE_VALUE;
	return 2;
}

static const struct hid_ll_driver hid_bpf_test_ll_driver = {
	.parse = hid_bpf_test_parse,
	.start = hid_bpf_test_start,
	.stop = hid_bpf_test_stop,
	.open = hid_bpf_test_open,
	.close = hid_bpf_test_close,
	.raw_request = hid_bpf_test_raw_request,
};

KUNIT_DEFINE_ACTION_WRAPPER(hid_bpf_test_destroy_device, hid_destroy_device,
			    struct hid_device *);
KUNIT_DEFINE_ACTION_WRAPPER(hid_bpf_test_release_context, hid_bpf_release_context,
			    struct hid_bpf_ctx *);

/* create and add a device, destroyed at the end of the test */
static struct hid_device *hid_bpf_test_create_device(struct kunit *test)
{
	struct hid_device *hdev;

	hdev = hid_allocate_device();
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, hdev);

	/* hid_destroy_device() also frees a device that was never added */
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, hid_bpf_test_destroy_device, hdev));

	hdev->ll_driver = &hid_bpf_test_ll_driver;
	hdev->bus = BUS_VIRTUAL;
	hdev->vendor = 0x0001;
	hdev->product = 0x0a37;
	strscpy(hdev->name, "hid-bpf-kunit", sizeof(hdev->name));

	KUNIT_ASSERT_EQ(test, 0, hid_add_device(hdev));
	/* bound to hid-generic, the reports are parsed */
	KUNIT_ASSERT_NOT_NULL(test, hdev->driver);

	return hdev;
}

/* the device is added, found by HID-BPF, and reachable through a context */
static void hid_bpf_test_device(struct kunit *test)
{
	struct hid_device *hdev, *found;
	struct hid_bpf_ctx *ctx;
	u8 buf[2] = { 1 }; /* report ID */

	hdev = hid_bpf_test_create_device(test);

	found = hid_get_device(hdev->id);
	KUNIT_ASSERT_PTR_EQ(test, found, hdev);
	hid_put_device(found);

	ctx = hid_bpf_allocate_context(hdev->id);
	KUNIT_ASSERT_NOT_NULL(test, ctx);
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, hid_bpf_test_release_context, ctx));
	KUNIT_EXPECT_PTR_EQ(test, ctx->hid, hdev);

	KUNIT_EXPECT_EQ(test, 2, hid_bpf_hw_request(ctx, buf, sizeof(buf), HID_FEATURE_REPORT,
						    HID_REQ_GET_REPORT));
	KUNIT_EXPECT_EQ(test, buf[1], HID_BPF_TEST_FEATURE_VALUE);
}

/*
 * A HID-BPF context holds a reference on the device, like a sleepable
 * program racing the device removal: the hid_device stays allocated after
 * hid_destroy_device(), only its HID-BPF and bus parts are torn down.
 */
static struct hid_bpf_ctx *hid_bpf_test_destroy_pinned(struct kunit *test)
{
	struct hid_bpf_ctx *ctx;
	struct hid_device *hdev;

	hdev = hid_bpf_test_create_device(test);

	ctx = hid_bpf_allocate_context(hdev->id);
	KUNIT_ASSERT_NOT_NULL(test, ctx);
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, hid_bpf_test_release_context, ctx));

	kunit_release_action(test, hid_bpf_test_destroy_device, hdev);

	return ctx;
}

/* the dispatchers must not run on a destroyed device */
static void hid_bpf_test_dispatch_after_destroy(struct kunit *test)
{
	struct hid_bpf_ctx *ctx = hid_bpf_test_destroy_pinned(test);
	struct hid_device *hdev = (struct hid_device *)ctx->hid;
	u8 buf[2] = { 1 }; /* report ID */
	size_t buf_size = sizeof(buf);
	u32 size = sizeof(buf);

	KUNIT_EXPECT_EQ(test, -ENODEV,
			dispatch_hid_bpf_raw_requests(hdev, 1, buf, sizeof(buf),
						      HID_FEATURE_REPORT,
						      HID_REQ_GET_REPORT, 0, false));
	KUNIT_EXPECT_EQ(test, -ENODEV,
			dispatch_hid_bpf_output_report(hdev, buf, sizeof(buf), 0, false));
	KUNIT_EXPECT_PTR_EQ(test, ERR_PTR(-ENODEV),
			    dispatch_hid_bpf_device_event(hdev, HID_INPUT_REPORT, buf,
							  &buf_size, &size, 0, 0, false));
}

KUNIT_DEFINE_ACTION_WRAPPER(hid_bpf_test_put_device, put_device, struct device *);

/*
 * A device with a registered program, and a reference of ours: the device
 * stays allocated after hid_destroy_device(), and must be left with only
 * that reference once the program is unregistered and the device destroyed.
 */
static struct hid_bpf_ops *hid_bpf_test_reg_pinned(struct kunit *test)
{
	struct hid_bpf_ops *ops;
	struct hid_device *hdev;

	hdev = hid_bpf_test_create_device(test);

	ops = kunit_kzalloc(test, sizeof(*ops), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, ops);
	ops->hid_id = hdev->id;

	get_device(&hdev->dev);
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, hid_bpf_test_put_device, &hdev->dev));

	KUNIT_ASSERT_EQ(test, 0, hid_bpf_reg(ops, NULL));
	KUNIT_ASSERT_PTR_EQ(test, ops->hdev, hdev);

	return ops;
}

static void hid_bpf_test_reg_destroy_unreg(struct kunit *test)
{
	struct hid_bpf_ops *ops = hid_bpf_test_reg_pinned(test);
	struct hid_device *hdev = ops->hdev;

	kunit_release_action(test, hid_bpf_test_destroy_device, hdev);

	/* the registration still holds the device, off the bus */
	KUNIT_EXPECT_PTR_EQ(test, ops->hdev, hdev);
	KUNIT_EXPECT_EQ(test, kref_read(&hdev->dev.kobj.kref), 2);

	hid_bpf_unreg(ops, NULL);

	KUNIT_EXPECT_EQ(test, kref_read(&hdev->dev.kobj.kref), 1);
}

static void hid_bpf_test_reg_unreg_destroy(struct kunit *test)
{
	struct hid_bpf_ops *ops = hid_bpf_test_reg_pinned(test);
	struct hid_device *hdev = ops->hdev;

	hid_bpf_unreg(ops, NULL);
	kunit_release_action(test, hid_bpf_test_destroy_device, hdev);

	KUNIT_EXPECT_EQ(test, kref_read(&hdev->dev.kobj.kref), 1);
}

struct hid_bpf_test_event {
	int calls;
	u32 allocated_size;
	u32 size;
	u8 report[2];
};

static int hid_bpf_test_device_event(struct hid_bpf_ctx *ctx, enum hid_report_type type,
				     u64 source)
{
	struct hid_bpf_test_event *ev = kunit_get_current_test()->priv;
	u8 *data = hid_bpf_get_data(ctx, 0, sizeof(ev->report));

	ev->calls++;
	ev->allocated_size = ctx->allocated_size;
	ev->size = ctx->size;
	if (data)
		memcpy(ev->report, data, sizeof(ev->report));

	return 0;
}

/*
 * Attaching a hid_device_event program to a bound device allocates the
 * buffer the dispatcher hands to the program, with its size.
 */
static void hid_bpf_test_device_event_after_reg(struct kunit *test)
{
	struct hid_bpf_test_event ev = {};
	u8 buf[2] = { 1, 0x42 }; /* report ID, value */
	size_t buf_size = sizeof(buf);
	u32 size = sizeof(buf);
	struct hid_bpf_ops *ops;
	struct hid_device *hdev;
	u8 *data;

	hdev = hid_bpf_test_create_device(test);
	test->priv = &ev;

	ops = kunit_kzalloc(test, sizeof(*ops), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, ops);
	ops->hid_id = hdev->id;
	ops->hid_device_event = hid_bpf_test_device_event;

	KUNIT_ASSERT_EQ(test, 0, hid_bpf_reg(ops, NULL));

	data = dispatch_hid_bpf_device_event(hdev, HID_INPUT_REPORT, buf, &buf_size,
					     &size, 0, 0, false);
	KUNIT_EXPECT_FALSE(test, IS_ERR_OR_NULL(data));

	KUNIT_EXPECT_EQ(test, ev.calls, 1);
	KUNIT_EXPECT_GE(test, ev.allocated_size, sizeof(buf));
	KUNIT_EXPECT_EQ(test, ev.size, sizeof(buf));
	KUNIT_EXPECT_MEMEQ(test, ev.report, buf, sizeof(buf));

	hid_bpf_unreg(ops, NULL);
}

static int hid_bpf_test_hw_request(struct hid_bpf_ctx *ctx, unsigned char reportnum,
				   enum hid_report_type rtype, enum hid_class_request reqtype,
				   u64 source)
{
	return 0;
}

/*
 * hid_destroy_device() calls hid_bpf_destroy_device() before
 * hid_destroy_device(), which removes the device from the bus: in between,
 * hid_bpf_reg() still finds the device. It must refuse it.
 */
static void hid_bpf_test_reg_after_destroy(struct kunit *test)
{
	struct hid_bpf_ops *ops;
	struct hid_device *hdev;
	int err;

	hdev = hid_bpf_test_create_device(test);

	ops = kunit_kzalloc(test, sizeof(*ops), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, ops);
	ops->hid_id = hdev->id;
	ops->hid_hw_request = hid_bpf_test_hw_request;

	/* only the HID-BPF part: the device stays on the bus */
	hid_bpf_destroy_device(hdev);

	err = hid_bpf_reg(ops, NULL);
	KUNIT_EXPECT_EQ(test, err, -ENODEV);
	KUNIT_EXPECT_NULL(test, ops->hdev);

	if (!err)
		hid_bpf_unreg(ops, NULL);
}

/*
 * Calling hid_bpf_destroy_device() again, like hid_destroy_device() does
 * at the end of this test, must not touch the references of the attached
 * programs.
 */
static void hid_bpf_test_destroy_attached(struct kunit *test)
{
	struct hid_bpf_ops *ops;
	struct hid_device *hdev;
	unsigned int refs;

	hdev = hid_bpf_test_create_device(test);

	ops = kunit_kzalloc(test, sizeof(*ops), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, ops);
	ops->hid_id = hdev->id;
	ops->hid_hw_request = hid_bpf_test_hw_request;

	KUNIT_ASSERT_EQ(test, 0, hid_bpf_reg(ops, NULL));

	hid_bpf_destroy_device(hdev);
	refs = kref_read(&hdev->dev.kobj.kref);

	hid_bpf_destroy_device(hdev);
	KUNIT_EXPECT_EQ(test, kref_read(&hdev->dev.kobj.kref), refs);

	hid_bpf_unreg(ops, NULL);
}

/*
 * A dispatcher checks hdev->bpf.destroyed under hdev->bpf.srcu: the SRCU
 * must stay usable as long as the device is pinned, and show it destroyed.
 */
static void hid_bpf_test_srcu_outlives_destroy(struct kunit *test)
{
	struct hid_bpf_ctx *ctx = hid_bpf_test_destroy_pinned(test);
	struct hid_device *hdev = (struct hid_device *)ctx->hid;
	int idx;

	idx = srcu_read_lock(&hdev->bpf.srcu);
	KUNIT_EXPECT_TRUE(test, READ_ONCE(hdev->bpf.destroyed));
	srcu_read_unlock(&hdev->bpf.srcu, idx);
}

static void hid_bpf_test_hw_request_after_destroy(struct kunit *test)
{
	struct hid_bpf_ctx *ctx = hid_bpf_test_destroy_pinned(test);
	u8 buf[2] = { 1 }; /* report ID */
	int ret;

	ret = hid_bpf_hw_request(ctx, buf, sizeof(buf), HID_FEATURE_REPORT,
				 HID_REQ_GET_REPORT);
	KUNIT_EXPECT_EQ(test, ret, -ENODEV);
}

/*
 * Unbinding the driver stops the transport and frees the reports: the
 * kfuncs must refuse the device until a driver is bound again.
 */
static void hid_bpf_test_kfuncs_after_unbind(struct kunit *test)
{
	struct hid_bpf_ctx *ctx;
	struct hid_device *hdev;
	u8 buf[2] = { 1 }; /* report ID */

	hdev = hid_bpf_test_create_device(test);

	ctx = hid_bpf_allocate_context(hdev->id);
	KUNIT_ASSERT_NOT_NULL(test, ctx);
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, hid_bpf_test_release_context, ctx));

	device_release_driver(&hdev->dev);
	KUNIT_ASSERT_NULL(test, hdev->driver);

	KUNIT_EXPECT_EQ(test, -ENODEV,
			hid_bpf_hw_request(ctx, buf, sizeof(buf), HID_FEATURE_REPORT,
					   HID_REQ_GET_REPORT));
	KUNIT_EXPECT_EQ(test, -ENODEV, hid_bpf_hw_output_report(ctx, buf, sizeof(buf)));
	KUNIT_EXPECT_EQ(test, -ENODEV,
			hid_bpf_try_input_report(ctx, HID_INPUT_REPORT, buf, sizeof(buf)));

	KUNIT_ASSERT_EQ(test, 1, device_attach(&hdev->dev));
	KUNIT_ASSERT_NOT_NULL(test, hdev->driver);

	KUNIT_EXPECT_EQ(test, 2, hid_bpf_hw_request(ctx, buf, sizeof(buf), HID_FEATURE_REPORT,
						    HID_REQ_GET_REPORT));
	KUNIT_EXPECT_EQ(test, buf[1], HID_BPF_TEST_FEATURE_VALUE);
}

static int hid_bpf_test_noop_event(struct hid_bpf_ctx *ctx, enum hid_report_type type,
				   u64 source)
{
	return 0;
}

static struct hid_bpf_ops *hid_bpf_test_event_ops(struct kunit *test, struct hid_device *hdev)
{
	struct hid_bpf_ops *ops;

	ops = kunit_kzalloc(test, sizeof(*ops), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, ops);
	ops->hid_id = hdev->id;
	ops->hid_device_event = hid_bpf_test_noop_event;

	return ops;
}

/* report ID and value, the longest report of hid_bpf_test_rdesc */
#define HID_BPF_TEST_REPORT_LEN 2

/* size of the device event buffer, 0 without one */
static u32 hid_bpf_test_event_data_size(struct hid_device *hdev)
{
	struct hid_bpf_event_data *event_data;
	u32 size = 0;
	int idx;

	idx = srcu_read_lock(&hdev->bpf.srcu);
	event_data = srcu_dereference(hdev->bpf.event_data, &hdev->bpf.srcu);
	if (event_data)
		size = event_data->size;
	srcu_read_unlock(&hdev->bpf.srcu, idx);

	return size;
}

/*
 * The device event buffer follows the reports: there while the device is
 * bound and a hid_device_event program is attached, holding the longest
 * report.
 */
static void hid_bpf_test_event_data_lifetime(struct kunit *test)
{
	struct hid_device *hdev = hid_bpf_test_create_device(test);
	struct hid_bpf_ops *ops = hid_bpf_test_event_ops(test, hdev);

	KUNIT_ASSERT_EQ(test, 0, hid_bpf_reg(ops, NULL));
	KUNIT_EXPECT_GE(test, hid_bpf_test_event_data_size(hdev), HID_BPF_TEST_REPORT_LEN);

	device_release_driver(&hdev->dev);
	KUNIT_EXPECT_EQ(test, hid_bpf_test_event_data_size(hdev), 0);

	KUNIT_EXPECT_EQ(test, 1, device_attach(&hdev->dev));
	KUNIT_EXPECT_GE(test, hid_bpf_test_event_data_size(hdev), HID_BPF_TEST_REPORT_LEN);

	hid_bpf_unreg(ops, NULL);
	KUNIT_EXPECT_EQ(test, hid_bpf_test_event_data_size(hdev), 0);
}

/* no reports to size the buffer from: no buffer until there are */
static void hid_bpf_test_event_data_unbound(struct kunit *test)
{
	struct hid_device *hdev = hid_bpf_test_create_device(test);
	struct hid_bpf_ops *ops = hid_bpf_test_event_ops(test, hdev);

	device_release_driver(&hdev->dev);

	KUNIT_ASSERT_EQ(test, 0, hid_bpf_reg(ops, NULL));
	KUNIT_EXPECT_EQ(test, hid_bpf_test_event_data_size(hdev), 0);

	KUNIT_EXPECT_EQ(test, 1, device_attach(&hdev->dev));
	KUNIT_EXPECT_GE(test, hid_bpf_test_event_data_size(hdev), HID_BPF_TEST_REPORT_LEN);

	hid_bpf_unreg(ops, NULL);
}

/* only hid_device_event programs need the buffer */
static void hid_bpf_test_event_data_not_needed(struct kunit *test)
{
	struct hid_device *hdev = hid_bpf_test_create_device(test);
	struct hid_bpf_ops *ops = hid_bpf_test_event_ops(test, hdev);

	ops->hid_device_event = NULL;
	ops->hid_hw_request = hid_bpf_test_hw_request;

	KUNIT_ASSERT_EQ(test, 0, hid_bpf_reg(ops, NULL));
	KUNIT_EXPECT_EQ(test, hid_bpf_test_event_data_size(hdev), 0);

	hid_bpf_unreg(ops, NULL);
}

/* a refused registration leaves no buffer behind */
static void hid_bpf_test_event_data_reg_fails(struct kunit *test)
{
	struct hid_device *hdev = hid_bpf_test_create_device(test);
	struct hid_bpf_ops *ops = hid_bpf_test_event_ops(test, hdev);

	/* only the HID-BPF part: the device stays on the bus */
	hid_bpf_destroy_device(hdev);

	KUNIT_ASSERT_EQ(test, -ENODEV, hid_bpf_reg(ops, NULL));
	KUNIT_EXPECT_EQ(test, hid_bpf_test_event_data_size(hdev), 0);
}

/* like init_srcu_struct() failing, which leaves the SRCU unusable */
static int hid_bpf_test_device_init_fails(struct hid_device *hdev)
{
	return -ENOMEM;
}

/* hid_allocate_device() fails when hid_bpf_device_init() fails */
static void hid_bpf_test_alloc_failure(struct kunit *test)
{
	struct hid_device *hdev;

	kunit_activate_static_stub(test, hid_bpf_device_init, hid_bpf_test_device_init_fails);

	hdev = hid_allocate_device();
	KUNIT_EXPECT_EQ(test, PTR_ERR_OR_ZERO(hdev), -ENOMEM);
}

static struct kunit_case hid_bpf_test_cases[] = {
	KUNIT_CASE(hid_bpf_test_device),
	KUNIT_CASE(hid_bpf_test_alloc_failure),
	KUNIT_CASE(hid_bpf_test_dispatch_after_destroy),
	KUNIT_CASE(hid_bpf_test_reg_destroy_unreg),
	KUNIT_CASE(hid_bpf_test_reg_unreg_destroy),
	KUNIT_CASE(hid_bpf_test_device_event_after_reg),
	KUNIT_CASE(hid_bpf_test_reg_after_destroy),
	KUNIT_CASE(hid_bpf_test_destroy_attached),
	KUNIT_CASE(hid_bpf_test_srcu_outlives_destroy),
	KUNIT_CASE(hid_bpf_test_hw_request_after_destroy),
	KUNIT_CASE(hid_bpf_test_kfuncs_after_unbind),
	KUNIT_CASE(hid_bpf_test_event_data_lifetime),
	KUNIT_CASE(hid_bpf_test_event_data_unbound),
	KUNIT_CASE(hid_bpf_test_event_data_not_needed),
	KUNIT_CASE(hid_bpf_test_event_data_reg_fails),
	{}
};

static struct kunit_suite hid_bpf_test_suite = {
	.name = "hid-bpf",
	.test_cases = hid_bpf_test_cases,
};
kunit_test_suite(hid_bpf_test_suite);
