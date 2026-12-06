// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2015, Sony Mobile Communications Inc.
 * Copyright (c) 2013, The Linux Foundation. All rights reserved.
 */

#include <linux/delay.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/rpmsg.h>

#include "qrtr.h"

struct qrtr_smd_dev {
	struct qrtr_endpoint ep;
	struct rpmsg_endpoint *channel;
	struct device *dev;
};

/* The rpmsg core opens the channel before it calls our probe, so the remote
 * may send packets before the QRTR endpoint is registered. SMD retries a
 * packet whose callback fails, but GLINK drops it, and losing the remote's
 * HELLO this way leaves the link without any service announcements. Packets
 * that arrive while the driver data is not set are therefore held in a
 * device resource. Probe posts them once the endpoint is registered, and
 * sets the driver data only when none is left; if probe fails or the driver
 * is unbound, the driver core frees them.
 *
 * One lock for all devices is enough: the callback takes it only while the
 * driver data is not set, and before probe there is no per-device place to
 * keep a lock.
 */
static DEFINE_SPINLOCK(qrtr_smd_held_lock);

/* Before it gets our HELLO the remote sends only a few packets: its HELLO
 * and some NEW_SERVER messages. Once this many packets are held, the
 * callback returns -EAGAIN, as it did before packets were held: SMD keeps
 * the packet in its FIFO and stops reading, GLINK drops it.
 */
#define QRTR_SMD_MAX_HELD	32

/* qrtr_endpoint_post() allocates with GFP_ATOMIC. When that failed before
 * packets were held, SMD kept the packet in its FIFO and tried it again
 * later. So probe tries a held packet again too, after a short sleep that
 * gives reclaim a chance: at most nine sleeps per packet (0.1 to 0.2 s,
 * depending on HZ), and only while atomic allocations keep failing.
 */
#define QRTR_SMD_POST_TRIES	10
#define QRTR_SMD_POST_RETRY_MS	10

static void qcom_smd_qrtr_held_release(struct device *dev, void *res)
{
	__skb_queue_purge(res);
}

static int qcom_smd_qrtr_post(struct qrtr_smd_dev *qdev, void *data, int len)
{
	int rc;

	rc = qrtr_endpoint_post(&qdev->ep, data, len);
	if (rc == -EINVAL) {
		dev_err(qdev->dev, "invalid ipcrouter packet\n");
		/* return 0 to let smd drop the packet */
		rc = 0;
	}

	return rc;
}

static int qcom_smd_qrtr_hold(struct rpmsg_device *rpdev, void *data, int len)
{
	struct qrtr_smd_dev *qdev;
	struct sk_buff_head *held;
	struct sk_buff *skb;
	unsigned long flags;
	int rc = 0;

	spin_lock_irqsave(&qrtr_smd_held_lock, flags);

	/* probe may have finished in the meantime */
	qdev = dev_get_drvdata(&rpdev->dev);
	if (qdev) {
		rc = qcom_smd_qrtr_post(qdev, data, len);
		goto out;
	}

	held = devres_find(&rpdev->dev, qcom_smd_qrtr_held_release, NULL, NULL);
	if (!held) {
		held = devres_alloc(qcom_smd_qrtr_held_release, sizeof(*held),
				    GFP_ATOMIC);
		if (!held) {
			rc = -ENOMEM;
			goto out;
		}
		__skb_queue_head_init(held);
		devres_add(&rpdev->dev, held);
	}

	if (skb_queue_len(held) >= QRTR_SMD_MAX_HELD) {
		rc = -EAGAIN;
		goto out;
	}

	skb = alloc_skb(len, GFP_ATOMIC);
	if (!skb) {
		rc = -ENOMEM;
		goto out;
	}
	skb_put_data(skb, data, len);
	__skb_queue_tail(held, skb);

out:
	spin_unlock_irqrestore(&qrtr_smd_held_lock, flags);

	return rc;
}

/* Take the next held packet. If none is left, set the driver data under the
 * same lock, so that from now on the callback posts directly. Until then,
 * packets that arrive are held behind the ones being posted.
 */
static struct sk_buff *qcom_smd_qrtr_next_held(struct rpmsg_device *rpdev,
					       struct qrtr_smd_dev *qdev)
{
	struct sk_buff_head *held;
	struct sk_buff *skb = NULL;
	unsigned long flags;

	spin_lock_irqsave(&qrtr_smd_held_lock, flags);

	held = devres_find(&rpdev->dev, qcom_smd_qrtr_held_release, NULL, NULL);
	if (held)
		skb = __skb_dequeue(held);
	if (!skb)
		dev_set_drvdata(&rpdev->dev, qdev);

	spin_unlock_irqrestore(&qrtr_smd_held_lock, flags);

	return skb;
}

/* Post the packets held during probe, one at a time, with interrupts
 * enabled, then publish @qdev (see qcom_smd_qrtr_next_held()). Runs in
 * probe, so it may sleep between tries. A packet that qrtr refuses, or that
 * still can't be allocated after the last try, is dropped.
 */
static void qcom_smd_qrtr_post_held(struct rpmsg_device *rpdev,
				    struct qrtr_smd_dev *qdev,
				    unsigned int *posted, unsigned int *dropped,
				    int *last_err)
{
	struct sk_buff *skb;
	int tries, rc;

	while ((skb = qcom_smd_qrtr_next_held(rpdev, qdev))) {
		for (tries = 1; ; tries++) {
			rc = qrtr_endpoint_post(&qdev->ep, skb->data, skb->len);
			if (rc != -ENOMEM || tries == QRTR_SMD_POST_TRIES)
				break;
			msleep(QRTR_SMD_POST_RETRY_MS);
		}

		if (rc) {
			*last_err = rc;
			kfree_skb(skb);
			(*dropped)++;
		} else {
			consume_skb(skb);
			(*posted)++;
		}
	}
}

/* from smd to qrtr */
static int qcom_smd_qrtr_callback(struct rpmsg_device *rpdev,
				  void *data, int len, void *priv, u32 addr)
{
	struct qrtr_smd_dev *qdev = dev_get_drvdata(&rpdev->dev);

	if (!qdev)
		return qcom_smd_qrtr_hold(rpdev, data, len);

	return qcom_smd_qrtr_post(qdev, data, len);
}

/* from qrtr to smd */
static int qcom_smd_qrtr_send(struct qrtr_endpoint *ep, struct sk_buff *skb)
{
	struct qrtr_smd_dev *qdev = container_of(ep, struct qrtr_smd_dev, ep);
	int rc;

	rc = skb_linearize(skb);
	if (rc)
		goto out;

	rc = rpmsg_send(qdev->channel, skb->data, skb->len);

out:
	if (rc)
		kfree_skb(skb);
	else
		consume_skb(skb);
	return rc;
}

static int qcom_smd_qrtr_probe(struct rpmsg_device *rpdev)
{
	unsigned int posted = 0, dropped = 0;
	struct qrtr_smd_dev *qdev;
	int last_err = 0;
	int rc;

	qdev = devm_kzalloc_obj(&rpdev->dev, *qdev);
	if (!qdev)
		return -ENOMEM;

	qdev->channel = rpdev->ept;
	qdev->dev = &rpdev->dev;
	qdev->ep.xmit = qcom_smd_qrtr_send;

	rc = qrtr_endpoint_register(&qdev->ep, QRTR_EP_NID_AUTO);
	if (rc)
		return rc;

	qcom_smd_qrtr_post_held(rpdev, qdev, &posted, &dropped, &last_err);
	if (dropped)
		dev_warn(&rpdev->dev,
			 "dropped %u of %u packets held during probe, last error %d\n",
			 dropped, posted + dropped, last_err);

	dev_dbg(&rpdev->dev,
		"Qualcomm SMD QRTR driver probed, held packets: %u posted, %u dropped\n",
		posted, dropped);

	return 0;
}

static void qcom_smd_qrtr_remove(struct rpmsg_device *rpdev)
{
	struct qrtr_smd_dev *qdev = dev_get_drvdata(&rpdev->dev);

	qrtr_endpoint_unregister(&qdev->ep);

	dev_set_drvdata(&rpdev->dev, NULL);
}

static const struct rpmsg_device_id qcom_smd_qrtr_smd_match[] = {
	{ "IPCRTR" },
	{}
};

static struct rpmsg_driver qcom_smd_qrtr_driver = {
	.probe = qcom_smd_qrtr_probe,
	.remove = qcom_smd_qrtr_remove,
	.callback = qcom_smd_qrtr_callback,
	.id_table = qcom_smd_qrtr_smd_match,
	.drv = {
		.name = "qcom_smd_qrtr",
	},
};

module_rpmsg_driver(qcom_smd_qrtr_driver);

MODULE_ALIAS("rpmsg:IPCRTR");
MODULE_DESCRIPTION("Qualcomm IPC-Router SMD interface driver");
MODULE_LICENSE("GPL v2");
