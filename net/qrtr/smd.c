// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2015, Sony Mobile Communications Inc.
 * Copyright (c) 2013, The Linux Foundation. All rights reserved.
 */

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
 * device resource. Probe posts them once the endpoint is registered; if
 * probe fails or the driver is unbound, the driver core frees them.
 *
 * One lock for all devices is enough: the callback takes it only while the
 * driver data is not set, and before probe there is no per-device place to
 * keep a lock.
 */
static DEFINE_SPINLOCK(qrtr_smd_held_lock);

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

/* Post the packets held during probe, then publish @qdev so the callback
 * posts directly. Both happen under the lock, so held packets are posted
 * before any packet that arrives later.
 */
static unsigned int qcom_smd_qrtr_post_held(struct rpmsg_device *rpdev,
					    struct qrtr_smd_dev *qdev)
{
	struct sk_buff_head *held;
	unsigned int count = 0;
	struct sk_buff *skb;
	unsigned long flags;

	spin_lock_irqsave(&qrtr_smd_held_lock, flags);

	held = devres_find(&rpdev->dev, qcom_smd_qrtr_held_release, NULL, NULL);
	if (held) {
		while ((skb = __skb_dequeue(held))) {
			qcom_smd_qrtr_post(qdev, skb->data, skb->len);
			consume_skb(skb);
			count++;
		}
	}

	dev_set_drvdata(&rpdev->dev, qdev);

	spin_unlock_irqrestore(&qrtr_smd_held_lock, flags);

	return count;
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
	struct qrtr_smd_dev *qdev;
	unsigned int held;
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

	held = qcom_smd_qrtr_post_held(rpdev, qdev);

	dev_dbg(&rpdev->dev, "Qualcomm SMD QRTR driver probed, held packets: %u\n",
		held);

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
