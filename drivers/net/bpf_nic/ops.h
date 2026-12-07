/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The interface between the kernel and a NIC driver that is written in BPF.
 * Drivers include this file. It is not UAPI and can change at any time.
 *
 * The kernel calls the driver through struct bpf_nic_ops. The driver calls the
 * kernel through kfuncs. All structures are read-only for the driver, so that
 * its bugs do not corrupt the kernel.
 */
#ifndef _BPF_NIC_OPS_H
#define _BPF_NIC_OPS_H

#define BPF_NIC_MAX_QUEUES	32
#define BPF_NIC_MAX_MTU		9216
#define BPF_NIC_MAX_MC		128

/*
 * The kernel stops a tx queue when this many frames or bytes are in flight. A
 * driver makes its tx rings large enough for that, so they are never full.
 */
#define BPF_NIC_TX_FRAMES	256
#define BPF_NIC_TX_BYTES	(1024 * 1024)
#define BPF_NIC_TX_MAX_LEN	(65 * 1024)
#define BPF_NIC_TX_MAX_HDR	(18 + 60 + 60)	/* VLAN, IPv4 and TCP options */

struct bpf_nic;

/**
 * struct bpf_nic_hw - what probe() is told about the device
 * @dma_base: DMA address of the start of the arena, see bpf_nic_dma_map()
 * @max_queues: the most pairs of rx and tx queues that the driver can use
 * @node: NUMA node
 * @vendor: PCI vendor ID
 * @device: PCI device ID
 */
struct bpf_nic_hw {
	u64 dma_base;
	u32 max_queues;
	int node;
	u16 vendor;
	u16 device;
};

/**
 * struct bpf_nic_config - what the device has to receive, besides broadcasts
 * @addr: its own address, in the format of ether_addr_to_u64()
 * @mtu: the MTU
 * @promisc: all frames
 * @allmulti: all multicast frames
 * @mc_count: number of entries in @mc
 * @mc: multicast addresses
 */
struct bpf_nic_config {
	u64 addr;
	u32 mtu;
	bool promisc;
	bool allmulti;
	u16 mc_count;
	u64 mc[BPF_NIC_MAX_MC];
};

/**
 * struct bpf_nic_tx - a frame to send
 * @queue: the queue
 * @len: length, at least ETH_ZLEN
 * @l3_offset: start of the IP header
 * @l4_offset: start of the TCP or UDP header, 0 if no checksum is needed
 * @csum_offset: place of the checksum in that header
 * @hdr_len: length of all headers for TSO, else 0
 * @mss: segment size for TSO, else 0
 *
 * A frame that needs a checksum is TCP or UDP over IPv4 or IPv6. It has at most
 * one VLAN tag and no extension header. The kernel has checked its headers.
 */
struct bpf_nic_tx {
	u32 queue;
	u32 len;
	u16 l3_offset;
	u16 l4_offset;
	u16 csum_offset;
	u16 hdr_len;
	u16 mss;
	/* private: */
	struct sk_buff *skb;
};

/**
 * struct bpf_nic_poll - one round of NAPI
 * @queue: the queue
 * @budget: how many times bpf_nic_rx() can be called
 */
struct bpf_nic_poll {
	u32 queue;
	u32 budget;
	/* private: */
	struct bpf_nic_queue *q;
};

/* Flags of bpf_nic_rx() */
#define BPF_NIC_RX_ERROR	BIT(0)	/* count the frame and drop it */
#define BPF_NIC_RX_CSUM_OK	BIT(1)	/* the TCP or UDP checksum is good */
#define BPF_NIC_RX_HASH_L4	BIT(2)	/* the hash covers the ports */
#define BPF_NIC_RX_LEND		BIT(3)	/* the payload may stay in the arena */

/**
 * struct bpf_nic_ops - a NIC driver
 * @device: name of the PCI function, such as "0000:01:00.0"
 * @probe: set up a device that was just reset, call bpf_nic_set_info()
 * @remove: undo probe(), even if probe() failed. A reset follows.
 * @open: start the queues. Queue n interrupts on MSI-X vector n + 1.
 * @close: stop the queues
 * @configure: apply the settings, after open() and whenever they change
 * @service: runs after an interrupt on vector 0, and once a second
 * @xmit: post a frame, see bpf_nic_tx_copy()
 * @tx_flush: ring the doorbell for the frames that were posted, if any
 * @poll: report frames with bpf_nic_rx() and bpf_nic_tx_done()
 * @irq_enable: let the queue interrupt again, at once if it has work
 *
 * ==============  ==========================  ==============================
 * Ops             Called from                 Context
 * ==============  ==========================  ==============================
 * probe           after a reset               can sleep, device lock
 * remove          before a reset              can sleep, device lock
 * open, close     ifup, ifdown, restart       can sleep, netdev lock
 * configure       open, new address, MTU ...  can sleep, netdev lock
 * service         a worker                    can sleep, netdev lock
 * xmit, tx_flush  ndo_start_xmit              BH disabled, tx queue lock
 * poll            NAPI                        BH disabled
 * irq_enable      NAPI, after it is complete  BH disabled
 * ==============  ==========================  ==============================
 *
 * Of the ops that can sleep, one runs at a time. The others run only between
 * open() and close(). irq_enable() can run at the same time as the next poll().
 *
 * An op returns 0 or an error. After an error, or when the op was cancelled,
 * the kernel resets the device and starts the driver again.
 */
struct bpf_nic_ops {
	char device[32];

	int (*probe)(struct bpf_nic *nic, const struct bpf_nic_hw *hw);
	int (*remove)(struct bpf_nic *nic);
	int (*open)(struct bpf_nic *nic);
	int (*close)(struct bpf_nic *nic);
	int (*configure)(struct bpf_nic *nic, const struct bpf_nic_config *cfg);
	int (*service)(struct bpf_nic *nic);

	int (*xmit)(struct bpf_nic *nic, struct bpf_nic_tx *tx);
	int (*tx_flush)(struct bpf_nic *nic, u32 queue);
	int (*poll)(struct bpf_nic *nic, struct bpf_nic_poll *poll);
	int (*irq_enable)(struct bpf_nic *nic, u32 queue);
};

#endif /* _BPF_NIC_OPS_H */
