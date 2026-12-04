// SPDX-License-Identifier: GPL-2.0
/*
 * Send TCP segments with fixed or incrementing IPv4 IDs, optionally in
 * VXLAN, or IPv6 TCP segments in IPv4 (6in4), and report the IP IDs of TCP
 * segments received on a device, also inside IPIP, 6in4, GRE, VXLAN or ESP.
 *
 * tx: tcp_fixedid -T -i dev -M dmac -s saddr -d daddr [-f] [-n segs]
 *                 [-b bursts] [-l len] [-V osaddr,odaddr -m inner_dmac [-F]]
 *     tcp_fixedid -T -i dev -M dmac -P osaddr,odaddr [-F] [-n segs]
 *                 [-b bursts] [-l len]
 * rx: tcp_fixedid -R -i dev [-f] [-F | -O] [-c segs] [-w ms] [-l len]
 *
 * The receiver prints "ready" once it is bound, then the number of
 * segments, of segments with an outer IPv4 header, of distinct outer and
 * inner IDs, of inner IDs the sender did not use (other than the fixed ID
 * with -f, outside the -c incrementing IDs without it), of outer IDs that
 * are the previous segment's plus one, of frames the socket dropped, and
 * of outer IDs the sender did not write (other than the fixed ID with -F,
 * other than the segment's own incrementing ID with -O, the segment found
 * from its TCP sequence number).
 * It reads from a PACKET_RX_RING with room for every frame of a run, so
 * that nothing is dropped while it is not scheduled.
 * The outer header is the outermost one, the inner header the IPv4 header
 * in front of TCP; IPv6 TCP segments in 6in4 have only an outer header.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <error.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TEST_PORT	9000
#define VXLAN_PORT	4789
#define FIXED_ID	0x1234
#define INCR_ID		0x1000
#define OUTER_ID	0x2000
/* ICV length of rfc4106(gcm(aes)) with a 128 bit tag */
#define ESP_ICV_LEN	16
/* receive ring: five times the 400 segments of a test, 1514 byte frames */
#define RX_FRAMES	2048
#define RX_FRAME_SIZE	2048

static const char *ifname;
static bool fixed_id, fixed_outer, incr_outer;
static int segs = 40, bursts = 10, len = 1000, wait_ms = 2000, stop;
static struct in_addr saddr, daddr, osaddr, odaddr;
static bool vxlan, sixinfour;
/* inner addresses of the 6in4 segments */
static const struct in6_addr saddr6 = { { { 0xfd, 0x09, [15] = 1 } } };
static const struct in6_addr daddr6 = { { { 0xfd, 0x09, [15] = 2 } } };
static unsigned char dmac[ETH_ALEN], inner_dmac[ETH_ALEN];
static unsigned char *ring;

static void parse_mac(const char *s, unsigned char *mac)
{
	if (sscanf(s, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &mac[0], &mac[1],
		   &mac[2], &mac[3], &mac[4], &mac[5]) != 6)
		error(1, 0, "bad mac %s", s);
}

static void parse_addr(const char *s, struct in_addr *a)
{
	if (inet_pton(AF_INET, s, a) != 1)
		error(1, 0, "bad address %s", s);
}

static uint32_t csum_add(uint32_t sum, const void *data, size_t n)
{
	const uint8_t *p = data;

	while (n > 1) {
		sum += (p[0] << 8) | p[1];
		p += 2;
		n -= 2;
	}
	if (n)
		sum += p[0] << 8;
	return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return htons(~sum & 0xffff);
}

static void build_ip(struct iphdr *iph, int proto, int payload, uint16_t id,
		     struct in_addr s, struct in_addr d)
{
	memset(iph, 0, sizeof(*iph));
	iph->version = 4;
	iph->ihl = 5;
	iph->tot_len = htons(sizeof(*iph) + payload);
	iph->id = htons(id);
	iph->frag_off = htons(IP_DF);
	iph->ttl = 64;
	iph->protocol = proto;
	iph->saddr = s.s_addr;
	iph->daddr = d.s_addr;
	iph->check = csum_fold(csum_add(0, iph, sizeof(*iph)));
}

static void build_eth(unsigned char *p, const unsigned char *mac)
{
	struct ethhdr *eth = (struct ethhdr *)p;

	memcpy(eth->h_dest, mac, ETH_ALEN);
	memset(eth->h_source, 0, ETH_ALEN);
	eth->h_source[0] = 0x02;
	eth->h_source[5] = 0x01;
	eth->h_proto = htons(ETH_P_IP);
}

/* TCP header and payload of segment @i at @th, checksum not set */
static void build_th(struct tcphdr *th, int i)
{
	memset(th, 0, sizeof(*th));
	th->source = htons(TEST_PORT + 1);
	th->dest = htons(TEST_PORT);
	th->seq = htonl(1 + i * len);
	th->ack_seq = htonl(1);
	th->doff = 5;
	th->ack = 1;
	th->window = htons(65535);
	memset(th + 1, 'a' + i % 26, len);
}

/* IPv4 and TCP header plus payload for segment @i at @p */
static int build_tcp(unsigned char *p, int i, uint16_t id)
{
	struct iphdr *iph = (struct iphdr *)p;
	struct tcphdr *th = (struct tcphdr *)(iph + 1);
	struct {
		uint32_t s, d;
		uint8_t zero, proto;
		uint16_t len;
	} ph;	/* 12 bytes, no padding */
	uint32_t sum;

	build_ip(iph, IPPROTO_TCP, sizeof(*th) + len, id, saddr, daddr);
	build_th(th, i);

	ph.s = iph->saddr;
	ph.d = iph->daddr;
	ph.zero = 0;
	ph.proto = IPPROTO_TCP;
	ph.len = htons(sizeof(*th) + len);
	sum = csum_add(0, &ph, sizeof(ph));
	th->check = csum_fold(csum_add(sum, th, sizeof(*th) + len));

	return sizeof(*iph) + sizeof(*th) + len;
}

/* IPv6 and TCP header plus payload for segment @i at @p */
static int build_tcp6(unsigned char *p, int i)
{
	struct ip6_hdr *ip6h = (struct ip6_hdr *)p;
	struct tcphdr *th = (struct tcphdr *)(ip6h + 1);
	struct {
		struct in6_addr s, d;
		uint32_t len;
		uint8_t zero[3], nxt;
	} ph;	/* 40 bytes, no padding */
	uint32_t sum;

	memset(ip6h, 0, sizeof(*ip6h));
	ip6h->ip6_flow = htonl(6 << 28);
	ip6h->ip6_plen = htons(sizeof(*th) + len);
	ip6h->ip6_nxt = IPPROTO_TCP;
	ip6h->ip6_hlim = 64;
	ip6h->ip6_src = saddr6;
	ip6h->ip6_dst = daddr6;
	build_th(th, i);

	memset(&ph, 0, sizeof(ph));
	ph.s = saddr6;
	ph.d = daddr6;
	ph.len = htonl(sizeof(*th) + len);
	ph.nxt = IPPROTO_TCP;
	sum = csum_add(0, &ph, sizeof(ph));
	th->check = csum_fold(csum_add(sum, th, sizeof(*th) + len));

	return sizeof(*ip6h) + sizeof(*th) + len;
}

static int do_tx(int fd, struct sockaddr_ll *sll)
{
	unsigned char buf[ETH_FRAME_LEN + 128];
	struct iphdr *oiph = (struct iphdr *)(buf + sizeof(struct ethhdr));
	int b, s, i = 0, n;

	for (b = 0; b < bursts; b++) {
		for (s = 0; s < segs; s++, i++) {
			uint16_t id = fixed_id ? FIXED_ID : INCR_ID + i;
			uint16_t oid = fixed_outer ? FIXED_ID : OUTER_ID + i;

			build_eth(buf, dmac);
			if (vxlan) {
				struct udphdr *uh = (struct udphdr *)(oiph + 1);
				uint32_t *vx = (uint32_t *)(uh + 1);
				unsigned char *ieth = (unsigned char *)(vx + 2);

				build_eth(ieth, inner_dmac);
				n = sizeof(struct ethhdr) +
				    build_tcp(ieth + sizeof(struct ethhdr), i,
					      id);
				memset(uh, 0, sizeof(*uh));
				uh->source = htons(VXLAN_PORT + 1);
				uh->dest = htons(VXLAN_PORT);
				uh->len = htons(sizeof(*uh) + 8 + n);
				vx[0] = htonl(0x08000000);
				vx[1] = htonl(42 << 8);
				n += sizeof(*uh) + 8;
				build_ip(oiph, IPPROTO_UDP, n, oid, osaddr,
					 odaddr);
				n += sizeof(*oiph);
			} else if (sixinfour) {
				n = build_tcp6((unsigned char *)(oiph + 1), i);
				build_ip(oiph, IPPROTO_IPV6, n, oid, osaddr,
					 odaddr);
				n += sizeof(*oiph);
			} else {
				n = build_tcp((unsigned char *)oiph, i, id);
			}
			n += sizeof(struct ethhdr);

			if (sendto(fd, buf, n, 0, (struct sockaddr *)sll,
				   sizeof(*sll)) != n)
				error(1, errno, "sendto");
		}
		usleep(50000);
	}
	return 0;
}

/*
 * Find a TCP segment to TEST_PORT, returned in @tcp; return in @inner4 the
 * IPv4 header in front of it, NULL for IPv6, and in @outer4 the outermost
 * IPv4 header if that is another one.
 */
static bool find_tcp(const unsigned char *p, int n, const struct tcphdr **tcp,
		     const struct iphdr **inner4, const struct iphdr **outer4)
{
	const struct ethhdr *eth = (const struct ethhdr *)p;
	const unsigned char *end = p + n;
	uint16_t etype;
	int depth;

	*inner4 = NULL;
	*outer4 = NULL;
	if (n < (int)sizeof(*eth))
		return false;
	etype = eth->h_proto;
	p += sizeof(*eth);

	for (depth = 0; depth < 2; depth++) {
		const struct iphdr *iph = NULL;
		const unsigned char *l4;
		int proto;

		if (etype == htons(ETH_P_IP)) {
			iph = (const struct iphdr *)p;
			if (p + sizeof(*iph) > end)
				return false;
			proto = iph->protocol;
			l4 = p + iph->ihl * 4;
		} else if (etype == htons(ETH_P_IPV6)) {
			const struct ip6_hdr *ip6h = (const struct ip6_hdr *)p;

			if (p + sizeof(*ip6h) > end)
				return false;
			proto = ip6h->ip6_nxt;
			l4 = p + sizeof(*ip6h);
		} else {
			return false;
		}

		if (proto == IPPROTO_ESP) {
			/* SPI, sequence number and the 8 byte IV; netdevsim
			 * does not encrypt, so the next header field in front
			 * of the ICV can be read
			 */
			if (l4 + 16 > end - ESP_ICV_LEN - 1)
				return false;
			proto = end[-ESP_ICV_LEN - 1];
			l4 += 16;
		}
		if (proto == IPPROTO_TCP) {
			const struct tcphdr *th = (const struct tcphdr *)l4;

			if (l4 + sizeof(*th) > end ||
			    th->dest != htons(TEST_PORT))
				return false;
			*tcp = th;
			*inner4 = iph;
			return true;
		}
		if (!depth)
			*outer4 = iph;

		/* step over the tunnel header to the next IPv4 header */
		etype = htons(ETH_P_IP);
		if (proto == IPPROTO_IPIP) {
			p = l4;
		} else if (proto == IPPROTO_IPV6) {
			etype = htons(ETH_P_IPV6);
			p = l4;
		} else if (proto == IPPROTO_GRE) {
			uint16_t flags;

			if (l4 + 4 > end)
				return false;
			flags = (l4[0] << 8) | l4[1];
			if (((l4[2] << 8) | l4[3]) != ETH_P_IP)
				return false;
			p = l4 + 4 + 4 * (!!(flags & 0x8000) +
					  !!(flags & 0x2000) +
					  !!(flags & 0x1000));
		} else if (proto == IPPROTO_UDP) {
			const struct udphdr *uh = (const struct udphdr *)l4;

			if (l4 + sizeof(*uh) + 8 + sizeof(*eth) > end ||
			    uh->dest != htons(VXLAN_PORT))
				return false;
			p = l4 + sizeof(*uh) + 8 + sizeof(*eth);
		} else {
			return false;
		}
	}
	return false;
}

static void count_id(uint8_t *map, unsigned int *distinct, uint16_t id)
{
	if (!(map[id / 8] & (1 << (id % 8)))) {
		map[id / 8] |= 1 << (id % 8);
		(*distinct)++;
	}
}

/* map a TPACKET_V2 receive ring of RX_FRAMES frames, incoming frames only */
static void rx_setup(int fd)
{
	int block = getpagesize(), v = TPACKET_V2, one = 1;
	struct tpacket_req req = {};

	if (block < RX_FRAME_SIZE)
		block = RX_FRAME_SIZE;
	req.tp_block_size = block;
	req.tp_frame_size = RX_FRAME_SIZE;
	req.tp_block_nr = RX_FRAMES / (block / RX_FRAME_SIZE);
	req.tp_frame_nr = RX_FRAMES;
	if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &v, sizeof(v)) ||
	    setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) ||
	    setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one,
		       sizeof(one)))
		error(1, errno, "rx ring");
	ring = mmap(NULL, (size_t)block * req.tp_block_nr,
		    PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (ring == MAP_FAILED)
		error(1, errno, "mmap");
}

static int do_rx(int fd)
{
	static uint8_t outer_map[8192], inner_map[8192];
	unsigned int frames = 0, outer4 = 0, outer_ids = 0, inner_ids = 0;
	unsigned int inner_bad = 0, outer_bad = 0, outer_incr = 0, slot = 0;
	uint16_t last_outer = 0;
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	struct tpacket_stats st = {};
	socklen_t sl = sizeof(st);

	if (stop > RX_FRAMES / 2)
		error(1, 0, "-c %d: more than %d", stop, RX_FRAMES / 2);
	printf("ready\n");
	fflush(stdout);

	for (;;) {
		struct tpacket2_hdr *h = (struct tpacket2_hdr *)
			(ring + (size_t)slot * RX_FRAME_SIZE);
		const struct iphdr *iph, *oiph;
		const struct tcphdr *th;
		uint16_t id, seg;

		if (!(__atomic_load_n(&h->tp_status, __ATOMIC_ACQUIRE) &
		      TP_STATUS_USER)) {
			/* wait longer for the first segment than later */
			if (poll(&pfd, 1, frames ? wait_ms : 10 * wait_ms) <= 0)
				break;
			/* the device went away (ENETDOWN) */
			if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
				error(1, 0, "poll: socket error");
			continue;
		}
		if (h->tp_snaplen != h->tp_len)
			error(1, 0, "frame of %u bytes truncated", h->tp_len);
		if (!find_tcp((unsigned char *)h + h->tp_mac, h->tp_snaplen,
			      &th, &iph, &oiph))
			goto release;
		frames++;
		/* the sender's index of this segment */
		seg = (ntohl(th->seq) - 1) / len;
		if (iph) {
			id = ntohs(iph->id);
			count_id(inner_map, &inner_ids, id);
			if (fixed_id ? id != FIXED_ID :
			    stop && (uint16_t)(id - INCR_ID) >= stop)
				inner_bad++;
		}
		if (oiph) {
			id = ntohs(oiph->id);
			if (outer4 && id == (uint16_t)(last_outer + 1))
				outer_incr++;
			last_outer = id;
			outer4++;
			count_id(outer_map, &outer_ids, id);
			if (fixed_outer ? id != FIXED_ID :
			    incr_outer && id != (uint16_t)(OUTER_ID + seg))
				outer_bad++;
		}
release:
		/* the slot is the kernel's again once it is read */
		__atomic_store_n(&h->tp_status, TP_STATUS_KERNEL,
				 __ATOMIC_RELEASE);
		slot = (slot + 1) % RX_FRAMES;
		if (stop && frames == (unsigned int)stop)
			break;
	}

	if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &st, &sl))
		error(1, errno, "PACKET_STATISTICS");
	printf("frames %u outer4 %u outer_ids %u inner_ids %u inner_bad %u ",
	       frames, outer4, outer_ids, inner_ids, inner_bad);
	printf("outer_incr %u drops %u outer_bad %u\n", outer_incr, st.tp_drops,
	       outer_bad);
	return 0;
}

int main(int argc, char **argv)
{
	struct sockaddr_ll sll = {};
	bool tx = false, rx = false;
	char *comma;
	int c, fd;

	while ((c = getopt(argc, argv,
			   "TRi:M:s:d:fn:b:l:V:P:m:FOw:c:")) != -1) {
		switch (c) {
		case 'T':
			tx = true;
			break;
		case 'R':
			rx = true;
			break;
		case 'i':
			ifname = optarg;
			break;
		case 'M':
			parse_mac(optarg, dmac);
			break;
		case 's':
			parse_addr(optarg, &saddr);
			break;
		case 'd':
			parse_addr(optarg, &daddr);
			break;
		case 'f':
			fixed_id = true;
			break;
		case 'n':
			segs = atoi(optarg);
			break;
		case 'b':
			bursts = atoi(optarg);
			break;
		case 'l':
			len = atoi(optarg);
			break;
		case 'V':
		case 'P':
			comma = strchr(optarg, ',');
			if (!comma)
				error(1, 0, "-%c needs outer saddr,daddr", c);
			*comma = '\0';
			parse_addr(optarg, &osaddr);
			parse_addr(comma + 1, &odaddr);
			if (c == 'V')
				vxlan = true;
			else
				sixinfour = true;
			break;
		case 'm':
			parse_mac(optarg, inner_dmac);
			break;
		case 'F':
			fixed_outer = true;
			break;
		case 'O':
			incr_outer = true;
			break;
		case 'w':
			wait_ms = atoi(optarg);
			break;
		case 'c':
			stop = atoi(optarg);
			break;
		default:
			error(1, 0, "bad option");
		}
	}
	if (tx == rx || !ifname || len < 1 || len > 1400 || segs < 1 ||
	    bursts < 1 || (vxlan && sixinfour) ||
	    (fixed_outer && incr_outer))
		error(1, 0, "usage: see the comment at the top of %s",
		      __FILE__);

	fd = socket(AF_PACKET, SOCK_RAW, htons(tx ? 0 : ETH_P_ALL));
	if (fd < 0)
		error(1, errno, "socket");
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = if_nametoindex(ifname);
	if (!sll.sll_ifindex)
		error(1, errno, "%s", ifname);
	if (rx)
		rx_setup(fd);
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)))
		error(1, errno, "bind");
	sll.sll_halen = ETH_ALEN;
	memcpy(sll.sll_addr, dmac, ETH_ALEN);

	c = tx ? do_tx(fd, &sll) : do_rx(fd);
	close(fd);
	return c;
}
