/*
 * Lagoon - sockets on the Lisa's network card (src/core/ln_net.h).
 *
 * Backstory (15 December 2026). The owner asked for Lagoon on the Apple Lisa that Aurora68
 * emulates, "with the limited memory while still having functionality". The Lisa's network is a
 * card whose program runs on the Pi's ARM: Riptide, the owner's TCP/IP stack, with a console for
 * the Lisa's terminal (riptide: src/lisa, docs/LISA.md). Lagoon's core is linked into that same
 * program (docs/lisa.md here), so its sockets are Riptide's own calls in the same address space,
 * with no library between: the card has one thread and works in turns, and a call that waits
 * (a connect, a receive) ends the turn where it stands and goes on in the next one, which is
 * how riptide's card_os.c makes rt_sleeper_wait work. So this file is net_posix.c with Riptide's
 * rt_api_* calls in the place of the C library's, and IPv4 only, as the card has it.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"                       /* riptide src/lisa: the card, the stack's headers */
/* Riptide's u64 and s64 are unsigned long and long (the card is LP64), Lagoon's long long: the same
   width, other types to C. Lagoon's are renamed here, where both sets of headers meet; nothing in the
   calls between them is 64 bits wide. */
#define u64 ln_u64_
#define s64 ln_s64_
#include "../core/ln_net.h"
#include "../core/ln_sys.h"
#undef u64
#undef s64

struct LnSock { int fd; };

int ln_net_init(void) { return card_nif() ? LN_OK : LN_ENONET; }
void ln_net_exit(void) { }

static int map_err(int e)
{
	if (e < 0)
		e = -e;
	switch (e) {
	case RT_ECONNREFUSED: return LN_ECONNREFUSED;
	case RT_ETIMEDOUT: return LN_ETIMEDOUT;
	case RT_EHOSTUNREACH: case RT_ENETUNREACH: case RT_ENETDOWN: return LN_EHOSTUNREACH;
	case RT_ECONNRESET: case RT_EPIPE: case RT_ENOTCONN: case RT_ECONNABORTED: return LN_ECONNRESET;
	case RT_ENOMEM: case RT_ENOBUFS: return LN_ENOMEM;
	case RT_EINTR: return LN_EBREAK;
	}
	return LN_EIO;
}

static void to_sin(const LnAddr *a, struct rt_sockaddr_in *sin)
{
	memset(sin, 0, sizeof *sin);
	sin->sin_len = sizeof *sin;
	sin->sin_family = RT_AF_INET;
	sin->sin_port = rt_htons(a->port);
	memcpy(&sin->sin_addr, a->a, 4);
}

static void from_sin(const struct rt_sockaddr_in *sin, LnAddr *a)
{
	memset(a, 0, sizeof *a);
	a->family = 4;
	memcpy(a->a, &sin->sin_addr, 4);
	a->port = rt_ntohs(sin->sin_port);
}

int ln_resolve(const char *host, LnAddr *out, int max)
{
	u32 addrs[8];
	int n, i;
	if (max <= 0)
		return LN_ENOHOST;
	if (*host == '[')
		return LN_ENOHOST;              /* the card has no IPv6 for Lagoon */
	n = rt_resolve_name(host, addrs, max < 8 ? max : 8, NULL, 0);
	if (n <= 0)
		return n == -RT_EINTR ? LN_EBREAK : LN_ENOHOST;
	for (i = 0; i < n; i++) {
		memset(&out[i], 0, sizeof out[i]);
		out[i].family = 4;
		memcpy(out[i].a, &addrs[i], 4);  /* rt_resolve_name gives network order */
	}
	return n;
}

void ln_addr_str(const LnAddr *a, char *buf, size_t n)
{
	if (n)
		ln_snprintf(buf, n, "%u.%u.%u.%u", a->a[0], a->a[1], a->a[2], a->a[3]);
}

/* wait until fd can be read (or written); LN_OK, LN_ETIMEDOUT, LN_EBREAK (Apple-period) */
static int wait_fd(int fd, int for_write, int timeout_ms)
{
	u32 set[2] = { 0, 0 };
	int r;
	if (fd >= 64)
		return LN_EIO;
	set[fd / 32] = 1u << (fd % 32);
	r = rt_api_select(&card_ctx, fd + 1, for_write ? NULL : set, for_write ? set : NULL, NULL,
	                  timeout_ms > 0 ? timeout_ms : -1, NULL);
	if (r < 0)
		return map_err(r);
	if (r == 0)
		return con_break() ? LN_EBREAK : LN_ETIMEDOUT;
	return LN_OK;
}

static int nonblocking(int fd, int on)
{
	s32 v = on;
	return rt_api_ioctl(&card_ctx, fd, RT_FIONBIO, &v);
}

static int connect_one(LnAddr *a, u16 local_port, int timeout_ms, LnSock **out)
{
	struct rt_sockaddr_in sin;
	int fd, r;
	s32 one = 1;
	fd = rt_api_socket(&card_ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	if (fd < 0)
		return map_err(fd);
	if (local_port) {
		struct rt_sockaddr_in me;
		memset(&me, 0, sizeof me);
		me.sin_len = sizeof me;
		me.sin_family = RT_AF_INET;
		me.sin_port = rt_htons(local_port);
		r = rt_api_bind(&card_ctx, fd, &me, sizeof me);
		if (r < 0) {
			rt_api_close(&card_ctx, fd);
			return r == -RT_EADDRINUSE ? LN_EINUSE : map_err(r);
		}
	}
	to_sin(a, &sin);
	nonblocking(fd, 1);
	r = rt_api_connect(&card_ctx, fd, &sin, sizeof sin);
	if (r == -RT_EINPROGRESS || r == -RT_EALREADY) {
		s32 err = 0;
		u32 el = sizeof err;
		r = wait_fd(fd, 1, timeout_ms);
		if (r == LN_OK) {
			rt_api_getsockopt(&card_ctx, fd, RT_SOL_SOCKET, RT_SO_ERROR, &err, &el);
			r = err ? map_err(err) : LN_OK;
		}
	} else if (r < 0)
		r = map_err(r);
	if (r != LN_OK) {
		rt_api_close(&card_ctx, fd);
		return r;
	}
	nonblocking(fd, 0);
	rt_api_setsockopt(&card_ctx, fd, RT_IPPROTO_TCP, RT_TCP_NODELAY, &one, sizeof one);
	*out = ln_alloc(sizeof(LnSock));
	if (!*out) {
		rt_api_close(&card_ctx, fd);
		return LN_ENOMEM;
	}
	(*out)->fd = fd;
	return LN_OK;
}

int ln_tcp_connect(const char *host, u16 port, int timeout_ms, LnSock **out)
{
	LnAddr a[4];
	int n = ln_resolve(host, a, 4), i, last = LN_ECONNREFUSED;
	if (n < 0)
		return n;
	for (i = 0; i < n; i++) {
		a[i].port = port;
		last = connect_one(&a[i], 0, timeout_ms, out);
		if (last == LN_OK || last == LN_EBREAK)
			return last;
	}
	return last;
}

int ln_tcp_connect_reserved(const char *host, u16 port, int timeout_ms, LnSock **out)
{
	LnAddr a[4];
	int n = ln_resolve(host, a, 4), lp, r = LN_EACCES;
	if (n < 0)
		return n;
	a[0].port = port;
	for (lp = 1023; lp >= 600; lp--) {
		r = connect_one(&a[0], (u16)lp, timeout_ms, out);
		if (r != LN_EINUSE)
			return r;
	}
	return LN_EACCES;
}

int ln_tcp_send(LnSock *s, const void *buf, size_t n, int timeout_ms)
{
	const u8 *p = buf;
	while (n) {
		int r = wait_fd(s->fd, 1, timeout_ms);
		if (r)
			return r;
		r = rt_api_send(&card_ctx, s->fd, p, n > 0x10000 ? 0x10000 : (u32)n, RT_MSG_DONTWAIT);
		if (r == -RT_EAGAIN || r == -RT_EINTR)
			continue;
		if (r < 0)
			return map_err(r);
		p += r;
		n -= (size_t)r;
	}
	return LN_OK;
}

int ln_tcp_recv_some(LnSock *s, void *buf, size_t n, int timeout_ms)
{
	for (;;) {
		int r = wait_fd(s->fd, 0, timeout_ms);
		if (r)
			return r;
		r = rt_api_recv(&card_ctx, s->fd, buf, n > 0x10000 ? 0x10000 : (u32)n, RT_MSG_DONTWAIT);
		if (r == -RT_EAGAIN || r == -RT_EINTR)
			continue;
		if (r < 0)
			return map_err(r);
		return r;
	}
}

int ln_tcp_recv(LnSock *s, void *buf, size_t n, int timeout_ms)
{
	u8 *p = buf;
	while (n) {
		int r = ln_tcp_recv_some(s, p, n, timeout_ms);
		if (r < 0)
			return r;
		if (r == 0)
			return LN_ECONNRESET;
		p += r;
		n -= (size_t)r;
	}
	return LN_OK;
}

int ln_sock_local(LnSock *s, LnAddr *out)
{
	struct rt_sockaddr_in sin;
	u32 len = sizeof sin;
	int r = rt_api_getsockname(&card_ctx, s->fd, &sin, &len);
	if (r < 0)
		return map_err(r);
	from_sin(&sin, out);
	return LN_OK;
}

void ln_sock_close(LnSock *s)
{
	if (!s)
		return;
	rt_api_close(&card_ctx, s->fd);
	ln_free(s);
}

int ln_udp_open(u16 port, const LnAddr *grp, LnSock **out)
{
	struct rt_sockaddr_in sin;
	s32 one = 1;
	int fd = rt_api_socket(&card_ctx, RT_AF_INET, RT_SOCK_DGRAM, 0), r;
	if (fd < 0)
		return map_err(fd);
	rt_api_setsockopt(&card_ctx, fd, RT_SOL_SOCKET, RT_SO_REUSEADDR, &one, sizeof one);
	memset(&sin, 0, sizeof sin);
	sin.sin_len = sizeof sin;
	sin.sin_family = RT_AF_INET;
	sin.sin_port = rt_htons(port);
	r = rt_api_bind(&card_ctx, fd, &sin, sizeof sin);
	if (r < 0) {
		rt_api_close(&card_ctx, fd);
		return map_err(r);
	}
	if (grp) {
		struct rt_ip_mreq m;
		memcpy(&m.imr_multiaddr, grp->a, 4);
		m.imr_interface = 0;
		rt_api_setsockopt(&card_ctx, fd, RT_IPPROTO_IP, RT_IP_ADD_MEMBERSHIP, &m, sizeof m);
	}
	*out = ln_alloc(sizeof(LnSock));
	if (!*out) {
		rt_api_close(&card_ctx, fd);
		return LN_ENOMEM;
	}
	(*out)->fd = fd;
	return LN_OK;
}

int ln_udp_sendto(LnSock *s, const LnAddr *to, const void *buf, size_t n)
{
	struct rt_sockaddr_in sin;
	int r;
	to_sin(to, &sin);
	r = rt_api_sendto(&card_ctx, s->fd, buf, (u32)n, 0, &sin, sizeof sin);
	return r < 0 ? map_err(r) : (int)n;
}

int ln_udp_recvfrom(LnSock *s, LnAddr *from, void *buf, size_t n, int timeout_ms)
{
	struct rt_sockaddr_in sin;
	u32 len = sizeof sin;
	int r = wait_fd(s->fd, 0, timeout_ms);
	if (r)
		return r;
	r = rt_api_recvfrom(&card_ctx, s->fd, buf, (u32)n, RT_MSG_DONTWAIT, &sin, &len);
	if (r == -RT_EAGAIN)
		return LN_ETIMEDOUT;
	if (r < 0)
		return map_err(r);
	if (from)
		from_sin(&sin, from);
	return r;
}

int ln_udp_broadcast(LnSock *s, int on)
{
	s32 v = on;
	int r = rt_api_setsockopt(&card_ctx, s->fd, RT_SOL_SOCKET, RT_SO_BROADCAST, &v, sizeof v);
	return r < 0 ? map_err(r) : LN_OK;
}
