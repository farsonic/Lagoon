/*
 * Lagoon - tests for the AFP 2.1 server over AppleTalk (src/core/afpsrv): a scripted AppleShare
 * client talks ASP to the server through an in-memory ATP, and the server serves an in-memory
 * share (the mem backend). What System 7's client does when it logs in and the Finder works on
 * the volume: GetStatus, OpenSess, FPLogin, FPGetSrvrParms, FPOpenVol, FPGetFileDirParms,
 * FPEnumerate, files created, written (SPWrite and its WriteContinue), read back, Finder info
 * kept in AppleDouble files, resource forks, renames, moves, deletes, CloseSess; and the
 * transport's side: duplicate requests dropped, tickles started and cancelled, replies never
 * larger than the requester's room.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdlib.h>
#include "testutil.h"

/* the first volume a server offers, and its desktop reference (the same number) */
#define AFPS_VOLID 1
#define AFPS_DTREF 1
#include "ln_vfs.h"
#include "ln_sys.h"
#include "afpsrv/afps_int.h"

/* ---- the in-memory ATP ---- */
#define SSS 0x80
static const AsAddr ws = { 0xFF00, 0x42, 0xFD };     /* the workstation's own socket */
static struct {
	int    n;                    /* responses so far */
	u16    tid;
	u8     user[4];
	u8     data[AS_QUANTUM];
	size_t len;
	int    too_big;              /* a response larger than the request's bitmap allowed */
} rsp;
static struct treq { u32 id; AsAddr dst; u8 user[4]; u8 data[8]; size_t len; int xo, nresp, retries, cancelled; } treq[64];
static int ntreq;

static int t_respond(void *ud, const AsReq *q, const u8 user[4], const u8 *data, size_t len)
{
	unsigned b = q->bitmap, n = 0;
	for (; b; b >>= 1)
		n += b & 1;
	if (len > (size_t)n * AS_ATP_DATA)
		rsp.too_big = 1;
	rsp.n++;
	rsp.tid = q->tid;
	memcpy(rsp.user, user, 4);
	rsp.len = LN_MIN(len, sizeof rsp.data);
	if (len)
		memcpy(rsp.data, data, rsp.len);
	return LN_OK;
}
static int t_request(void *ud, AsAddr dst, const u8 user[4], const u8 *data, size_t len, int xo, int nresp,
                     int timeout_s, int retries, u32 *id)
{
	struct treq *t = &treq[ntreq % 64];
	memset(t, 0, sizeof *t);
	t->id = (u32)++ntreq;
	t->dst = dst;
	memcpy(t->user, user, 4);
	t->len = LN_MIN(len, sizeof t->data);
	if (len)
		memcpy(t->data, data, t->len);
	t->xo = xo; t->nresp = nresp; t->retries = retries;
	*id = t->id;
	return LN_OK;
}
static void t_cancel(void *ud, u32 id)
{
	int i;
	for (i = 0; i < ntreq && i < 64; i++)
		if (treq[i].id == id)
			treq[i].cancelled = 1;
}
static struct treq *last_req(void) { return ntreq ? &treq[(ntreq - 1) % 64] : NULL; }

/* ---- the scripted client ---- */
static AfpsServer *srv;
static u16 tid = 100;
static u8 sid;
static u16 seq;

static void send_req(int xo, unsigned bitmap, const u8 user[4], const u8 *data, size_t len, u16 use_tid)
{
	AsReq q;
	memset(&q, 0, sizeof q);
	q.src = ws;
	q.tid = use_tid;
	q.xo = (u8)xo;
	q.bitmap = (u8)bitmap;
	memcpy(q.user, user, 4);
	q.data = data;
	q.len = len;
	afps_input(srv, &q);
}

/* an AFP call over SPCommand; the reply's data in rsp.data, the result returned */
static s32 call(const AfpBuf *b)
{
	u8 u[4] = { SP_COMMAND, 0, 0, 0 };
	int before = rsp.n;
	u[1] = sid;
	seq++;
	ln_put_be16(u + 2, seq);
	send_req(1, 0xFF, u, b->p, b->len, ++tid);
	if (rsp.n != before + 1)
		return 1;                                /* no answer at all */
	return (s32)ln_be32(rsp.user);
}

/* an AFP call over SPWrite: the server's WriteContinue is answered with data */
static s32 call_write(const AfpBuf *b, const u8 *data, size_t len, int *asked)
{
	u8 u[4] = { SP_WRITE, 0, 0, 0 };
	int before = rsp.n, nreq = ntreq;
	struct treq *wc;
	u[1] = sid;
	seq++;
	ln_put_be16(u + 2, seq);
	send_req(1, 0xFF, u, b->p, b->len, ++tid);
	*asked = -1;
	if (ntreq == nreq + 1 && (wc = last_req())->user[0] == SP_WRITECONT) {
		*asked = ln_be16(wc->data);
		CHECK(wc->xo);
		CHECK_INT(wc->user[1], sid);
		CHECK_INT(ln_be16(wc->user + 2), seq);
		CHECK_INT(wc->dst.socket, ws.socket);
		afps_reply(srv, wc->id, 0, data, LN_MIN(len, (size_t)*asked));
	}
	if (rsp.n != before + 1)
		return 1;
	return (s32)ln_be32(rsp.user);
}

/* AFP 2 long-name pathname: type 2, then the elements separated by NUL */
static void path2(AfpBuf *b, const char *p)
{
	size_t n = strlen(p), i;
	afp_b_u8(b, AFPS_PATH_LONG);
	afp_b_u8(b, (unsigned)n);
	for (i = 0; i < n; i++)
		afp_b_u8(b, p[i] == ':' ? 0 : (u8)p[i]);
}

static u8 rq[700];
static AfpBuf B;
static AfpBuf *start(int cmd, int flag)
{
	afp_b_init(&B, rq, sizeof rq);
	afp_b_u8(&B, (unsigned)cmd);
	afp_b_u8(&B, (unsigned)flag);
	return &B;
}

/* FPGetFileDirParms: is-dir flag, and the parameters' start in rsp.data */
static s32 getparms(u32 did, const char *path, u16 fbm, u16 dbm, int *isdir)
{
	AfpBuf *b = start(FPGetFileDirParms, 0);
	s32 e;
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, did);
	afp_b_u16(b, fbm);
	afp_b_u16(b, dbm);
	path2(b, path);
	e = call(b);
	*isdir = e == 0 && rsp.len > 4 ? (rsp.data[4] & 0x80) != 0 : -1;
	return e;
}

/* the pstr at offset 'at' (a name offset field) of a parameter block */
static void pname(const u8 *params, unsigned off_field, char *out)
{
	unsigned o = ln_be16(params + off_field);
	memcpy(out, params + o + 1, params[o]);
	out[params[o]] = 0;
}

static s32 openfork(u32 did, const char *path, int rsrc, int acc, u16 *ref)
{
	AfpBuf *b = start(FPOpenFork, rsrc ? 0x80 : 0);
	s32 e;
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, did);
	afp_b_u16(b, FBIT_DFLEN | FBIT_RFLEN);
	afp_b_u16(b, (unsigned)acc);
	path2(b, path);
	e = call(b);
	*ref = e == 0 ? ln_be16(rsp.data + 2) : 0;
	return e;
}
static s32 closefork(u16 ref)
{
	AfpBuf *b = start(FPCloseFork, 0);
	afp_b_u16(b, ref);
	return call(b);
}
static s32 rd(u16 ref, u32 off, u32 n)
{
	AfpBuf *b = start(FPRead, 0);
	afp_b_u16(b, ref);
	afp_b_u32(b, off);
	afp_b_u32(b, n);
	afp_b_u8(b, 0);
	afp_b_u8(b, 0);
	return call(b);
}
static s32 wr(u16 ref, u32 off, const void *data, size_t n, int *asked)
{
	AfpBuf *b = start(FPWrite, 0);
	afp_b_u16(b, ref);
	afp_b_u32(b, off);
	afp_b_u32(b, (u32)n);
	return call_write(b, data, n, asked);
}


/* ---- large folders (docs/mac.md, "Large folders"): what the Finder does with a folder of
 * thousands of items, under a memory limit like the Mac bridge's pool ---- */
extern size_t ln_host_mem_used, ln_host_mem_peak, ln_host_mem_limit;

/* the names the user's share has: long ones (shown mangled), Unicode, plain ones */
static void big_name(int i, char *out, size_t max)
{
	switch (i % 4) {
	case 0: ln_snprintf(out, max, "Alice68-NativeCall-b92847d-interp-%05d.log", i); break;
	case 1: ln_snprintf(out, max, "Track %05d \xe2\x80\x94 \xe6\x97\xa5\xe6\x9c\xac.mp3", i); break;
	case 2: ln_snprintf(out, max, "\xc3\x9c" "ber %05d.txt", i); break;
	default: ln_snprintf(out, max, "file%05d", i); break;
	}
}

/* enumerate a folder the way the AppleShare client does: pages of up to reqcount entries, each
 * reply at most maxrep bytes, StartIndex moving on by what came back. Every Mac name is
 * checked to be unique; the count is returned (-1 on an error other than the end) */
static int enum_all(u32 did, unsigned reqcount, unsigned maxrep, int *dirs, char (*keep)[32], int nkeep)
{
	int total = 0, first = 1, i;
	static char seen[8192][32];
	*dirs = 0;
	for (;;) {
		const u8 *p;
		AfpBuf *b = start(FPEnumerate, 0);
		s32 e;
		int got;
		afp_b_u16(b, AFPS_VOLID);
		afp_b_u32(b, did);
		afp_b_u16(b, FDBIT_ATTR | FDBIT_PDID | FDBIT_CDATE | FDBIT_MDATE | FDBIT_FINFO | FDBIT_LNAME | FDBIT_NODEID | FBIT_DFLEN | FBIT_RFLEN);
		afp_b_u16(b, FDBIT_ATTR | FDBIT_PDID | FDBIT_CDATE | FDBIT_MDATE | FDBIT_FINFO | FDBIT_LNAME | FDBIT_NODEID | DBIT_OFFCNT | DBIT_ACCESS);
		afp_b_u16(b, reqcount);
		afp_b_u16(b, (unsigned)first);
		afp_b_u16(b, maxrep);
		path2(b, "");
		e = call(b);
		if (e == kFPObjectNotFound)
			break;
		if (e != kFPNoErr)
			return -1;
		CHECK(rsp.len <= maxrep);
		got = ln_be16(rsp.data + 4);
		p = rsp.data + 6;
		for (i = 0; i < got; i++) {
			char nm[32];
			unsigned fo = 2 + 4 + 4 + 4 + 32;              /* attr, parent, dates, Finder info */
			pname(p + 2, fo, nm);
			if (total < (int)LN_ARRAY_SIZE(seen))
				strcpy(seen[total], nm);
			if (keep && total < nkeep)
				strcpy(keep[total], nm);
			*dirs += (p[1] & 0x80) != 0;
			total++;
			p += p[0];
		}
		first += got;
	}
	/* no Mac name twice */
	{
		int dup = 0, j, n = LN_MIN(total, (int)LN_ARRAY_SIZE(seen));
		for (i = 0; i < n && !dup; i++)
			for (j = i + 1; j < n; j++)
				if (!strcmp(seen[i], seen[j])) {
					fprintf(stderr, "duplicate Mac name \"%s\" at %d and %d\n", seen[i], i, j);
					dup = 1;
					break;
				}
		CHECK(!dup);
	}
	return total;
}

/* a server of its own, a guest session on it and the volume open */
static AfpsServer *guest_server(const LnOps *ops, LnFs *fs)
{
	AsTransport t;
	AfpsConfig cfg;
	AfpBuf *b;
	u8 u[4];
	memset(&t, 0, sizeof t);
	t.socket = SSS;
	t.respond = t_respond;
	t.request = t_request;
	t.cancel = t_cancel;
	memset(&cfg, 0, sizeof cfg);
	ln_strlcpy(cfg.server, "Lagoon Test", sizeof cfg.server);
	ln_strlcpy(cfg.volume, "Share", sizeof cfg.volume);
	srv = afps_new(&cfg, ops, fs, &t);
	CHECK(srv != NULL);
	if (!srv)
		return NULL;
	u[0] = SP_OPENSESS; u[1] = ws.socket; u[2] = 0x01; u[3] = 0x00;
	send_req(1, 1, u, NULL, 0, ++tid);
	sid = rsp.user[1];
	b = start(FPLogin, 0);
	b->len = 1;                                  /* FPLogin has no pad byte */
	afp_b_pstr(b, "AFPVersion 2.1");
	afp_b_pstr(b, "No User Authent");
	CHECK_INT(call(b), kFPNoErr);
	b = start(FPOpenVol, 0);
	afp_b_u16(b, AFPS_VBITS);
	afp_b_pstr(b, "Share");
	CHECK_INT(call(b), kFPNoErr);
	return srv;
}

static void big_folders(const LnOps *ops, LnFs *fs)
{
	static const int sizes[] = { 500, 2000, 5000 };
	char path[300], nm[200];
	unsigned k;
	if (!guest_server(ops, fs))
		return;
	for (k = 0; k < LN_ARRAY_SIZE(sizes); k++) {
		int n = sizes[k], i, dirs, got, isdir;
		size_t before;
		u32 did;
		static char keep[200][32];
		ln_snprintf(path, sizeof path, "Big%d", n);
		CHECK_INT(ops->mkdir(fs, path), LN_OK);
		for (i = 0; i < n; i++) {
			LnFile *f;
			big_name(i, nm, sizeof nm);
			ln_snprintf(path, sizeof path, "Big%d/%s", n, nm);
			if (i % 50 == 7)
				CHECK_INT(ops->mkdir(fs, path), LN_OK);
			else if (ops->open(fs, path, LN_O_WRITE | LN_O_CREATE, &f) == LN_OK)
				ops->close(f);
		}
		ln_snprintf(path, sizeof path, "Big%d", n);
		CHECK_INT(getparms(AFPS_ROOT, path, 0, FDBIT_NODEID | DBIT_OFFCNT, &isdir), kFPNoErr);
		did = ln_be32(rsp.data + 6);
		CHECK_INT(ln_be16(rsp.data + 10), n);
		before = ln_host_mem_used;
		ln_host_mem_peak = before;
		if (getenv("T_LIMIT"))
			ln_host_mem_limit = before + (size_t)atoi(getenv("T_LIMIT"));
		got = enum_all(did, 100, 4624, &dirs, keep, 200);
		ln_host_mem_limit = 0;
		CHECK_INT(got, n);
		CHECK_INT(dirs, (n + 42) / 50);
		printf("t_afpsrv: a folder of %d: %lu bytes more at the peak, %lu held after\n", n,
		       (unsigned long)(ln_host_mem_peak - before), (unsigned long)(ln_host_mem_used - before));
		/* the table holds a bounded number of file names (the oldest went), and the names that
		 * came back first find their objects, the mangled ones too (listed again) */
		CHECK(srv->vol[0]->names.live <= AFPS_LIVE_FILES);
		if (n == 5000) {
			/* listed again, the folder shows the same names: a mangled name keeps its ID */
			static char again[200][32];
			u32 mid = afps_mangled_id((const u8 *)keep[0], strlen(keep[0]));
			CHECK(mid && afps_names_put_away(&srv->vol[0]->names, mid) != 0);
			CHECK_INT(enum_all(did, 100, 4624, &dirs, again, 200), n);
			for (i = 0; i < 200; i++)
				CHECK_STR(again[i], keep[i]);
			enum_all(did, 100, 4624, &dirs, NULL, 0);    /* and the first ones go again */
		}
		for (i = 0; i < 8; i++) {
			u32 mid = afps_mangled_id((const u8 *)keep[i], strlen(keep[i]));
			int away = mid && afps_names_put_away(&srv->vol[0]->names, mid) != 0;
			if (n == 5000 && i == 0)
				CHECK(away);                     /* "Alice68-NativeCall-b92847d-#..." went */
			CHECK_INT(getparms(did, keep[i], FDBIT_NODEID, FDBIT_NODEID, &isdir), kFPNoErr);
			if (away)
				CHECK_INT(ln_be32(rsp.data + 6), mid);   /* found again, the same ID */
		}
	}
	/* Finder info written between two pages of a listing shows on the later page: the window
	 * knows which items have a "._" file and reads only those (the Finder writes the icon
	 * positions of a window it opens while it reads on) */
	{
		static char keep[200][32];
		int isdir, dirs, i, found = 0;
		u32 did;
		const u8 *p;
		AfpBuf *b;
		CHECK_INT(getparms(AFPS_ROOT, "Big500", 0, FDBIT_NODEID, &isdir), kFPNoErr);
		did = ln_be32(rsp.data + 6);
		CHECK_INT(enum_all(did, 100, 4624, &dirs, keep, 200), 500);
		b = start(FPEnumerate, 0);                   /* the first page only */
		afp_b_u16(b, AFPS_VOLID);
		afp_b_u32(b, did);
		afp_b_u16(b, FDBIT_FINFO | FDBIT_LNAME);
		afp_b_u16(b, FDBIT_FINFO | FDBIT_LNAME);
		afp_b_u16(b, 40);
		afp_b_u16(b, 1);
		afp_b_u16(b, 4624);
		path2(b, "");
		CHECK_INT(call(b), kFPNoErr);
		CHECK_INT(ln_be16(rsp.data + 4), 40);
		b = start(FPSetFileDirParms, 0);             /* item 151's Finder info */
		afp_b_u16(b, AFPS_VOLID);
		afp_b_u32(b, did);
		afp_b_u16(b, FDBIT_FINFO);
		path2(b, keep[150]);
		afp_b_pad(b);
		afp_b_mem(b, "TESTttxt\x01\x00\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 32);
		CHECK_INT(call(b), kFPNoErr);
		b = start(FPEnumerate, 0);                   /* items 141 to 180 */
		afp_b_u16(b, AFPS_VOLID);
		afp_b_u32(b, did);
		afp_b_u16(b, FDBIT_FINFO | FDBIT_LNAME);
		afp_b_u16(b, FDBIT_FINFO | FDBIT_LNAME);
		afp_b_u16(b, 40);
		afp_b_u16(b, 141);
		afp_b_u16(b, 4624);
		path2(b, "");
		CHECK_INT(call(b), kFPNoErr);
		p = rsp.data + 6;
		for (i = 0; i < ln_be16(rsp.data + 4); i++) {
			char nm[32];
			pname(p + 2, 32, nm);
			if (!strcmp(nm, keep[150]))
				found = !memcmp(p + 2, "TESTttxt", 8) ? 1 : -1;
			p += p[0];
		}
		CHECK_INT(found, 1);
	}
	afps_free(srv);
	srv = NULL;
}


/* the entries of a volume's root, one page */
static int enum_vol(unsigned vol, int *dirs)
{
	AfpBuf *b = start(FPEnumerate, 0);
	s32 e;
	afp_b_u16(b, vol);
	afp_b_u32(b, AFPS_ROOT);
	afp_b_u16(b, FDBIT_LNAME);
	afp_b_u16(b, FDBIT_LNAME);
	afp_b_u16(b, 50);
	afp_b_u16(b, 1);
	afp_b_u16(b, 4000);
	path2(b, "");
	e = call(b);
	*dirs = 0;
	return e == kFPNoErr ? ln_be16(rsp.data + 4) : -1;
}

/* ---- several shares on the desktop at once (29 November 2026): one server, a volume for each
 * share Lagoon put on the desktop. Until then the server had one volume, and a second Put on
 * Desktop closed the first (the owner's "The file server has closed down"). A share the server
 * will not write (a Windows share with "Everyone: Read") is a read-only volume. ---- */
static int vol_open(const char *name, unsigned *id, unsigned *attr)
{
	AfpBuf *b = start(FPOpenVol, 0);
	s32 e;
	afp_b_u16(b, VOLBIT_ATTR | VOLBIT_ID);
	afp_b_pstr(b, name);
	e = call(b);
	if (e == kFPNoErr && rsp.len >= 6) {
		*attr = ln_be16(rsp.data + 2);
		*id = ln_be16(rsp.data + 4);
	}
	return e;
}

static void multi_volume(void)
{
	const LnOps *o1, *o2;
	LnFs *f1, *f2;
	AfpBuf *b;
	unsigned id = 0, attr = 0, nv;
	int asked;
	u16 ref1, ref2;
	s32 e;
	CHECK_INT(ln_vfs_mount_url("mem://t/vol1?seed=1", NULL, &o1, &f1), LN_OK);
	CHECK_INT(ln_vfs_mount_url("mem://t/vol2?seed=1&ro=1", NULL, &o2, &f2), LN_OK);
	if (!guest_server(o1, f1))
		return;
	CHECK_INT(afps_volumes(srv), 1);
	CHECK_INT(afps_add_volume(srv, "Music", 0, o2, f2), 2);
	CHECK_INT(afps_add_volume(srv, "music", 0, o2, f2), LN_EEXIST);   /* names without case */
	CHECK_INT(afps_find_volume(srv, "MUSIC"), 2);
	CHECK_INT(afps_volumes(srv), 2);
	CHECK(afps_volume_fs(srv, 2) == f2);

	/* the volume list names both */
	b = start(FPGetSrvrParms, 0);
	b->len = 1;
	CHECK_INT(call(b), kFPNoErr);
	nv = rsp.data[4];
	CHECK_INT(nv, 2);
	CHECK_INT(rsp.data[6], 5);
	CHECK(!memcmp(rsp.data + 7, "Share", 5));
	CHECK_INT(rsp.data[13], 5);
	CHECK(!memcmp(rsp.data + 14, "Music", 5));

	/* both open, with their own IDs; the read-only share is a read-only volume, though
	 * lagoon.conf did not say so */
	CHECK_INT(vol_open("Music", &id, &attr), kFPNoErr);
	CHECK_INT(id, 2);
	CHECK_INT(attr & VOLATTR_READONLY, VOLATTR_READONLY);
	CHECK_INT(vol_open("Share", &id, &attr), kFPNoErr);
	CHECK_INT(id, 1);
	CHECK_INT(attr & VOLATTR_READONLY, 0);
	CHECK_INT(vol_open("Nothing", &id, &attr), kFPObjectNotFound);

	/* the read-only volume's root: no "Make Changes" for anyone */
	b = start(FPGetFileDirParms, 0);
	afp_b_u16(b, 2);
	afp_b_u32(b, AFPS_ROOT);
	afp_b_u16(b, 0);
	afp_b_u16(b, DBIT_ACCESS);
	path2(b, "");
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 6), 0x83030303);

	/* a file of each, read through forks open at the same time */
	b = start(FPOpenFork, 0);
	afp_b_u16(b, 2);
	afp_b_u32(b, AFPS_ROOT);
	afp_b_u16(b, FBIT_DFLEN);
	afp_b_u16(b, AFP_ACC_READ);
	path2(b, "ReadMe.txt");
	CHECK_INT(call(b), kFPNoErr);
	ref2 = ln_be16(rsp.data + 2);
	CHECK_INT(ln_be32(rsp.data + 4), 35);
	CHECK_INT(openfork(AFPS_ROOT, "MixedCase.TXT", 0, AFP_ACC_READ, &ref1), kFPNoErr);
	CHECK(ref1 != ref2);
	CHECK_INT(rd(ref2, 0, 100), kFPEOFErr);
	CHECK_INT(rsp.len, 35);
	CHECK(!memcmp(rsp.data, "Hello from the Lagoon mem backend.\n", 35));
	CHECK_INT(rd(ref1, 0, 100), kFPEOFErr);
	CHECK_INT(rsp.len, 11);
	/* the resource fork of a file with none, read-only share: empty, not refused */
	b = start(FPOpenFork, 0x80);
	afp_b_u16(b, 2);
	afp_b_u32(b, AFPS_ROOT);
	afp_b_u16(b, FBIT_RFLEN);
	afp_b_u16(b, AFP_ACC_READ | 0x20);          /* read, deny write: as the Finder opens a source */
	path2(b, "ReadMe.txt");
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 4), 0);
	CHECK_INT(closefork(ln_be16(rsp.data + 2)), kFPNoErr);
	/* writing there: the volume is locked */
	b = start(FPOpenFork, 0);
	afp_b_u16(b, 2);
	afp_b_u32(b, AFPS_ROOT);
	afp_b_u16(b, 0);
	afp_b_u16(b, AFP_ACC_READ | AFP_ACC_WRITE);
	path2(b, "ReadMe.txt");
	CHECK_INT(call(b), kFPVolLocked);
	b = start(FPCreateFile, 0);
	afp_b_u16(b, 2);
	afp_b_u32(b, AFPS_ROOT);
	path2(b, "New.txt");
	CHECK_INT(call(b), kFPVolLocked);
	/* the writable one takes a file */
	b = start(FPCreateFile, 0);
	afp_b_u16(b, 1);
	afp_b_u32(b, AFPS_ROOT);
	path2(b, "New.txt");
	CHECK_INT(call(b), kFPNoErr);
	/* a fork call names its volume through the fork: a calls on the wrong ID fails */
	b = start(FPGetVolParms, 0);
	afp_b_u16(b, 3);
	afp_b_u16(b, VOLBIT_ID);
	CHECK_INT(call(b), kFPParamErr);
	/* the desktop: a reference per volume */
	b = start(FPOpenDT, 0);
	afp_b_u16(b, 2);
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(ln_be16(rsp.data), 2);

	/* the Finder copying a file whose "._" file has Finder info and no resource fork entry (or is
	 * not AppleDouble at all): its resource fork reads as empty, not "access denied" (the owner's
	 * "not enough access privileges" copying from a share, 29 November 2026) */
	{
		u8 h[26 + 12 + 32];
		LnFile *af;
		u16 rref;
		memset(h, 0, sizeof h);
		ln_put_be32(h, 0x00051607u);
		ln_put_be32(h + 4, 0x00020000u);
		ln_put_be16(h + 24, 1);
		ln_put_be32(h + 26, 9);                  /* Finder info only */
		ln_put_be32(h + 30, 38);
		ln_put_be32(h + 34, 32);
		memcpy(h + 38, "ZIP SITx", 8);
		CHECK_INT(o1->open(f1, "._MixedCase.TXT", LN_O_WRITE | LN_O_CREATE, &af), LN_OK);
		CHECK_INT((int)o1->write(af, 0, h, sizeof h), (int)sizeof h);
		o1->close(af);
		CHECK_INT(openfork(AFPS_ROOT, "MixedCase.TXT", 1, AFP_ACC_READ | 0x20, &rref), kFPNoErr);
		CHECK_INT(ln_be32(rsp.data + 8), 0);     /* the resource fork's length */
		CHECK_INT(rd(rref, 0, 100), kFPEOFErr);
		CHECK_INT(rsp.len, 0);
		CHECK_INT(closefork(rref), kFPNoErr);
		CHECK_INT(o1->open(f1, "._ReadMe.txt", LN_O_WRITE | LN_O_CREATE, &af), LN_OK);
		CHECK_INT((int)o1->write(af, 0, "not AppleDouble at all", 22), 22);
		o1->close(af);
		CHECK_INT(openfork(AFPS_ROOT, "ReadMe.txt", 1, AFP_ACC_READ, &rref), kFPNoErr);
		CHECK_INT(rd(rref, 0, 100), kFPEOFErr);
		CHECK_INT(rsp.len, 0);
		CHECK_INT(closefork(rref), kFPNoErr);
		/* the data fork beside it reads as ever */
		CHECK_INT(openfork(AFPS_ROOT, "ReadMe.txt", 0, AFP_ACC_READ | 0x20, &rref), kFPNoErr);
		CHECK_INT(rd(rref, 0, 100), kFPEOFErr);
		CHECK_INT(rsp.len, 35);
		CHECK_INT(closefork(rref), kFPNoErr);
	}

	/* one volume goes (the share put away by Lagoon): the other still works, its fork too */
	CHECK_INT(afps_remove_volume(srv, 1), LN_OK);
	CHECK_INT(afps_remove_volume(srv, 1), LN_ENOENT);
	CHECK_INT(afps_volumes(srv), 1);
	CHECK_INT(rd(ref1, 0, 10), kFPParamErr);    /* its fork closed with it */
	CHECK_INT(rd(ref2, 0, 5), kFPNoErr);
	CHECK(!memcmp(rsp.data, "Hello", 5));
	CHECK_INT(vol_open("Share", &id, &attr), kFPObjectNotFound);
	CHECK_INT(vol_open("Music", &id, &attr), kFPNoErr);
	b = start(FPGetSrvrParms, 0);
	b->len = 1;
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(rsp.data[4], 1);
	{
		int dirs;
		CHECK(enum_vol(2, &dirs) > 0);
	}
	/* a third added later reuses the free slot */
	CHECK_INT(afps_add_volume(srv, "Again", 0, o1, f1), 1);
	CHECK_INT(closefork(ref2), kFPNoErr);
	(void)asked;
	(void)e;
	afps_free(srv);
	srv = NULL;
	o1->unmount(f1);
	o2->unmount(f2);
}

/* ---- a data fork's read-ahead (AFPS_RCACHE): the AppleShare client's 4,608-byte reads served
 * from 32 KB pieces of the file, whatever the order, and a write elsewhere seen at once ---- */
static void read_ahead(void)
{
	const LnOps *o;
	LnFs *fsx;
	LnFile *lf;
	static u8 data[100000], got[100000];
	u16 r1, r2;
	u32 off;
	int i, asked, ok = 1;
	for (i = 0; i < (int)sizeof data; i++)
		data[i] = (u8)(i * 7 + (i >> 9));
	CHECK_INT(ln_vfs_mount_url("mem://t/ra", NULL, &o, &fsx), LN_OK);
	CHECK_INT(o->open(fsx, "big.bin", LN_O_WRITE | LN_O_CREATE, &lf), LN_OK);
	CHECK_INT((int)o->write(lf, 0, data, sizeof data), (int)sizeof data);
	o->close(lf);
	if (!guest_server(o, fsx))
		return;
	CHECK_INT(openfork(AFPS_ROOT, "big.bin", 0, AFP_ACC_READ | 0x20, &r1), kFPNoErr);
	/* forwards, as the Finder copies: 4,608 at a time, every byte right, the last read short */
	for (off = 0; off < sizeof data; off += 4608) {
		s32 e = rd(r1, off, 4608);
		u32 want = sizeof data - off < 4608 ? (u32)(sizeof data - off) : 4608;
		if ((e != kFPNoErr && e != kFPEOFErr) || rsp.len != want) { ok = 0; break; }
		memcpy(got + off, rsp.data, rsp.len);
	}
	CHECK(ok);
	CHECK(!memcmp(got, data, sizeof data));
	/* backwards and across a piece's end */
	CHECK_INT(rd(r1, 32768 - 100, 300), kFPNoErr);
	CHECK_INT(rsp.len, 300);
	CHECK(!memcmp(rsp.data, data + 32768 - 100, 300));
	CHECK_INT(rd(r1, 5, 10), kFPNoErr);
	CHECK(!memcmp(rsp.data, data + 5, 10));
	CHECK_INT(rd(r1, sizeof data - 10, 100), kFPEOFErr);
	CHECK_INT(rsp.len, 10);
	CHECK_INT(rd(r1, sizeof data, 100), kFPEOFErr);
	CHECK_INT(rsp.len, 0);
	/* a write through another fork of the file: the reading fork sees it at once */
	CHECK_INT(rd(r1, 1000, 8), kFPNoErr);                 /* in the piece now */
	CHECK_INT(openfork(AFPS_ROOT, "big.bin", 0, AFP_ACC_READ | AFP_ACC_WRITE, &r2), kFPNoErr);
	CHECK_INT(wr(r2, 1000, "CHANGED!", 8, &asked), kFPNoErr);
	CHECK_INT(rd(r1, 1000, 8), kFPNoErr);
	CHECK(!memcmp(rsp.data, "CHANGED!", 8));
	CHECK_INT(closefork(r2), kFPNoErr);
	CHECK_INT(closefork(r1), kFPNoErr);
	afps_free(srv);
	srv = NULL;
	o->unmount(fsx);
}

int main(void)
{
	const LnOps *ops;
	LnFs *fs;
	AsTransport t;
	AfpsConfig cfg;
	AfpSrvInfo si;
	AfpBuf *b;
	u8 u[4], status[1024];
	size_t n;
	int isdir, asked, i;
	s32 e;
	u32 dir1, newdir;
	u16 ref;
	char name[64];
	static u8 big[9000];

	CHECK_INT(ln_vfs_mount_url("mem://t/afps?seed=1", NULL, &ops, &fs), LN_OK);
	memset(&t, 0, sizeof t);
	t.socket = SSS;
	t.respond = t_respond;
	t.request = t_request;
	t.cancel = t_cancel;
	memset(&cfg, 0, sizeof cfg);
	ln_strlcpy(cfg.server, "Lagoon Test", sizeof cfg.server);
	ln_strlcpy(cfg.volume, "Share", sizeof cfg.volume);
	ln_strlcpy(cfg.user, "lagoon", sizeof cfg.user);
	ln_strlcpy(cfg.password, "secret", sizeof cfg.password);
	srv = afps_new(&cfg, ops, fs, &t);
	CHECK(srv != NULL);

	/* names: Mac Roman both ways, mangling, ':' and '/' */
	{
		u8 mac[40];
		char back[64];
		int l = afps_to_mac("\xc3\x9cn\xc3\xaf-x.txt", 77, mac, 31);   /* "Üni-x.txt" */
		CHECK_INT(l, 9);
		CHECK_INT(mac[0], 0x86);
		CHECK_INT(mac[2], 0x95);
		CHECK_INT(afps_mac_to_utf8(mac, (size_t)l, back, sizeof back), 11);
		CHECK_STR(back, "\xc3\x9cn\xc3\xaf-x.txt");
		l = afps_to_mac("a:b", 5, mac, 31);
		CHECK_INT(l, 3);
		CHECK_INT(mac[1], '/');
		afps_mac_to_utf8(mac, 3, back, sizeof back);
		CHECK_STR(back, "a:b");
		l = afps_to_mac("\xc5\xbf.txt", 0x1A2B, mac, 31);              /* U+017F: no Mac Roman */
		mac[l] = 0;
		CHECK_STR((char *)mac, "_#1A2B.txt");                          /* the extension kept */
		CHECK_INT(afps_mangled_id(mac, (size_t)l), 0x1A2B);
		CHECK_INT(afps_mangled_id((const u8 *)"plain", 5), 0);
		memset(back, 'x', 40);
		back[40] = 0;
		l = afps_to_mac(back, 0x10, mac, 31);
		CHECK_INT(l, 31);
		CHECK(!memcmp(mac + 28, "#10", 3));
		CHECK_INT(afps_mangled_id(mac, (size_t)l), 0x10);
	}

	/* long names (a tester's System 7 crashed on names over 31 characters): never more than
	 * 31 bytes, the extension kept where it fits, unique, the ID found again; names that only
	 * look mangled are not taken for one; Download's HFS name */
	{
		static const char *const longs[] = {
			"Alice68-NativeCall-b92847d-interp-00001.log",
			"Alice68-NativeCall-b92847d-interp-00002.log",
			"A very long name for a document with no extension at all",
			"Quarterly report: sales by region and month.xlsx",          /* ':' and a 4-letter extension */
			"Track 07 \xe2\x80\x94 \xe6\x97\xa5\xe6\x9c\xac.mp3",          /* short, but unspellable */
			"name.with.too.long.extension.backup",                      /* extension of 6: not kept */
			"x.averyveryveryveryveryveryverylongextension",
		};
		u8 m[8][40];
		int ml[8], a, c2;
		for (a = 0; a < 7; a++) {
			u32 id = 0x100 + (u32)a * 0x1111;
			ml[a] = afps_to_mac(longs[a], id, m[a], 31);
			CHECK(ml[a] > 0 && ml[a] <= 31);
			CHECK_INT(afps_mangled_id(m[a], (size_t)ml[a]), id);
			for (c2 = 0; c2 < ml[a]; c2++)
				CHECK(m[a][c2] != ':');
		}
		CHECK(ml[0] != ml[1] || memcmp(m[0], m[1], (size_t)ml[0]));
		CHECK(ml[0] == 31 && !memcmp(m[0] + 31 - 4, ".log", 4));
		CHECK(!memcmp(m[3] + ml[3] - 5, ".xlsx", 5));
		CHECK(!memcmp(m[4] + ml[4] - 4, ".mp3", 4));
		m[5][ml[5]] = 0;
		CHECK(strstr((char *)m[5], ".backup") == NULL);
		/* 31 bytes exactly stays as it is; 32 does not */
		{
			char n31[40], n32[40];
			memset(n31, 'a', 31); n31[31] = 0;
			memset(n32, 'b', 32); n32[32] = 0;
			CHECK_INT(afps_to_mac(n31, 7, m[7], 31), 31);
			CHECK(!memcmp(m[7], n31, 31));
			CHECK_INT(afps_to_mac(n32, 7, m[7], 31), 31);
			CHECK(!memcmp(m[7] + 29, "#7", 2));
		}
		/* names that look like "start#ID.ext" but are not */
		CHECK_INT(afps_mangled_id((const u8 *)"Take#12.mp3", 11), 0x12);   /* looks like one: */
		CHECK_INT(afps_mangled_id((const u8 *)"Take#12.mp3.bak", 15), 0);  /* the caller checks */
		CHECK_INT(afps_mangled_id((const u8 *)"Take#XY.mp3", 11), 0);
		CHECK_INT(afps_mangled_id((const u8 *)"Take#.mp3", 9), 0);
		CHECK_INT(afps_mangled_id((const u8 *)"Take#12.", 8), 0);
		CHECK_INT(afps_mangled_id((const u8 *)"#12", 3), 0x12);
		/* Download's default name on the Mac */
		{
			char d[64];
			CHECK_INT(afps_mac_file_name("short.txt", d, sizeof d), 9);
			CHECK_STR(d, "short.txt");
			CHECK(afps_mac_file_name(longs[3], d, sizeof d) <= 31);
			CHECK(strchr(d, ':') == NULL && strstr(d, ".xlsx") != NULL && strchr(d, '#') != NULL);
			CHECK(afps_mac_file_name(longs[0], d, sizeof d) == 31);
			{
				char e[64];
				afps_mac_file_name(longs[1], e, sizeof e);
				CHECK(strcmp(d, e) != 0);                              /* two long names apart */
			}
		}
	}

	/* GetStatus: the AFP client's own parser reads the status block */
	memset(u, 0, 4);
	u[0] = SP_GETSTATUS;
	send_req(0, 0xFF, u, NULL, 0, ++tid);
	CHECK_INT(rsp.n, 1);
	n = afps_status(srv, status, sizeof status);
	CHECK_INT(rsp.len, n);
	CHECK_INT(afp_parse_srvinfo(rsp.data, rsp.len, &si), LN_OK);
	CHECK_STR(si.name, "Lagoon Test");
	CHECK_STR(si.machine, "Lagoon");
	CHECK_INT(si.uams, UAM_GUEST | UAM_CLEARTXT);

	/* OpenSess: a bad version, then a good one, and the server starts tickling */
	u[0] = SP_OPENSESS; u[1] = ws.socket; u[2] = 0x02; u[3] = 0x00;
	send_req(1, 1, u, NULL, 0, ++tid);
	CHECK_INT((s16)ln_be16(rsp.user + 2), ASPERR_BADVERS);
	u[2] = 0x01;
	send_req(1, 1, u, NULL, 0, ++tid);
	CHECK_INT(rsp.user[0], SSS);
	sid = rsp.user[1];
	CHECK(sid != 0);
	CHECK_INT(ln_be16(rsp.user + 2), 0);
	CHECK_INT(afps_sessions(srv), 1);
	CHECK_INT(last_req()->user[0], SP_TICKLE);
	CHECK_INT(last_req()->user[1], sid);
	CHECK_INT(last_req()->retries, -1);
	CHECK(!last_req()->xo);

	/* before FPLogin: nothing */
	b = start(FPGetSrvrParms, 0);
	CHECK_INT(call(b), kFPUserNotAuth);
	/* FPLogin: an unknown version, a wrong password, then a guest */
	b = start(FPLogin, 0);
	b->len = 1;
	afp_b_pstr(b, "AFPVersion 1.1");
	afp_b_pstr(b, "No User Authent");
	CHECK_INT(call(b), kFPBadVersNum);
	b = start(FPLogin, 0);
	b->len = 1;
	afp_b_pstr(b, "AFPVersion 2.1");
	afp_b_pstr(b, "Cleartxt Passwrd");
	afp_b_pstr(b, "lagoon");
	afp_b_pad(b);
	afp_b_mem(b, "wrong\0\0\0", 8);
	CHECK_INT(call(b), kFPUserNotAuth);
	b = start(FPLogin, 0);
	b->len = 1;
	afp_b_pstr(b, "AFPVersion 2.1");
	afp_b_pstr(b, "Cleartxt Passwrd");
	afp_b_pstr(b, "Lagoon");
	afp_b_pad(b);
	afp_b_mem(b, "secret\0\0", 8);
	CHECK_INT(call(b), kFPNoErr);
	b = start(FPLogin, 0);
	b->len = 1;
	afp_b_pstr(b, "AFPVersion 2.1");
	afp_b_pstr(b, "No User Authent");
	CHECK_INT(call(b), kFPNoErr);

	/* a repeated exactly-once request is not served twice */
	{
		int before = rsp.n;
		b = start(FPGetSrvrParms, 0);
		u[0] = SP_COMMAND; u[1] = sid; ln_put_be16(u + 2, ++seq);
		send_req(1, 0xFF, u, b->p, b->len, ++tid);
		send_req(1, 0xFF, u, b->p, b->len, tid);
		CHECK_INT(rsp.n, before + 1);
	}

	/* FPGetSrvrParms: one volume */
	b = start(FPGetSrvrParms, 0);
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(rsp.data[4], 1);
	CHECK_INT(rsp.data[6], 5);
	CHECK(!memcmp(rsp.data + 7, "Share", 5));

	/* FPOpenVol: wrong name, then ours (any case) */
	b = start(FPOpenVol, 0);
	afp_b_u16(b, AFPS_VBITS);
	afp_b_pstr(b, "Nope");
	CHECK_INT(call(b), kFPObjectNotFound);
	b = start(FPOpenVol, 0);
	afp_b_u16(b, AFPS_VBITS);
	afp_b_pstr(b, "share");
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(ln_be16(rsp.data), AFPS_VBITS);
	CHECK_INT(ln_be16(rsp.data + 2), 0);                 /* attributes: not read-only */
	CHECK_INT(ln_be16(rsp.data + 4), 2);                 /* fixed directory IDs */
	CHECK_INT(ln_be16(rsp.data + 18), AFPS_VOLID);
	CHECK(ln_be32(rsp.data + 24) > 1000000);           /* bytes total: the mem share's 64 MB */
	pname(rsp.data + 2, 26, name);
	CHECK_STR(name, "Share");

	/* the root folder, by ID 2 and by the volume's name in ID 1 */
	CHECK_INT(getparms(AFPS_ROOT, "", 0, FDBIT_NODEID | FDBIT_PDID | FDBIT_LNAME | DBIT_OFFCNT | DBIT_ACCESS, &isdir), kFPNoErr);
	CHECK_INT(isdir, 1);
	CHECK_INT(ln_be32(rsp.data + 6), AFPS_PARENT_OF_ROOT);
	CHECK_INT(ln_be32(rsp.data + 12), AFPS_ROOT);
	CHECK_INT(ln_be16(rsp.data + 16), 7);                /* the seven seeded entries */
	CHECK_INT(ln_be32(rsp.data + 18), 0x87070707u);
	pname(rsp.data + 6, 4, name);
	CHECK_STR(name, "Share");
	CHECK_INT(getparms(AFPS_PARENT_OF_ROOT, "Share", 0, FDBIT_NODEID, &isdir), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 6), AFPS_ROOT);

	/* a file: type and creator from its extension, its length, its name */
	CHECK_INT(getparms(AFPS_ROOT, "ReadMe.txt", FDBIT_FINFO | FDBIT_LNAME | FBIT_DFLEN | FBIT_RFLEN | FDBIT_PDID, 0, &isdir), kFPNoErr);
	CHECK_INT(isdir, 0);
	CHECK_INT(ln_be32(rsp.data + 6), AFPS_ROOT);
	CHECK(!memcmp(rsp.data + 10, "TEXTttxt", 8));
	CHECK_INT(ln_be32(rsp.data + 44), 35);
	CHECK_INT(ln_be32(rsp.data + 48), 0);
	pname(rsp.data + 6, 36, name);
	CHECK_STR(name, "ReadMe.txt");
	CHECK_INT(getparms(AFPS_ROOT, "NoSuchFile", FDBIT_ATTR, 0, &isdir), kFPObjectNotFound);
	CHECK_INT(getparms(AFPS_ROOT, "a/b.txt", FBIT_DFLEN, 0, &isdir), kFPNoErr);   /* "a:b.txt" */
	CHECK_INT(ln_be32(rsp.data + 6), 6);

	/* folders: Dir1's ID, then a path through it, and NUL NUL going back up */
	CHECK_INT(getparms(AFPS_ROOT, "Dir1", 0, FDBIT_NODEID | DBIT_OFFCNT, &isdir), kFPNoErr);
	dir1 = ln_be32(rsp.data + 6);
	CHECK(dir1 >= AFPS_FIRST_ID);
	CHECK_INT(ln_be16(rsp.data + 10), 1);
	CHECK_INT(getparms(AFPS_ROOT, "Dir1:sub:deep.txt", FBIT_DFLEN, 0, &isdir), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 6), 5);
	CHECK_INT(getparms(dir1, "sub::sub:deep.txt", FBIT_DFLEN, 0, &isdir), kFPNoErr);
	CHECK_INT(getparms(dir1, "::ReadMe.txt", FBIT_DFLEN, 0, &isdir), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 6), 35);
	CHECK_INT(getparms(AFPS_ROOT, "::x", FBIT_DFLEN, 0, &isdir), kFPObjectNotFound);

	/* FPEnumerate: everything, in pages of three, files only, folders only */
	{
		int total = 0, first = 1, got, dirs = 0;
		char seen_names[16][40];
		for (;;) {
			const u8 *p;
			b = start(FPEnumerate, 0);
			afp_b_u16(b, AFPS_VOLID);
			afp_b_u32(b, AFPS_ROOT);
			afp_b_u16(b, FDBIT_LNAME | FBIT_DFLEN);
			afp_b_u16(b, FDBIT_LNAME | FDBIT_NODEID);
			afp_b_u16(b, 3);
			afp_b_u16(b, (unsigned)first);
			afp_b_u16(b, 4096);
			path2(b, "");
			e = call(b);
			if (e == kFPObjectNotFound)
				break;
			CHECK_INT(e, kFPNoErr);
			if (e)
				break;
			got = ln_be16(rsp.data + 4);
			CHECK(got >= 1 && got <= 3);
			p = rsp.data + 6;
			for (i = 0; i < got; i++) {
				CHECK(p[0] % 2 == 0);
				if (total < 16)
					pname(p + 2, 0, seen_names[total]);
				dirs += (p[1] & 0x80) != 0;
				total++;
				p += p[0];
			}
			first += got;
		}
		CHECK_INT(total, 7);
		CHECK_INT(dirs, 1);
		CHECK_STR(seen_names[0], "ReadMe.txt");          /* in the share's own order */
		CHECK_STR(seen_names[6], "Dir1");
		/* the 134-byte name is shown mangled, and found again by that name */
		for (i = 0; i < total && i < 16; i++)
			if (strchr(seen_names[i], '#') && strlen(seen_names[i]) == 31)
				break;
		CHECK(i < total);
		if (i < total) {
			CHECK_INT(getparms(AFPS_ROOT, seen_names[i], FBIT_DFLEN, 0, &isdir), kFPNoErr);
			CHECK_INT(ln_be32(rsp.data + 6), 10);
		}
		/* folders only: StartIndex counts folders */
		b = start(FPEnumerate, 0);
		afp_b_u16(b, AFPS_VOLID);
		afp_b_u32(b, AFPS_ROOT);
		afp_b_u16(b, 0);
		afp_b_u16(b, FDBIT_NODEID);
		afp_b_u16(b, 20);
		afp_b_u16(b, 1);
		afp_b_u16(b, 4096);
		path2(b, "");
		CHECK_INT(call(b), kFPNoErr);
		CHECK_INT(ln_be16(rsp.data + 4), 1);
		CHECK_INT(ln_be32(rsp.data + 8), dir1);
	}

	/* create a folder and a file in it; soft create twice fails */
	b = start(FPCreateDir, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, AFPS_ROOT);
	path2(b, "From the Mac");
	CHECK_INT(call(b), kFPNoErr);
	newdir = ln_be32(rsp.data);
	CHECK(newdir >= AFPS_FIRST_ID);
	b = start(FPCreateFile, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, newdir);
	path2(b, "Notes");
	CHECK_INT(call(b), kFPNoErr);
	b = start(FPCreateFile, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, newdir);
	path2(b, "Notes");
	CHECK_INT(call(b), kFPObjectExists);

	/* Finder info: set type/creator and flags; kept in "._Notes" */
	b = start(FPSetFileDirParms, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, newdir);
	afp_b_u16(b, FDBIT_FINFO | FDBIT_MDATE);
	path2(b, "Notes");
	afp_b_pad(b);
	afp_b_u32(b, afp_date_from_unix(1000000000u));
	afp_b_mem(b, "ttroMACS\x01\x00\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 32);
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(getparms(newdir, "Notes", FDBIT_FINFO | FDBIT_MDATE, 0, &isdir), kFPNoErr);
	CHECK(!memcmp(rsp.data + 10, "ttroMACS\x01\x00", 10));
	CHECK_INT(afp_date_to_unix(ln_be32(rsp.data + 6)), 1000000000u);
	{
		LnStat st;
		CHECK_INT(ops->stat(fs, "From the Mac/._Notes", &st), LN_OK);
		CHECK_INT(st.size, AFPS_AD_HDR);
	}
	/* ... and the "._" file is not shown */
	b = start(FPEnumerate, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, newdir);
	afp_b_u16(b, FDBIT_LNAME);
	afp_b_u16(b, FDBIT_LNAME);
	afp_b_u16(b, 20);
	afp_b_u16(b, 1);
	afp_b_u16(b, 4096);
	path2(b, "");
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(ln_be16(rsp.data + 4), 1);
	CHECK_INT(getparms(newdir, "._Notes", FDBIT_ATTR, 0, &isdir), kFPObjectNotFound);

	/* the data fork: write 9000 bytes in two SPWrites, read them back in reads the client's
	 * buffer limits */
	for (i = 0; i < (int)sizeof big; i++)
		big[i] = (u8)(i * 7 + (i >> 8));
	CHECK_INT(openfork(newdir, "Notes", 0, AFP_ACC_READ | AFP_ACC_WRITE, &ref), kFPNoErr);
	CHECK(ref != 0);
	CHECK_INT(wr(ref, 0, big, sizeof big, &asked), kFPNoErr);
	CHECK_INT(asked, AS_QUANTUM);                         /* one transaction's worth */
	CHECK_INT(ln_be32(rsp.data), AS_QUANTUM);
	CHECK_INT(wr(ref, AS_QUANTUM, big + AS_QUANTUM, sizeof big - AS_QUANTUM, &asked), kFPNoErr);
	CHECK_INT(asked, sizeof big - AS_QUANTUM);
	CHECK_INT(ln_be32(rsp.data), sizeof big);
	{
		u32 off = 0;
		int ok = 1;
		while (off < sizeof big) {
			e = rd(ref, off, 4000);
			if (e != kFPNoErr && e != kFPEOFErr)
				break;
			ok &= !memcmp(rsp.data, big + off, rsp.len);
			off += (u32)rsp.len;
			if (e == kFPEOFErr || !rsp.len)
				break;
		}
		CHECK_INT(off, sizeof big);
		CHECK(ok);
		CHECK_INT(rd(ref, sizeof big, 100), kFPEOFErr);
		CHECK_INT(rsp.len, 0);
	}
	/* a read never answers more than the request's bitmap has room for */
	{
		AsReq q;
		b = start(FPRead, 0);
		afp_b_u16(b, ref);
		afp_b_u32(b, 0);
		afp_b_u32(b, 4000);
		afp_b_u8(b, 0);
		afp_b_u8(b, 0);
		memset(&q, 0, sizeof q);
		q.src = ws; q.tid = ++tid; q.xo = 1; q.bitmap = 0x03;
		q.user[0] = SP_COMMAND; q.user[1] = sid; ln_put_be16(q.user + 2, ++seq);
		q.data = b->p; q.len = b->len;
		afps_input(srv, &q);
		CHECK_INT(rsp.len, 2 * AS_ATP_DATA);
		CHECK(!rsp.too_big);
	}
	/* FPGetForkParms sees the length; FPSetForkParms truncates */
	b = start(FPGetForkParms, 0);
	afp_b_u16(b, ref);
	afp_b_u16(b, FBIT_DFLEN);
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 2), sizeof big);
	b = start(FPSetForkParms, 0);
	afp_b_u16(b, ref);
	afp_b_u16(b, FBIT_DFLEN);
	afp_b_u32(b, 5000);
	CHECK_INT(call(b), kFPNoErr);
	b = start(FPByteRangeLock, 0);
	afp_b_u16(b, ref);
	afp_b_u32(b, 10);
	afp_b_u32(b, 20);
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data), 10);
	/* deleting an open file is refused */
	b = start(FPDelete, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, newdir);
	path2(b, "Notes");
	CHECK_INT(call(b), kFPFileBusy);
	CHECK_INT(closefork(ref), kFPNoErr);
	CHECK_INT(closefork(ref), kFPParamErr);
	{
		LnStat st;
		CHECK_INT(ops->stat(fs, "From the Mac/Notes", &st), LN_OK);
		CHECK_INT(st.size, 5000);
	}

	/* the resource fork: none yet; write one, read it, and the Finder info is still there */
	CHECK_INT(openfork(newdir, "ReadMe.txt", 1, AFP_ACC_READ, &ref), kFPObjectNotFound);
	CHECK_INT(openfork(AFPS_ROOT, "ReadMe.txt", 1, AFP_ACC_READ, &ref), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 8), 0);
	CHECK_INT(rd(ref, 0, 100), kFPEOFErr);
	CHECK_INT(closefork(ref), kFPNoErr);
	CHECK_INT(openfork(newdir, "Notes", 1, AFP_ACC_READ | AFP_ACC_WRITE, &ref), kFPNoErr);
	CHECK_INT(wr(ref, 0, "resource fork data", 18, &asked), kFPNoErr);
	CHECK_INT(wr(ref, 18, "!", 1, &asked), kFPNoErr);
	CHECK_INT(rd(ref, 0, 100), kFPEOFErr);
	CHECK_INT(rsp.len, 19);
	CHECK(!memcmp(rsp.data, "resource fork data!", 19));
	CHECK_INT(closefork(ref), kFPNoErr);
	CHECK_INT(getparms(newdir, "Notes", FDBIT_FINFO | FBIT_RFLEN | FBIT_DFLEN, 0, &isdir), kFPNoErr);
	CHECK(!memcmp(rsp.data + 6, "ttroMACS", 8));
	CHECK_INT(ln_be32(rsp.data + 38), 5000);
	CHECK_INT(ln_be32(rsp.data + 42), 19);
	{
		LnStat st;
		CHECK_INT(ops->stat(fs, "From the Mac/._Notes", &st), LN_OK);
		CHECK_INT(st.size, AFPS_AD_HDR + 19);
	}

	/* rename (the "._" file goes along), move into Dir1, refuse moving a folder into itself */
	b = start(FPRename, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, newdir);
	path2(b, "Notes");
	path2(b, "Notes \xa5 2");                            /* Mac Roman bullet */
	CHECK_INT(call(b), kFPNoErr);
	{
		LnStat st;
		CHECK_INT(ops->stat(fs, "From the Mac/Notes \xe2\x80\xa2 2", &st), LN_OK);
		CHECK_INT(ops->stat(fs, "From the Mac/._Notes \xe2\x80\xa2 2", &st), LN_OK);
	}
	b = start(FPMoveAndRename, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, newdir);
	afp_b_u32(b, dir1);
	path2(b, "Notes \xa5 2");
	path2(b, "");
	path2(b, "");
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(getparms(dir1, "Notes \xa5 2", FBIT_RFLEN, 0, &isdir), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 6), 19);
	b = start(FPMoveAndRename, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, AFPS_ROOT);
	afp_b_u32(b, dir1);
	path2(b, "Dir1");
	path2(b, "sub");
	path2(b, "");
	CHECK_INT(call(b), kFPCantMove);
	/* move the folder itself: IDs below it keep working */
	b = start(FPMoveAndRename, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, AFPS_ROOT);
	afp_b_u32(b, newdir);
	path2(b, "Dir1");
	path2(b, "");
	path2(b, "Moved");
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(getparms(dir1, "sub:deep.txt", FBIT_DFLEN, 0, &isdir), kFPNoErr);
	{
		LnStat st;
		CHECK_INT(ops->stat(fs, "From the Mac/Moved/sub/deep.txt", &st), LN_OK);
	}

	/* delete: a full folder is refused, files and then the folder go (and their "._" files) */
	b = start(FPDelete, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, AFPS_ROOT);
	path2(b, "From the Mac");
	CHECK_INT(call(b), kFPDirNotEmpty);
	b = start(FPDelete, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, dir1);
	path2(b, "Notes \xa5 2");
	CHECK_INT(call(b), kFPNoErr);
	{
		LnStat st;
		CHECK_INT(ops->stat(fs, "From the Mac/Moved/._Notes \xe2\x80\xa2 2", &st), LN_ENOENT);
	}
	/* a folder with only AppleDouble leftovers can be deleted */
	{
		LnFile *f;
		CHECK_INT(ops->open(fs, "From the Mac/Moved/sub/._ghost", LN_O_WRITE | LN_O_CREATE, &f), LN_OK);
		ops->close(f);
	}
	b = start(FPDelete, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, dir1);
	path2(b, "sub:deep.txt");
	CHECK_INT(call(b), kFPNoErr);
	b = start(FPDelete, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, dir1);
	path2(b, "sub");
	CHECK_INT(call(b), kFPNoErr);

	/* desktop database: empty but answering; comments through the share's notes */
	b = start(FPOpenDT, 0);
	afp_b_u16(b, AFPS_VOLID);
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(ln_be16(rsp.data), AFPS_DTREF);
	b = start(FPGetIcon, 0);
	afp_b_u16(b, AFPS_DTREF);
	afp_b_mem(b, "ttxtTEXT", 8);
	afp_b_u8(b, 1);
	afp_b_u8(b, 0);
	afp_b_u16(b, 256);
	CHECK_INT(call(b), kFPItemNotFound);
	b = start(FPAddComment, 0);
	afp_b_u16(b, AFPS_DTREF);
	afp_b_u32(b, AFPS_ROOT);
	path2(b, "ReadMe.txt");
	afp_b_pad(b);
	afp_b_pstr(b, "a note");
	CHECK_INT(call(b), kFPNoErr);
	b = start(FPGetComment, 0);
	afp_b_u16(b, AFPS_DTREF);
	afp_b_u32(b, AFPS_ROOT);
	path2(b, "ReadMe.txt");
	CHECK_INT(call(b), kFPNoErr);
	CHECK_INT(rsp.data[0], 6);
	/* long names through the server, as the Finder meets them: a folder with a long-named file
	 * (shown "start#ID.mp3", 31 bytes, read by that name), a plain name that only looks
	 * mangled ("Take#12.mp3": itself, not whatever has ID $12), and a 31-byte name */
	{
		LnFile *f;
		static char keep2[8][32];
		int dirs2 = 0, cnt, j, longi = -1, plaini = -1, i31 = -1;
		u32 ldid;
		static const char n31[] = "Exactly thirty-one bytes long.x";
		CHECK_INT(ops->mkdir(fs, "LongNames"), LN_OK);
		CHECK_INT(ops->open(fs, "LongNames/Interview with the band, recorded live in 1994.mp3", LN_O_WRITE | LN_O_CREATE, &f), LN_OK);
		CHECK_INT((int)ops->write(f, 0, "0123456789abc", 13), 13);
		ops->close(f);
		CHECK_INT(ops->open(fs, "LongNames/Take#12.mp3", LN_O_WRITE | LN_O_CREATE, &f), LN_OK);
		CHECK_INT((int)ops->write(f, 0, "1234567", 7), 7);
		ops->close(f);
		CHECK_INT((int)strlen(n31), 31);
		CHECK_INT(ops->open(fs, "LongNames/Exactly thirty-one bytes long.x", LN_O_WRITE | LN_O_CREATE, &f), LN_OK);
		ops->close(f);
		CHECK_INT(getparms(AFPS_ROOT, "LongNames", 0, FDBIT_NODEID, &isdir), kFPNoErr);
		ldid = ln_be32(rsp.data + 6);
		cnt = enum_all(ldid, 10, 578, &dirs2, keep2, 8);
		CHECK_INT(cnt, 3);
		for (j = 0; j < cnt && j < 8; j++) {
			size_t L = strlen(keep2[j]);
			CHECK(L <= 31);
			if (strchr(keep2[j], '#') && L == 31 && !strcmp(keep2[j] + L - 4, ".mp3"))
				longi = j;
			if (!strcmp(keep2[j], "Take#12.mp3"))
				plaini = j;
			if (!strcmp(keep2[j], n31))
				i31 = j;
		}
		CHECK(longi >= 0 && plaini >= 0 && i31 >= 0);
		if (longi >= 0) {
			CHECK_INT(getparms(ldid, keep2[longi], FBIT_DFLEN, 0, &isdir), kFPNoErr);
			CHECK_INT(ln_be32(rsp.data + 6), 13);
		}
		if (plaini >= 0) {
			CHECK_INT(getparms(ldid, keep2[plaini], FBIT_DFLEN, 0, &isdir), kFPNoErr);
			CHECK_INT(ln_be32(rsp.data + 6), 7);
		}
		/* a name of the "start#ID" form that names nothing here is not found */
		CHECK_INT(getparms(ldid, "Nothing#3.mp3", FBIT_DFLEN, 0, &isdir), kFPObjectNotFound);
	}
	b = start(FPCopyFile, 0);
	CHECK_INT(call(b), kFPCallNotSupported);

	/* the workstation's tickles keep the session; CloseSess ends it and its tickle */
	u[0] = SP_TICKLE; u[1] = sid; u[2] = u[3] = 0;
	{
		int before = rsp.n;
		send_req(0, 1, u, NULL, 0, ++tid);
		CHECK_INT(rsp.n, before);                        /* never answered */
	}
	afps_tick(srv);
	CHECK_INT(afps_sessions(srv), 1);
	{
		u32 tickle = 0;
		for (i = 0; i < ntreq && i < 64; i++)
			if (treq[i].user[0] == SP_TICKLE)
				tickle = treq[i].id;
		u[0] = SP_CLOSESESS; u[1] = sid;
		send_req(0, 1, u, NULL, 0, ++tid);
		CHECK_INT(afps_sessions(srv), 0);
		CHECK(treq[tickle - 1].cancelled);
	}
	/* a command on the closed session */
	b = start(FPGetSrvrParms, 0);
	CHECK_INT(call(b), ASPERR_SESSCLOSED);

	/* a second session, then the server goes: Attention and CloseSess to the workstation */
	u[0] = SP_OPENSESS; u[1] = ws.socket; u[2] = 0x01; u[3] = 0;
	send_req(1, 1, u, NULL, 0, ++tid);
	sid = rsp.user[1];
	CHECK_INT(afps_sessions(srv), 1);
	i = ntreq;
	afps_free(srv);
	CHECK_INT(ntreq, i + 2);
	CHECK_INT(treq[i].user[0], SP_ATTENTION);
	CHECK_INT(ln_be16(treq[i].user + 2), 0x8000);
	CHECK_INT(treq[i + 1].user[0], SP_CLOSESESS);
	CHECK(!rsp.too_big);

	/* a read-only share: writes refused with VolLocked */
	cfg.readonly = 1;
	cfg.user[0] = 0;
	srv = afps_new(&cfg, ops, fs, &t);
	u[0] = SP_OPENSESS; u[1] = ws.socket; u[2] = 0x01; u[3] = 0;
	send_req(1, 1, u, NULL, 0, ++tid);
	sid = rsp.user[1];
	b = start(FPLogin, 0);
	b->len = 1;
	afp_b_pstr(b, "AFPVersion 2.0");
	afp_b_pstr(b, "Cleartxt Passwrd");
	afp_b_pstr(b, "lagoon");
	afp_b_pad(b);
	afp_b_mem(b, "secret\0\0", 8);
	CHECK_INT(call(b), kFPBadUAM);                       /* no user configured */
	b = start(FPLogin, 0);
	b->len = 1;
	afp_b_pstr(b, "AFPVersion 2.0");
	afp_b_pstr(b, "No User Authent");
	CHECK_INT(call(b), kFPNoErr);
	b = start(FPCreateDir, 0);
	afp_b_u16(b, AFPS_VOLID);
	afp_b_u32(b, AFPS_ROOT);
	path2(b, "x");
	CHECK_INT(call(b), kFPVolLocked);
	CHECK_INT(openfork(AFPS_ROOT, "ReadMe.txt", 0, AFP_ACC_WRITE, &ref), kFPVolLocked);
	CHECK_INT(getparms(AFPS_ROOT, "", 0, DBIT_ACCESS, &isdir), kFPNoErr);
	CHECK_INT(ln_be32(rsp.data + 6), 0x83030303u);
	afps_free(srv);

	/* NBP: lookups for our name answered, others not */
	{
		static const u8 lk[] = { 0x21, 7, 0xFF, 0x00, 0x42, 0xFD, 0,
		                         1, '=', 9, 'A', 'F', 'P', 'S', 'e', 'r', 'v', 'e', 'r', 1, '*' };
		static const u8 lk2[] = { 0x21, 8, 0xFF, 0x00, 0x42, 0xFD, 0,
		                          5, 'g', 'u', 0xC5, 's', 't', 9, 'a', 'f', 'p', 's', 'e', 'r', 'v', 'e', 'r', 1, '*' };
		static const u8 lk3[] = { 0x21, 9, 0xFF, 0x00, 0x42, 0xFD, 0,
		                          1, '=', 11, 'L', 'a', 's', 'e', 'r', 'W', 'r', 'i', 't', 'e', 'r', 1, '*' };
		u8 out[100];
		AsAddr me = { 0xFF00, 0x77, 0x80 }, to;
		size_t k = afps_nbp_answer(lk, sizeof lk, "Guest", "AFPServer", me, out, sizeof out, &to);
		CHECK_INT(k, 2 + 5 + 6 + 10 + 2);
		CHECK_INT(out[0], 0x31);
		CHECK_INT(out[1], 7);
		CHECK_INT(ln_be16(out + 2), 0xFF00);
		CHECK_INT(out[4], 0x77);
		CHECK_INT(out[5], 0x80);
		CHECK(!memcmp(out + 7, "\005Guest\011AFPServer\001*", 18));
		CHECK_INT(to.node, 0x42);
		CHECK_INT(to.socket, 0xFD);
		CHECK(afps_nbp_answer(lk2, sizeof lk2, "Guest", "AFPServer", me, out, sizeof out, &to) > 0);
		CHECK_INT(afps_nbp_answer(lk3, sizeof lk3, "Guest", "AFPServer", me, out, sizeof out, &to), 0);
		CHECK_INT(afps_nbp_answer(lk, 9, "Guest", "AFPServer", me, out, sizeof out, &to), 0);
	}
	/* the relay: the client's request to the multinode goes to the server, the answer back */
	{
		AfpsRelay rl;
		u8 h[13] = { 0x04, 0x30, 0x12, 0x34, 0xFF, 0x00, 0xFF, 0x00, 0x77, 0x42, 0x80, 0xFD, 3 };
		memset(&rl, 0, sizeof rl);
		rl.server.net = 0xFF00; rl.server.node = 0x42; rl.server.socket = 0xFC;
		rl.vnode.net = 0xFF00; rl.vnode.node = 0x77; rl.vnode.socket = 0x80;
		CHECK_INT(afps_relay(&rl, h), 1);
		CHECK_INT(h[8], 0x42); CHECK_INT(h[10], 0xFC);          /* to the server's socket */
		CHECK_INT(h[9], 0x77); CHECK_INT(h[11], 0xFD);          /* from the multinode, client socket */
		CHECK_INT(h[2] | h[3], 0);
		CHECK_INT(h[0], 0x00);                                  /* hop count cleared */
		{
			u8 r2[13] = { 0, 20, 0, 0, 0xFF, 0x00, 0xFF, 0x00, 0x77, 0x42, 0xFD, 0xFC, 3 };
			CHECK_INT(afps_relay(&rl, r2), 1);
			CHECK_INT(r2[8], 0x42); CHECK_INT(r2[10], 0xFD);    /* to the client's socket */
			CHECK_INT(r2[9], 0x77); CHECK_INT(r2[11], 0x80);    /* from the multinode's server socket */
		}
		{
			u8 r3[13] = { 0, 20, 0, 0, 0xFF, 0x00, 0xFF, 0x00, 0x78, 0x42, 0xFD, 0xFC, 3 };
			CHECK_INT(afps_relay(&rl, r3), 0);                 /* not the multinode */
		}
	}

	big_folders(ops, fs);
	multi_volume();
	read_ahead();

	ops->unmount(fs);
	T_DONE("t_afpsrv");
}
