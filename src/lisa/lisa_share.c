/*
 * Lagoon - the Lisa's file service, on the network card (lisa_share.h has the backstory and the
 * asks and says, 15 December 2026).
 *
 * Three levels, as a person goes: the servers on the network (found by mDNS and NetBIOS, as
 * LagoonPrefs finds them on the Amiga), a server's shares, and a share's folders. The rows of the
 * level shown are kept here, never on the Lisa; the tool asks for those its window shows. One
 * share is open at a time.
 *
 * The card has one thread and works in turns: a Lagoon call that waits on the network ends the
 * turn where it stands and goes on in the next (riptide src/lisa/card_os.c). So this is plain
 * blocking code, and an ask is looked at only when the call before it is done. The person's
 * Apple-period reaches Lagoon as ln_break() and stops a call that waits.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "lisa_card.h"
#include "lisa_share.h"
#include "lisa_text.h"
#include "../core/ln_sys.h"
#include "../core/ln_vfs.h"
#include "../core/ln_mdns.h"
#include "../core/ln_netbios.h"

typedef struct Row {
	u8    kind;                 /* LF_ROW_* */
	char *name;                 /* UTF-8, as the server has it */
	char *url;                  /* servers: "smb://host" */
	char  info[48];             /* UTF-8, shown beside the name */
	u64   size;
	u32   mtime;
} Row;

static struct {
	int    level;               /* LF_LEVEL_* */
	int    looked;              /* servers have been looked for */
	Row   *rows;
	u32    nrows, cap;
	LnUrl  server;              /* the server of the shares or the share shown (no password kept here) */
	char   server_name[64];     /* as the person knows it */
	LnCreds cr;                 /* what the server took: a name and password, or none (guest) */
	char   want[LN_URL_MAX];    /* the address that asked for a name (LOGIN) */
	const LnOps *ops;
	LnFs  *fs;
	char   share[128];
	char   path[512];           /* the folder in the share, "" its top */
	u16    ask_seen;
	u16    say_seq;     /* the card's own count: a terminal that writes the block back whole cannot set it back */
} S;

/* ---- the mailboxes ---- */
static void put_str(u8 *d, u32 *at, u32 cap, const char *utf8, u32 max)
{
	u8 tmp[255];
	u32 n = lt_name_to_lisa(utf8, tmp, max < 255 ? max : 255);
	if (*at + 1 + n > cap)
		n = *at + 1 < cap ? cap - *at - 1 : 0;
	if (*at < cap) {
		d[(*at)++] = (u8)n;
		memcpy(d + *at, tmp, n);
		*at += n;
	}
}

static void say(u16 kind, u16 answer, s32 arg, const u8 *data, u32 len)
{
	struct lisacard_files *x = card_files();
	if (!x)
		return;
	if (len > LISACARD_FILES_DATA)
		len = LISACARD_FILES_DATA;
	if (data && len && data != x->say_data)
		memcpy(x->say_data, data, len);
	ln_put_be16((u8 *)&x->say, kind);
	ln_put_be16((u8 *)&x->say_answer, answer);
	ln_put_be32((u8 *)&x->say_arg, (u32)arg);
	ln_put_be16((u8 *)&x->say_len, (u16)len);
	x->spare = 0;
	S.say_seq = (u16)(S.say_seq + 1) ? (u16)(S.say_seq + 1) : 1;
	ln_put_be16((u8 *)&x->say_seq, S.say_seq);
}

static void say_text(u16 kind, u16 answer, s32 arg, const char *text)
{
	u8 d[256];
	u32 n = 0;
	put_str(d, &n, sizeof d, text, 255);
	say(kind, answer, arg, d, n);
}

static void busy(const char *text) { say_text(LF_SAY_BUSY, 0, 0, text); }

/* the next ask: its kind, with *seq, *arg and the data (len in *len); 0 when the tool has gone */
static u16 next_ask(u16 *seq, s32 *arg, u8 *data, u32 *len)
{
	for (;;) {
		struct lisacard_files *x;
		if (card_ending)
			return 0;
		x = card_files();
		if (x && ln_be16((u8 *)&x->ask_seq) != S.ask_seen) {
			u32 n = ln_be16((u8 *)&x->ask_len);
			S.ask_seen = ln_be16((u8 *)&x->ask_seq);
			*seq = S.ask_seen;
			*arg = (s32)ln_be32((u8 *)&x->ask_arg);
			if (n > LISACARD_FILES_DATA)
				n = LISACARD_FILES_DATA;
			memcpy(data, x->ask_data, n);
			*len = n;
			return ln_be16((u8 *)&x->ask);
		}
		card_turn();
	}
}

/* ---- words for the person ---- */
static const char *why(int e)
{
	switch (e) {
	case LN_ENOENT: return "It is no longer there.";
	case LN_EEXIST: return "Something of that name is already there.";
	case LN_EACCES: return "The server does not allow it.";
	case LN_EROFS: return "The share can only be read.";
	case LN_ENOSPC: return "The server's disk is full.";
	case LN_EINUSE: return "Someone else is using it.";
	case LN_EINVAL: case LN_ENAMETOOLONG: return "The server does not take that name.";
	case LN_ENOMEM: return "The network card has no room for it.";
	case LN_ENOTSUP: return "The server does not offer that.";
	case LN_EAUTH: return "The server did not take the name and password.";
	case LN_ETIMEDOUT: return "The server did not answer.";
	case LN_ECONNREFUSED: return "The server refused the connection.";
	case LN_ECONNRESET: return "The connection to the server was lost.";
	case LN_EHOSTUNREACH: return "The server cannot be reached.";
	case LN_ENOHOST: return "No server of that name was found.";
	case LN_EBREAK: return "Stopped.";
	case LN_ENOSHARE: return "The server has no share of that name.";
	case LN_ENONET: return "The network card has no network.";
	}
	return "The server answered with an error.";
}

static void failed(u16 answer, int e, const char *what)
{
	char m[200];
	if (what)
		ln_snprintf(m, sizeof m, "%s %s", what, why(e));
	else
		ln_strlcpy(m, why(e), sizeof m);
	if (e == LN_EBREAK)
		con_break_clear();
	say_text(LF_SAY_FAILED, answer, e, m);
}

static void size_text(u64 n, char *out, size_t max)
{
	if (n < 1024)
		ln_snprintf(out, max, "%u bytes", (unsigned)n);
	else if (n < 1024u * 1024u)
		ln_snprintf(out, max, "%u KB", (unsigned)((n + 1023) / 1024));
	else
		ln_snprintf(out, max, "%u.%u MB", (unsigned)(n >> 20), (unsigned)(((n & 0xFFFFF) * 10) >> 20));
}

static void date_text(u32 t, char *out, size_t max)
{
	static const char *const mon[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
	                                     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
	/* days to a civil date (Howard Hinnant's algorithm) */
	s32 z = (s32)(t / 86400u) + 719468, era = z / 146097;
	u32 doe = (u32)(z - era * 146097), yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	u32 doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
	u32 d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9;
	s32 y = (s32)yoe + era * 400 + (m <= 2);
	ln_snprintf(out, max, "%u %s %d", (unsigned)d, mon[m - 1], (int)y);
}

/* ---- rows ---- */
static void rows_clear(void)
{
	u32 i;
	for (i = 0; i < S.nrows; i++) {
		ln_free(S.rows[i].name);
		ln_free(S.rows[i].url);
	}
	S.nrows = 0;
}

static Row *row_add(int kind, const char *name)
{
	Row *r;
	if (S.nrows == S.cap) {
		u32 cap = S.cap ? S.cap * 2 : 32;
		Row *n = ln_realloc(S.rows, S.cap * sizeof(Row), cap * sizeof(Row));
		if (!n)
			return NULL;
		S.rows = n;
		S.cap = cap;
	}
	r = &S.rows[S.nrows];
	memset(r, 0, sizeof *r);
	r->kind = (u8)kind;
	r->name = ln_strdup(name);
	if (!r->name)
		return NULL;
	S.nrows++;
	return r;
}

/* folders first, then by name without regard to case (an insertion sort: a folder of a few
   hundred names is sorted while the person waits for the network anyway) */
static int row_before(const Row *a, const Row *b)
{
	if (a->kind != b->kind)
		return a->kind < b->kind;
	return ln_strcasecmp(a->name, b->name) < 0;
}

static void rows_sort(void)
{
	u32 i, j;
	for (i = 1; i < S.nrows; i++) {
		Row t = S.rows[i];
		for (j = i; j > 0 && row_before(&t, &S.rows[j - 1]); j--)
			S.rows[j] = S.rows[j - 1];
		S.rows[j] = t;
	}
}

/* ---- the view ---- */
static void say_view(u16 answer, const char *status)
{
	u8 d[600];
	u32 n = 0;
	char title[300];
	u8 flags = 0;
	if (!answer)
		return;                                 /* a listing made again for the next ask: nobody asked to see it */
	if (S.level == LF_LEVEL_SERVERS)
		ln_strlcpy(title, "Servers on the network", sizeof title);
	else if (S.level == LF_LEVEL_SHARES)
		ln_snprintf(title, sizeof title, "%s (%s)", S.server_name, S.server.scheme);
	else
		ln_snprintf(title, sizeof title, "%s: %s%s%s", S.server_name, S.share, S.path[0] ? "/" : "", S.path);
	if (S.level != LF_LEVEL_SERVERS)
		flags |= LF_VIEW_BACK | LF_VIEW_SERVER;
	if (S.level == LF_LEVEL_FOLDER)
		flags |= LF_VIEW_PUT;
	d[n++] = (u8)S.level;
	d[n++] = flags;
	put_str(d, &n, sizeof d, title, 255);
	put_str(d, &n, sizeof d, status ? status : "", 255);
	say(LF_SAY_VIEW, answer, (s32)S.nrows, d, n);
}

static void count_status(char *out, size_t max)
{
	const char *what = S.level == LF_LEVEL_SERVERS ? "server" : S.level == LF_LEVEL_SHARES ? "share" : "item";
	u32 i, n = 0;
	for (i = 0; i < S.nrows; i++)                   /* notes ("No servers answered.") are not counted */
		if (S.rows[i].kind != LF_ROW_NOTE)
			n++;
	if (!n)
		out[0] = 0;
	else
		ln_snprintf(out, max, "%u %s%s", (unsigned)n, what, n == 1 ? "" : "s");
}

static void say_rows(u16 answer, s32 first, u32 count)
{
	u8 d[LISACARD_FILES_DATA];
	u32 n = 1, i, k = 0;
	if (first < 0)
		first = 0;
	if (count > LF_ROWS_MAX)
		count = LF_ROWS_MAX;
	for (i = (u32)first; i < S.nrows && k < count; i++, k++) {
		if (n + 2 + LF_NAME_MAX + LF_INFO_MAX + 2 > sizeof d)
			break;
		d[n++] = S.rows[i].kind;
		put_str(d, &n, sizeof d, S.rows[i].name, LF_NAME_MAX);
		put_str(d, &n, sizeof d, S.rows[i].info, LF_INFO_MAX);
	}
	d[0] = (u8)k;
	say(LF_SAY_ROWS, answer, first, d, n);
}

/* ---- the servers ---- */
static void look_for_servers(void)
{
	LnService *sv = ln_alloc(24 * sizeof *sv);
	LnNbHost *nb = ln_alloc(24 * sizeof *nb);
	int ns = 0, nn = 0, i, j;
	rows_clear();
	S.looked = 1;
	busy("Looking for servers on the network...");
#ifndef LISA_SHARE_TEST                         /* the tests send nothing onto the build machine's network */
	if (sv)
		ns = ln_mdns_browse(NULL, 1500, sv, 24);
	if (nb && !con_break())
		nn = ln_nb_discover(1500, nb, 24);
#endif
	for (i = 0; i < ns; i++) {
		char a[48], url[300];
		Row *r;
		if (!sv[i].scheme[0])
			continue;
		if (sv[i].addr.family == 4)
			ln_addr_str(&sv[i].addr, a, sizeof a);
		else
			ln_strlcpy(a, sv[i].host, sizeof a);
		if (!a[0])
			continue;
		ln_snprintf(url, sizeof url, "%s://%s", sv[i].scheme, a);
		if (sv[i].port && !(!strcmp(sv[i].scheme, "smb") && sv[i].port == 445) &&
		    !(!strcmp(sv[i].scheme, "afp") && sv[i].port == 548) && !(!strcmp(sv[i].scheme, "nfs") && sv[i].port == 2049))
			ln_snprintf(url + strlen(url), sizeof url - strlen(url), ":%u", sv[i].port);
		r = row_add(LF_ROW_SERVER, sv[i].instance[0] ? sv[i].instance : a);
		if (!r)
			break;
		r->url = ln_strdup(url);
		ln_snprintf(r->info, sizeof r->info, "%s  %s", !strcmp(sv[i].scheme, "smb") ? "SMB" :
		            !strcmp(sv[i].scheme, "afp") ? "AFP" : "NFS", a);
	}
	for (i = 0; i < nn; i++) {
		char a[48], url[64];
		Row *r;
		int dup = 0;
		if (!nb[i].server)
			continue;
		ln_addr_str(&nb[i].addr, a, sizeof a);
		ln_snprintf(url, sizeof url, "smb://%s", a);
		for (j = 0; j < (int)S.nrows; j++)
			if (S.rows[j].url && !strcmp(S.rows[j].url, url))
				dup = 1;                        /* mDNS has it already, by its own name */
		if (dup)
			continue;
		r = row_add(LF_ROW_SERVER, nb[i].name[0] ? nb[i].name : a);
		if (!r)
			break;
		r->url = ln_strdup(url);
		ln_snprintf(r->info, sizeof r->info, "SMB  %s", a);
	}
	ln_free(sv);
	ln_free(nb);
	rows_sort();
	if (!S.nrows) {
		row_add(LF_ROW_NOTE, "No servers answered.");
		row_add(LF_ROW_NOTE, "Choose Connect to a Server to give an address.");
	}
	con_break_clear();
}

static void show_servers(u16 answer)
{
	char st[40];
	S.level = LF_LEVEL_SERVERS;
	if (!S.looked)
		look_for_servers();
	count_status(st, sizeof st);
	say_view(answer, st);
}

static void unmount(void)
{
	if (S.fs) {
		S.ops->unmount(S.fs);
		S.fs = NULL;
	}
	S.share[0] = 0;
	S.path[0] = 0;
}

static void forget_server(void)
{
	unmount();
	ln_wipe(&S.cr, sizeof S.cr);
	memset(&S.server, 0, sizeof S.server);
	S.server_name[0] = 0;
	S.looked = 0;                               /* the list was cleared for the server's rows */
}

/* ---- a server's shares ---- */
static void share_cb(void *ud, const char *name, const char *comment)
{
	Row *r;
	(void)ud;
	r = row_add(LF_ROW_SHARE, name);
	if (r && comment)
		ln_strlcpy(r->info, comment, sizeof r->info);
}

/* list the server's shares: LN_OK (shown), or an error, LN_EAUTH and LN_EACCES asking for a name */
static int list_shares(u16 answer)
{
	char st[60];
	const LnOps *ops = ln_vfs_find(S.server.scheme);
	int r;
	if (!ops || !ops->list_shares)
		return LN_ENOTSUP;
	ln_snprintf(st, sizeof st, "Asking %s for its shares...", S.server_name);
	busy(st);
	rows_clear();
	S.looked = 0;
	r = ops->list_shares(&S.server, &S.cr, share_cb, NULL);
	if (r < 0) {
		rows_clear();
		return r;
	}
	rows_sort();
	if (!S.nrows)
		row_add(LF_ROW_NOTE, "The server shows no shares.");
	S.level = LF_LEVEL_SHARES;
	count_status(st, sizeof st);
	say_view(answer, st);
	return LN_OK;
}

/* ---- a folder ---- */
static int retry(int r)
{
	if (r == LN_ECONNRESET && S.fs && S.ops->reconnect && S.ops->reconnect(S.fs) == LN_OK)
		return 1;
	return 0;
}

static int list_folder(u16 answer)
{
	LnDir *d = NULL;
	LnStat st;
	char name[256], status[60];
	int r, tries = 0;
	do
		r = S.ops->opendir(S.fs, S.path, &d);
	while (r < 0 && tries++ == 0 && retry(r));
	if (r < 0)
		return r;
	rows_clear();
	S.looked = 0;
	while ((r = S.ops->readdir(d, name, sizeof name, &st)) > 0) {
		Row *row;
		if (name[0] == '.' || (st.prot & LN_P_HIDDEN))
			continue;                           /* what a server hides, and ._ files, are not shown */
		row = row_add(st.type == LN_T_DIR ? LF_ROW_FOLDER : LF_ROW_FILE, name);
		if (!row) {
			r = LN_ENOMEM;
			break;
		}
		row->size = st.size;
		row->mtime = st.mtime;
		if (st.type == LN_T_DIR)
			ln_strlcpy(row->info, "Folder", sizeof row->info);
		else {
			char sz[20], dt[20];
			size_text(st.size, sz, sizeof sz);
			date_text(st.mtime, dt, sizeof dt);
			ln_snprintf(row->info, sizeof row->info, "%s  %s", sz, dt);
		}
	}
	S.ops->closedir(d);
	if (r < 0) {
		rows_clear();
		return r;
	}
	rows_sort();
	if (!S.nrows)
		row_add(LF_ROW_NOTE, "The folder is empty.");
	S.level = LF_LEVEL_FOLDER;
	count_status(status, sizeof status);
	say_view(answer, status);
	return LN_OK;
}

static int mount_share(u16 answer, const char *share, const char *path)
{
	LnUrl *u = ln_alloc(sizeof *u);
	char st[80];
	int r;
	if (!u)
		return LN_ENOMEM;
	*u = S.server;
	ln_strlcpy(u->share, share, sizeof u->share);
	u->path[0] = 0;
	unmount();
	S.ops = ln_vfs_find(u->scheme);
	if (!S.ops) {
		ln_free(u);
		return LN_ENOTSUP;
	}
	ln_snprintf(st, sizeof st, "Opening %s...", share);
	busy(st);
	r = S.ops->mount(u, &S.cr, &S.fs);
	ln_wipe(u, sizeof *u);
	ln_free(u);
	if (r < 0) {
		S.fs = NULL;
		return r;
	}
	ln_strlcpy(S.share, share, sizeof S.share);
	ln_strlcpy(S.path, path, sizeof S.path);
	r = list_folder(answer);
	if (r < 0)
		unmount();
	return r;
}

/* ---- connecting ---- */
static void ask_login(u16 answer)
{
	say_text(LF_SAY_LOGIN, answer, 0, S.server_name);
}

/* go to an address: "host", "smb://host", "smb://host/share/folder" (also afp:, nfs:) */
static void go_to(u16 answer, const char *address, const char *display)
{
	LnUrl *u = ln_alloc(sizeof *u);
	char full[LN_URL_MAX + 8];
	int r;
	if (!u) {
		failed(answer, LN_ENOMEM, NULL);
		return;
	}
	if (!strstr(address, "://"))
		ln_snprintf(full, sizeof full, "smb://%s", address);
	else
		ln_strlcpy(full, address, sizeof full);
	r = ln_url_parse(full, u);
#ifndef LISA_SHARE_TEST
	if (r == LN_OK && !strcmp(u->scheme, "mem"))
		r = LN_EINVAL;                          /* Lagoon's stand-in server, for the tests only */
#endif
	if (r < 0 || !ln_vfs_find(u->scheme)) {
		ln_free(u);
		say_text(LF_SAY_FAILED, answer, LN_EINVAL, "That is not an address Lagoon knows: try smb://server, "
		         "afp://server or nfs://server/export.");
		return;
	}
	unmount();
	rows_clear();
	if (u->user[0]) {
		ln_strlcpy(S.cr.user, u->user, sizeof S.cr.user);
		ln_strlcpy(S.cr.domain, u->domain, sizeof S.cr.domain);
		ln_strlcpy(S.cr.password, u->password, sizeof S.cr.password);
	}
	u->user[0] = u->password[0] = u->domain[0] = 0;
	S.server = *u;
	ln_strlcpy(S.server_name, display && display[0] ? display : u->host, sizeof S.server_name);
	ln_strlcpy(S.want, full, sizeof S.want);
	if (u->share[0])
		r = mount_share(answer, u->share, u->path);
	else {
		char st[80];
		ln_snprintf(st, sizeof st, "Connecting to %s...", S.server_name);
		busy(st);
		r = list_shares(answer);
	}
	ln_wipe(u, sizeof *u);
	ln_free(u);
	if (r == LN_EAUTH || (r == LN_EACCES && !S.cr.user[0])) {
		ask_login(answer);
		return;
	}
	if (r < 0) {
		int e = r;
		forget_server();
		rows_clear();
		S.level = LF_LEVEL_SERVERS;
		failed(answer, e, NULL);
	}
}

/* CONNECT's data: address, name, password */
static void connect_ask(u16 answer, const u8 *d, u32 n)
{
	char f[3][256];
	u32 at = 0, i;
	char display[64];
	for (i = 0; i < 3; i++) {
		u32 l = at < n ? d[at] : 0;
		if (at + 1 + l > n)
			l = at + 1 <= n ? n - at - 1 : 0;
		lt_name_from_lisa(d + at + 1, l, f[i], sizeof f[i]);
		at += 1 + l;
	}
	ln_wipe(&S.cr, sizeof S.cr);
	ln_strlcpy(S.cr.user, f[1], sizeof S.cr.user);
	ln_strlcpy(S.cr.password, f[2], sizeof S.cr.password);
	{
		char *bs = strchr(S.cr.user, '\\');     /* DOMAIN\name */
		if (bs) {
			*bs = 0;
			ln_strlcpy(S.cr.domain, S.cr.user, sizeof S.cr.domain);
			memmove(S.cr.user, bs + 1, strlen(bs + 1) + 1);
		}
	}
	ln_wipe(f[2], sizeof f[2]);
	if (f[0][0]) {
		go_to(answer, f[0], NULL);
		return;
	}
	ln_strlcpy(display, S.server_name, sizeof display);
	if (!S.want[0]) {
		say_text(LF_SAY_FAILED, answer, LN_EINVAL, "Give the server's address.");
		return;
	}
	{
		char want[LN_URL_MAX];
		ln_strlcpy(want, S.want, sizeof want);
		go_to(answer, want, display);
	}
}

static void open_ask(u16 answer, s32 row)
{
	Row *r;
	int e;
	if (row < 0 || (u32)row >= S.nrows) {
		say_text(LF_SAY_FAILED, answer, LN_EINVAL, "Select something to open first.");
		return;
	}
	r = &S.rows[row];
	switch (r->kind) {
	case LF_ROW_SERVER: {
		char url[300], name[64];
		ln_strlcpy(url, r->url ? r->url : "", sizeof url);
		ln_strlcpy(name, r->name, sizeof name);
		ln_wipe(&S.cr, sizeof S.cr);
		go_to(answer, url, name);
		return;
	}
	case LF_ROW_SHARE: {
		char share[128];
		ln_strlcpy(share, r->name, sizeof share);
		e = mount_share(answer, share, "");
		if (e == LN_EAUTH || (e == LN_EACCES && !S.cr.user[0])) {
			if (S.server.port)
				ln_snprintf(S.want, sizeof S.want, "%s://%s:%u/%s", S.server.scheme, S.server.host,
				            S.server.port, share);
			else
				ln_snprintf(S.want, sizeof S.want, "%s://%s/%s", S.server.scheme, S.server.host, share);
			ask_login(answer);
		} else if (e < 0) {
			list_shares(0);                     /* the shares again, as they were */
			failed(answer, e, NULL);
		}
		return;
	}
	case LF_ROW_FOLDER: {
		char p[512];
		ln_path_join(p, sizeof p, S.path, r->name);
		ln_strlcpy(S.path, p, sizeof S.path);
		e = list_folder(answer);
		if (e < 0) {
			ln_path_parent(p, sizeof p, S.path);
			ln_strlcpy(S.path, p, sizeof S.path);
			failed(answer, e, NULL);
		}
		return;
	}
	}
	say_text(LF_SAY_FAILED, answer, LN_EINVAL, r->kind == LF_ROW_FILE ?
	         "To have a file on the Lisa, choose Copy to the Lisa." : "There is nothing to open there.");
}

static void back_ask(u16 answer)
{
	int e = LN_OK;
	if (S.level == LF_LEVEL_FOLDER && S.path[0]) {
		char p[512];
		ln_path_parent(p, sizeof p, S.path);
		ln_strlcpy(S.path, p, sizeof S.path);
		e = list_folder(answer);
	} else if (S.level == LF_LEVEL_FOLDER) {
		char was[128], st[60];
		ln_strlcpy(was, S.share, sizeof was);
		unmount();
		e = list_shares(answer);
		if (e < 0 && was[0] && e != LN_ECONNRESET && e != LN_ETIMEDOUT && e != LN_EBREAK) {
			/* 15 December 2026: a server that will not list its shares (Samba answers ACCESS_DENIED on
			   srvsvc to some users) still has the one just left: show it, so Open goes back in */
			rows_clear();
			row_add(LF_ROW_SHARE, was);
			row_add(LF_ROW_NOTE, "The server would not list its other shares.");
			S.level = LF_LEVEL_SHARES;
			ln_snprintf(st, sizeof st, "1 share");
			say_view(answer, st);
			return;
		}
		if (e < 0) {                            /* NFS without a list, or the connection gone */
			forget_server();
			show_servers(answer);
			return;
		}
	} else if (S.level == LF_LEVEL_SHARES) {
		forget_server();
		show_servers(answer);
		return;
	} else {
		show_servers(answer);
		return;
	}
	if (e < 0)
		failed(answer, e, NULL);
}

/* ---- copying ---- */
typedef struct Queue { u8 *p; u32 head, tail, cap; } Queue;

static void q_put(void *ud, const u8 *p, u32 n)
{
	Queue *q = ud;
	if (q->head && q->tail + n > q->cap) {
		memmove(q->p, q->p + q->head, q->tail - q->head);
		q->tail -= q->head;
		q->head = 0;
	}
	if (q->tail + n > q->cap) {
		u32 cap = (q->tail + n) * 2;
		u8 *b = ln_realloc(q->p, q->cap, cap);
		if (!b)
			return;                         /* the copy fails for want of room: see q_room */
		q->p = b;
		q->cap = cap;
	}
	memcpy(q->p + q->tail, p, n);
	q->tail += n;
}

/* GET: the share's file to the Lisa, a WRITE at a time */
static void get_ask(u16 answer, s32 row, int mode)
{
	LnFile *f = NULL;
	Queue q = { 0, 0, 0, 0 };
	LtToLisa *t = NULL;
	u8 *buf = NULL;
	u64 off = 0;
	u32 sent = 0;
	int r, eof = 0, tries = 0;
	char p[512], m[120];
	if (row < 0 || (u32)row >= S.nrows || S.rows[row].kind != LF_ROW_FILE || !S.fs) {
		say_text(LF_SAY_FAILED, answer, LN_EINVAL, "Select a file to copy first.");
		return;
	}
	ln_path_join(p, sizeof p, S.path, S.rows[row].name);
	do
		r = S.ops->open(S.fs, p, LN_O_READ, &f);
	while (r < 0 && tries++ == 0 && retry(r));
	buf = ln_alloc(LF_PIECE);
	if (mode == LF_MODE_TEXT) {
		t = ln_alloc(sizeof *t);
		if (t)
			lt_to_lisa_begin(t);
	}
	if (r == LN_OK && (!buf || (mode == LF_MODE_TEXT && !t)))
		r = LN_ENOMEM;
	while (r == LN_OK) {
		/* fill the queue to a piece, or to the file's end */
		while (!eof && q.tail - q.head < LF_PIECE) {
			long n = S.ops->read(f, off, buf, LF_PIECE);
			if (n < 0) {
				r = (int)n;
				break;
			}
			if (n == 0) {
				eof = 1;
				if (t)
					lt_to_lisa_end(t, q_put, &q);
				break;
			}
			off += (u64)n;
			if (t)
				lt_to_lisa_feed(t, buf, (u32)n, q_put, &q);
			else
				q_put(&q, buf, (u32)n);
		}
		if (r < 0)
			break;
		if (q.tail == q.head) {
			/* all of it has gone */
			char sz[20];
			size_text(sent, sz, sizeof sz);
			if (t && t->dropped)
				ln_snprintf(m, sizeof m, "Copied %s as text; %u characters the Lisa lacks are question marks.",
				            sz, (unsigned)t->dropped);
			else
				ln_snprintf(m, sizeof m, "Copied %s%s.", sz, t ? " as text" : "");
			say_text(LF_SAY_DONE, answer, (s32)sent, m);
			goto out;
		}
		{
			u32 k = q.tail - q.head;
			u16 seq, kind;
			s32 arg;
			u32 len;
			static u8 ask[LISACARD_FILES_DATA];
			if (k > LF_PIECE)
				k = LF_PIECE;
			say(LF_SAY_WRITE, answer, (s32)sent, q.p + q.head, k);
			q.head += k;
			sent += k;
			kind = next_ask(&seq, &arg, ask, &len);
			if (kind == 0) {
				r = LN_EBREAK;
				break;
			}
			answer = seq;
			if (kind != LF_ASK_WROTE || arg < 0) {
				say_text(LF_SAY_FAILED, answer, LN_EBREAK, arg < 0 && kind == LF_ASK_WROTE ?
				         "The copy was stopped." : "The copy was stopped by another command.");
				goto out;
			}
		}
	}
	ln_snprintf(m, sizeof m, "The file could not be copied:");
	failed(answer, r, m);
out:
	if (f)
		S.ops->close(f);
	ln_free(buf);
	ln_free(t);
	ln_free(q.p);
}

/* PUT: a Lisa file into the open folder, a DATA at a time */
typedef struct PutOut { LnFile *f; u64 off; int err; u8 buf[8192]; u32 n; } PutOut;

static void put_flush(PutOut *o)
{
	u32 at = 0;
	while (o->err == LN_OK && at < o->n) {
		long w = S.ops->write(o->f, o->off, o->buf + at, (long)(o->n - at));
		if (w <= 0) {
			o->err = w < 0 ? (int)w : LN_EIO;
			break;
		}
		at += (u32)w;
		o->off += (u64)w;
	}
	o->n = 0;
}

static void put_sink(void *ud, const u8 *p, u32 n)
{
	PutOut *o = ud;
	while (n && o->err == LN_OK) {
		u32 k = (u32)sizeof o->buf - o->n;
		if (k > n)
			k = n;
		memcpy(o->buf + o->n, p, k);
		o->n += k;
		p += k;
		n -= k;
		if (o->n == sizeof o->buf)
			put_flush(o);
	}
}

static void put_ask(u16 answer, s32 size, const u8 *d, u32 n)
{
	int mode = n ? d[0] : LF_MODE_ASIS;
	char name[256], p[512], m[120];
	PutOut *o;
	LtFromLisa t;
	u32 got = 0, l = n > 1 ? d[1] : 0;
	int r;
	static u8 ask[LISACARD_FILES_DATA];
	(void)size;
	if (!S.fs || S.level != LF_LEVEL_FOLDER) {
		say_text(LF_SAY_FAILED, answer, LN_EINVAL, "Open a folder on a server first.");
		return;
	}
	if (2 + l > n)
		l = n > 2 ? n - 2 : 0;
	lt_name_from_lisa(d + 2, l, name, sizeof name);
	if (!name[0] || strchr(name, '/')) {
		say_text(LF_SAY_FAILED, answer, LN_EINVAL, "Give the file a name without a slash.");
		return;
	}
	ln_path_join(p, sizeof p, S.path, name);
	o = ln_alloc(sizeof *o);
	if (!o) {
		failed(answer, LN_ENOMEM, NULL);
		return;
	}
	r = S.ops->open(S.fs, p, LN_O_WRITE | LN_O_CREATE | LN_O_EXCL, &o->f);
	if (r == LN_ECONNRESET && retry(r))
		r = S.ops->open(S.fs, p, LN_O_WRITE | LN_O_CREATE | LN_O_EXCL, &o->f);
	if (r < 0) {
		ln_free(o);
		failed(answer, r, r == LN_EEXIST ? "Nothing was copied." : "The file could not be made:");
		return;
	}
	lt_from_lisa_begin(&t);
	for (;;) {
		u16 seq, kind;
		s32 arg;
		u32 len;
		say(LF_SAY_READ, answer, (s32)got, (const u8 *)"\x10\x00", 2);     /* LF_PIECE, big-endian */
		kind = next_ask(&seq, &arg, ask, &len);
		answer = seq;
		if (kind == 0 || kind != LF_ASK_DATA || arg < 0 || (u32)arg != got) {
			o->err = LN_EBREAK;
			break;
		}
		if (!len)
			break;
		got += len;
		if (mode == LF_MODE_TEXT)
			lt_from_lisa_feed(&t, ask, len, put_sink, o);
		else
			put_sink(o, ask, len);
		if (o->err)
			break;
	}
	put_flush(o);
	r = o->err;
	if (S.ops->close(o->f) < 0 && r == LN_OK)
		r = LN_EIO;
	ln_free(o);
	if (r < 0) {
		S.ops->remove(S.fs, p);                 /* no half file left behind */
		list_folder(0);
		if (r == LN_EBREAK)
			say_text(LF_SAY_FAILED, answer, r, "The copy was stopped; nothing was left on the server.");
		else
			failed(answer, r, "The file could not be written:");
		return;
	}
	list_folder(0);                             /* the folder with the new file, for the tool to ask again */
	{
		char sz[20];
		size_text(got, sz, sizeof sz);
		ln_snprintf(m, sizeof m, "Copied %s to %s%s.", sz, name, mode == LF_MODE_TEXT ? " as text" : "");
	}
	say_text(LF_SAY_DONE, answer, (s32)got, m);
}

/* ---- the service ---- */
static void handle(u16 kind, u16 seq, s32 arg, u8 *data, u32 len)
{
	switch (kind) {
	case LISACARD_FILES_GONE:
		/* 28 December 2026: the program that had the service has gone (lisacard.h): its server is forgotten and
		   the next program starts at the servers */
		con_break_clear();
		forget_server();
		S.level = LF_LEVEL_SERVERS;
		say(LF_SAY_DONE, seq, 0, NULL, 0);
		break;
	case LF_ASK_HELLO:
		if (S.level == LF_LEVEL_SERVERS)
			show_servers(seq);
		else {
			char st[60];
			count_status(st, sizeof st);
			say_view(seq, st);
		}
		break;
	case LF_ASK_ROWS:
		say_rows(seq, arg, len ? data[0] : LF_ROWS_MAX);
		break;
	case LF_ASK_OPEN:
		open_ask(seq, arg);
		break;
	case LF_ASK_BACK:
		back_ask(seq);
		break;
	case LF_ASK_CONNECT:
		connect_ask(seq, data, len);
		ln_wipe(data, len);
		break;
	case LF_ASK_FIND:
		forget_server();
		S.level = LF_LEVEL_SERVERS;
		look_for_servers();
		show_servers(seq);
		break;
	case LF_ASK_GET:
		get_ask(seq, arg, len ? data[0] : LF_MODE_ASIS);
		break;
	case LF_ASK_PUT:
		put_ask(seq, arg, data, len);
		break;
	case LF_ASK_CLOSE:
		forget_server();
		show_servers(seq);
		break;
	default:
		say_text(LF_SAY_FAILED, seq, LN_ENOTSUP, "The network card does not know that command.");
	}
}

int files_main(void)
{
	static u8 data[LISACARD_FILES_DATA];
	/* ask_seen starts at 0: the tool's first ask (seq 1) may already be in the block that started the card */
	memset(&S, 0, sizeof S);
	for (;;) {
		u16 seq;
		s32 arg;
		u32 len;
		u16 kind = next_ask(&seq, &arg, data, &len);
		if (kind == 0)
			break;
		handle(kind, seq, arg, data, len);
	}
	forget_server();
	rows_clear();
	ln_free(S.rows);
	return 0;
}
