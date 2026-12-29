/*
 * Lagoon - tests of the Lisa's file service (src/lisa/lisa_share.c, 15 December 2026).
 *
 * The service runs here as it does on the Lisa's network card, against Lagoon's in-memory server
 * (mem://), with the card's few calls stood in for: card_turn() is where the Lisa's tool would
 * take its turn, so this test's tool lives there. It reads each new say, answers WRITE and READ
 * as the tool does (the Lisa file is a buffer here), and hands every other say to the script,
 * which sends the next ask. What is checked is what the Lisa's window would show and what would
 * land in its files and on the server.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define LISA_SHARE_TEST
#include <stdio.h>
#include <stdlib.h>
#include "testutil.h"
#include "../src/lisa/lisa_text.c"
#include "../src/lisa/lisa_share.c"

/* ---- the card's calls ---- */
static union { struct lisacard_block b; u8 all[LISACARD_FILES_BYTES]; } blk;
int card_ending;
static int broke;
struct lisacard_files *card_files(void) { return (struct lisacard_files *)(blk.all + LISACARD_BYTES); }
int con_break(void) { return broke; }
void con_break_clear(void) { broke = 0; }
int card_link(void) { return 1; }

/* ---- the tool ---- */
static struct lisacard_files *X;
static u16 said;                        /* the last say seen */
static u16 asked;                       /* the last ask sent */
static struct {
	u16 kind, answer;
	s32 arg;
	u8  data[LISACARD_FILES_DATA];
	u32 len;
} last;                                 /* the last say for the script: the answer to its ask */
static int got_answer;
static int busy_seen;
static u8 lisa_file[1 << 16];          /* the Lisa file a GET writes, or a PUT reads */
static u32 lisa_len;
static int stop_after;                  /* the tool gives up after this many pieces (0: never) */
static int pieces;

static void ask(u16 kind, s32 arg, const void *data, u32 len)
{
	X->ask = 0;
	ln_put_be16((u8 *)&X->ask, kind);
	ln_put_be32((u8 *)&X->ask_arg, (u32)arg);
	ln_put_be16((u8 *)&X->ask_len, (u16)len);
	if (len)
		memcpy(X->ask_data, data, len);
	asked++;
	ln_put_be16((u8 *)&X->ask_seq, asked);
}

void card_turn(void)
{
	u16 seq = ln_be16((u8 *)&X->say_seq), kind, answer;
	s32 arg;
	u32 len;
	if (seq == said)
		return;
	said = seq;
	kind = ln_be16((u8 *)&X->say);
	answer = ln_be16((u8 *)&X->say_answer);
	arg = (s32)ln_be32((u8 *)&X->say_arg);
	len = ln_be16((u8 *)&X->say_len);
	if (kind == LF_SAY_BUSY) {
		busy_seen++;
		return;
	}
	CHECK_INT(answer, asked);                          /* each say answers the ask before it */
	if (kind == LF_SAY_WRITE) {                         /* the tool writes the piece into the Lisa file */
		CHECK_INT(arg, lisa_len);
		if (lisa_len + len <= sizeof lisa_file) {
			memcpy(lisa_file + lisa_len, X->say_data, len);
			lisa_len += len;
		}
		pieces++;
		ask(LF_ASK_WROTE, stop_after && pieces >= stop_after ? -1 : 0, NULL, 0);
		return;
	}
	if (kind == LF_SAY_READ) {                          /* the tool sends the next piece of the Lisa file */
		u32 max = ln_be16(X->say_data), k = lisa_len - (u32)arg;
		pieces++;
		if (stop_after && pieces >= stop_after) {
			ask(LF_ASK_DATA, -1, NULL, 0);
			return;
		}
		if (k > max)
			k = max;
		if (k > 1000)
			k = 1000;                                   /* smaller than the card allows: pieces of any size */
		ask(LF_ASK_DATA, arg, lisa_file + arg, k);
		return;
	}
	last.kind = kind;
	last.answer = answer;
	last.arg = arg;
	last.len = len;
	memcpy(last.data, X->say_data, len);
	got_answer = 1;
	card_ending = 1;                                    /* back to the script: files_main returns */
}

/* send one ask and run the service until its answer */
static u16 run(u16 kind, s32 arg, const void *data, u32 len)
{
	got_answer = 0;
	card_ending = 0;
	ask(kind, arg, data, len);
	S.ask_seen = (u16)(asked - 1);
	return 0;
}

static const char *str_at(const u8 *d, u32 *at, char *out);

/* the service is one loop; the test steps it by asks through a copy of its dispatch */
static void step(u16 kind, s32 arg, const void *data, u32 len)
{
	u16 seq;
	s32 a;
	u32 l;
	static u8 d[LISACARD_FILES_DATA];
	run(kind, arg, data, len);
	kind = next_ask(&seq, &a, d, &l);
	handle(kind, seq, a, d, l);
	while (!got_answer && !card_ending)
		card_turn();
	card_ending = 0;
	if (getenv("T_DEBUG")) {
		char m[300];
		u32 at = last.kind == LF_SAY_VIEW ? 2 : 0;
		fprintf(stderr, "ask %u -> say %u arg %d %s\n", kind, last.kind, (int)last.arg,
		        last.kind == LF_SAY_ROWS ? "" : str_at(last.data, &at, m));
	}
}

/* a Lisa string at d[*at] as C text */
static const char *str_at(const u8 *d, u32 *at, char *out)
{
	u32 n = d[*at];
	lt_name_from_lisa(d + *at + 1, n, out, 300);
	*at += 1 + n;
	return out;
}

static char rows_text[4096];
/* the rows from first as "kind:name|info;" */
static void get_rows(s32 first, int count)
{
	u8 c = (u8)count;
	u32 at = 1, i;
	char a[300], b[300];
	step(LF_ASK_ROWS, first, &c, 1);
	CHECK_INT(last.kind, LF_SAY_ROWS);
	rows_text[0] = 0;
	for (i = 0; i < last.data[0]; i++) {
		char line[700];
		u8 kind = last.data[at++];
		str_at(last.data, &at, a);
		str_at(last.data, &at, b);
		snprintf(line, sizeof line, "%u:%s|%s;", kind, a, b);
		strcat(rows_text, line);
	}
}

static char view_status[300];                         /* the line under the title, from the last view */

static void view(int *level, char *title)
{
	u32 at = 2;
	CHECK_INT(last.kind, LF_SAY_VIEW);
	*level = last.data[0];
	str_at(last.data, &at, title);
	str_at(last.data, &at, view_status);
}

static void put_file(const char *path, const char *text)
{
	const LnOps *ops;
	LnFs *fs;
	LnFile *f;
	CHECK_INT(ln_vfs_mount_url("mem://nas/docs", NULL, &ops, &fs), LN_OK);
	CHECK_INT(ops->open(fs, path, LN_O_WRITE | LN_O_CREATE | LN_O_TRUNC, &f), LN_OK);
	CHECK_INT(ops->write(f, 0, text, (long)strlen(text)), (long)strlen(text));
	ops->close(f);
	ops->unmount(fs);
}

static int read_file(const char *path, char *out, long max)
{
	const LnOps *ops;
	LnFs *fs;
	LnFile *f;
	long n = -1;
	if (ln_vfs_mount_url("mem://nas/docs", NULL, &ops, &fs) != LN_OK)
		return -1;
	if (ops->open(fs, path, LN_O_READ, &f) == LN_OK) {
		n = ops->read(f, 0, out, max - 1);
		ops->close(f);
	}
	out[n > 0 ? n : 0] = 0;
	ops->unmount(fs);
	return (int)n;
}

static u32 lstr(u8 *d, u32 at, const char *s)
{
	d[at] = (u8)strlen(s);
	memcpy(d + at + 1, s, strlen(s));
	return at + 1 + (u32)strlen(s);
}

int main(void)
{
	const LnOps *ops;
	LnFs *keep;
	char title[300], buf[4096];
	int level;
	u8 d[600];
	u32 n;

	X = card_files();
	ln_put_be32((u8 *)&X->magic, LISACARD_FILES_MAGIC);
	/* a server with one share kept alive for the whole test, and files in it */
	CHECK_INT(ln_vfs_mount_url("mem://nas/docs", NULL, &ops, &keep), LN_OK);
	put_file("readme.txt", "Hello, Lisa.\n    Indented line\nCaf\xc3\xa9\n");
	CHECK_INT(ops->mkdir(keep, "Letters"), LN_OK);
	put_file("Letters/one.txt", "one\n");
	put_file("binary.bin", "\x01\x02\x03");

	/* the start: no servers answer here, so two notes and no rows to open */
	step(LF_ASK_HELLO, 20, NULL, 0);
	view(&level, title);
	CHECK_INT(level, LF_LEVEL_SERVERS);
	CHECK_STR(title, "Servers on the network");
	CHECK_STR(view_status, "");                     /* the two notes are not "2 servers" (15 Dec 2026) */
	get_rows(0, 20);
	CHECK_STR(rows_text, "5:No servers answered.|;5:Choose Connect to a Server to give an address.|;");
	step(LF_ASK_OPEN, 0, NULL, 0);
	CHECK_INT(last.kind, LF_SAY_FAILED);

	/* Connect to a Server: an address without a share lists the shares */
	n = lstr(d, 0, "mem://nas");
	n = lstr(d, n, "");
	n = lstr(d, n, "");
	step(LF_ASK_CONNECT, 0, d, n);
	view(&level, title);
	CHECK_INT(level, LF_LEVEL_SHARES);
	CHECK_STR(title, "nas (mem)");
	get_rows(0, 20);
	CHECK(strstr(rows_text, "2:docs|in-memory volume;") != NULL);

	/* open the share: folders first, then files, by name; dot files not shown */
	step(LF_ASK_OPEN, 0, NULL, 0);
	view(&level, title);
	CHECK_INT(level, LF_LEVEL_FOLDER);
	CHECK_STR(title, "nas: docs");
	CHECK_INT(last.arg, 3);
	get_rows(0, 20);
	CHECK(!strncmp(rows_text, "3:Letters|Folder;4:binary.bin|3 bytes  ", 38));
	CHECK(strstr(rows_text, ";4:readme.txt|37 bytes  ") != NULL);
	get_rows(2, 1);                                     /* the window asks for what it shows */
	CHECK(!strncmp(rows_text, "4:readme.txt|", 13));
	get_rows(9, 5);
	CHECK_STR(rows_text, "");

	/* into a folder and back */
	step(LF_ASK_OPEN, 0, NULL, 0);
	view(&level, title);
	CHECK_STR(title, "nas: docs/Letters");
	step(LF_ASK_BACK, 0, NULL, 0);
	view(&level, title);
	CHECK_STR(title, "nas: docs");

	/* Copy to the Lisa as text: a Workshop .TEXT file */
	lisa_len = 0;
	pieces = 0;
	d[0] = LF_MODE_TEXT;
	step(LF_ASK_GET, 2, d, 1);
	CHECK_INT(last.kind, LF_SAY_DONE);
	CHECK_INT(lisa_len, 2048);
	CHECK_INT(last.arg, 2048);
	CHECK(!memcmp(lisa_file + 1024, "Hello, Lisa.\r\x10\x24Indented line\rCaf\x8e\r", 32));
	/* and as it is */
	lisa_len = 0;
	d[0] = LF_MODE_ASIS;
	step(LF_ASK_GET, 1, d, 1);
	CHECK_INT(last.kind, LF_SAY_DONE);
	CHECK_INT(lisa_len, 3);
	CHECK(!memcmp(lisa_file, "\x01\x02\x03", 3));
	/* a folder is not a file to copy */
	step(LF_ASK_GET, 0, d, 1);
	CHECK_INT(last.kind, LF_SAY_FAILED);

	/* a larger file in pieces, and the Lisa giving up part of the way */
	{
		static char big[20000];
		u32 i;
		for (i = 0; i < sizeof big - 1; i++)
			big[i] = (char)('a' + i % 26);
		put_file("big.dat", big);
		step(LF_ASK_HELLO, 20, NULL, 0);            /* the listing is as the card last made it */
		step(LF_ASK_BACK, 0, NULL, 0);
		step(LF_ASK_OPEN, 0, NULL, 0);              /* the share again: big.dat is row 1 now */
		get_rows(1, 1);
		CHECK(!strncmp(rows_text, "4:big.dat|20 KB", 15));
		lisa_len = 0;
		pieces = 0;
		d[0] = LF_MODE_ASIS;
		step(LF_ASK_GET, 1, d, 1);
		CHECK_INT(last.kind, LF_SAY_DONE);
		CHECK_INT(lisa_len, sizeof big - 1);
		CHECK_INT(pieces, 5);
		CHECK(!memcmp(lisa_file, big, sizeof big - 1));
		lisa_len = 0;
		pieces = 0;
		stop_after = 2;
		step(LF_ASK_GET, 1, d, 1);
		CHECK_INT(last.kind, LF_SAY_FAILED);
		CHECK_INT(lisa_len, 8192);
		stop_after = 0;
	}

	/* Copy from the Lisa as text: a .TEXT file becomes a host text file in the open folder */
	{
		/* the Lisa file: a header page and a page of two lines */
		memset(lisa_file, 0, 2048);
		memcpy(lisa_file + 1024, "line one\r\x10\x22two\r", 15);
		lisa_len = 2048;
		pieces = 0;
		d[0] = LF_MODE_TEXT;
		n = lstr(d, 1, "notes.txt");
		step(LF_ASK_PUT, 2048, d, n);
		CHECK_INT(last.kind, LF_SAY_DONE);
		CHECK_INT(last.arg, 2048);
		CHECK_INT(read_file("notes.txt", buf, sizeof buf), 15);
		CHECK_STR(buf, "line one\n  two\n");
		/* not over a file already there */
		step(LF_ASK_PUT, 2048, d, n);
		CHECK_INT(last.kind, LF_SAY_FAILED);
		CHECK_INT(last.arg, LN_EEXIST);
		/* given up part of the way: nothing is left behind */
		memset(lisa_file, 'x', 5000);
		lisa_len = 5000;
		pieces = 0;
		stop_after = 3;
		d[0] = LF_MODE_ASIS;
		n = lstr(d, 1, "part.bin");
		step(LF_ASK_PUT, 5000, d, n);
		CHECK_INT(last.kind, LF_SAY_FAILED);
		CHECK_INT(read_file("part.bin", buf, sizeof buf), -1);
		stop_after = 0;
		/* as it is, in pieces */
		pieces = 0;
		n = lstr(d, 1, "whole.bin");
		step(LF_ASK_PUT, 5000, d, n);
		CHECK_INT(last.kind, LF_SAY_DONE);
		CHECK_INT(pieces, 6);
		CHECK_INT(read_file("whole.bin", buf, sizeof buf), 4095);   /* read_file's buffer, not the file */
	}

	/* a share with a password: the card asks for a name, and the second try opens it */
	{
		LnCreds cr;
		LnFs *lk;
		memset(&cr, 0, sizeof cr);
		strcpy(cr.user, "lisa");
		strcpy(cr.password, "sesame");
		CHECK_INT(ln_vfs_mount_url("mem://nas/locked?pass=sesame", &cr, &ops, &lk), LN_OK);
		n = lstr(d, 0, "mem://nas/locked?pass=sesame");
		n = lstr(d, n, "");
		n = lstr(d, n, "");
		step(LF_ASK_CONNECT, 0, d, n);
		CHECK_INT(last.kind, LF_SAY_LOGIN);
		n = lstr(d, 0, "");
		n = lstr(d, n, "lisa");
		n = lstr(d, n, "wrong");
		step(LF_ASK_CONNECT, 0, d, n);
		CHECK_INT(last.kind, LF_SAY_LOGIN);
		n = lstr(d, 0, "");
		n = lstr(d, n, "lisa");
		n = lstr(d, n, "sesame");
		step(LF_ASK_CONNECT, 0, d, n);
		view(&level, title);
		CHECK_INT(level, LF_LEVEL_FOLDER);
		CHECK_STR(title, "nas: locked");
		ops->unmount(lk);
	}

	/* an address Lagoon does not know */
	n = lstr(d, 0, "gopher://nas");
	n = lstr(d, n, "");
	n = lstr(d, n, "");
	step(LF_ASK_CONNECT, 0, d, n);
	CHECK_INT(last.kind, LF_SAY_FAILED);

	/* 28 December 2026: the program that had the service has gone (LISACARD_FILES_GONE, carried by Riptide's
	   LisaTCP provider): connected again first, then forgotten, answered with DONE */
	n = lstr(d, 0, "mem://nas/docs");
	n = lstr(d, n, "");
	n = lstr(d, n, "");
	step(LF_ASK_CONNECT, 0, d, n);
	view(&level, title);
	CHECK_INT(level, LF_LEVEL_FOLDER);
	step(LISACARD_FILES_GONE, 0, NULL, 0);
	CHECK_INT(last.kind, LF_SAY_DONE);
	CHECK_INT(S.level, LF_LEVEL_SERVERS);
	CHECK(S.fs == NULL);
	CHECK(S.server_name[0] == 0);

	/* Disconnect: back to the servers */
	step(LF_ASK_CLOSE, 0, NULL, 0);
	view(&level, title);
	CHECK_INT(level, LF_LEVEL_SERVERS);
	CHECK(S.fs == NULL);
	forget_server();
	rows_clear();
	ln_free(S.rows);
	ops->unmount(keep);
	T_DONE("t_lisa_share");
}
