/*
 * Lagoon - tests of the Lisa's text files and characters (src/lisa/lisa_text.c, 15 December 2026):
 * a host text file to the Lisa Workshop's .TEXT form and back, fed whole and in pieces.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include "testutil.h"
#include "../src/lisa/lisa_text.c"

typedef struct Buf { u8 *p; u32 n, cap; } Buf;

static void sink(void *ud, const u8 *p, u32 n)
{
	Buf *b = ud;
	if (b->n + n > b->cap) {
		b->cap = (b->n + n) * 2 + 64;
		b->p = realloc(b->p, b->cap);
	}
	memcpy(b->p + b->n, p, n);
	b->n += n;
}

/* the whole text at once (step 0) or in pieces of step bytes */
static Buf to_lisa(const char *text, u32 len, u32 step, LtToLisa *t)
{
	Buf b = { 0, 0, 0 };
	u32 at = 0;
	lt_to_lisa_begin(t);
	if (!step)
		step = len ? len : 1;
	while (at < len) {
		u32 k = len - at < step ? len - at : step;
		lt_to_lisa_feed(t, (const u8 *)text + at, k, sink, &b);
		at += k;
	}
	lt_to_lisa_end(t, sink, &b);
	return b;
}

static Buf from_lisa(const u8 *p, u32 n, u32 step)
{
	Buf b = { 0, 0, 0 };
	LtFromLisa t;
	u32 at = 0;
	lt_from_lisa_begin(&t);
	if (!step)
		step = n;
	while (at < n) {
		u32 k = n - at < step ? n - at : step;
		CHECK_INT(lt_from_lisa_feed(&t, p + at, k, sink, &b), LN_OK);
		at += k;
	}
	sink(&b, (const u8 *)"", 1);          /* a NUL to compare by */
	b.n--;
	return b;
}

static int all_zero(const u8 *p, u32 n)
{
	while (n--)
		if (*p++)
			return 0;
	return 1;
}

int main(void)
{
	LtToLisa t;
	Buf b, c;
	u32 i;

	/* an empty file: the header and one empty page, as the Workshop's editor makes a new file */
	b = to_lisa("", 0, 0, &t);
	CHECK_INT(b.n, 2048);
	CHECK(all_zero(b.p, b.n));
	free(b.p);

	/* one line */
	b = to_lisa("hello\n", 6, 0, &t);
	CHECK_INT(b.n, 2048);
	CHECK(all_zero(b.p, 1024));
	CHECK(!memcmp(b.p + 1024, "hello\r", 6));
	CHECK(all_zero(b.p + 1030, 1024 - 6));
	CHECK_INT(t.lines, 1);
	free(b.p);

	/* a last line without its line end still ends */
	b = to_lisa("end", 3, 0, &t);
	CHECK(!memcmp(b.p + 1024, "end\r", 4));
	free(b.p);

	/* leading spaces: one is kept, two and more are packed as DLE and 32 plus the count */
	b = to_lisa(" one\n    four\n", 14, 0, &t);
	CHECK(!memcmp(b.p + 1024, " one\r\x10\x24" "four\r", 12));
	free(b.p);

	/* line ends: LF, CR LF and CR; a tab stays a tab; other controls go */
	b = to_lisa("a\r\nb\rc\nd\te\x01" "f\n", 14, 0, &t);
	CHECK(!memcmp(b.p + 1024, "a\rb\rc\rd\tef\r", 11));
	CHECK_INT(t.lines, 4);
	free(b.p);

	/* characters: UTF-8 e-acute and Latin-1's are the Lisa's $8E; one the Lisa lacks is '?' */
	b = to_lisa("caf\xc3\xa9 caf\xe9 \xe4\xb8\xad\n", 15, 0, &t);
	CHECK(!memcmp(b.p + 1024, "caf\x8e caf\x8e ?\r", 12));
	CHECK_INT(t.dropped, 1);
	free(b.p);

	/* the same text fed a byte at a time, and three at a time, gives the same file */
	{
		static const char s[] = "  Pr\xc3\xbc" "fung \xe2\x80\x94 ok\r\n\tline two \xe2\x88\x9e\n";
		Buf w = to_lisa(s, sizeof s - 1, 0, &t);
		for (i = 1; i <= 3; i += 2) {
			b = to_lisa(s, sizeof s - 1, i, &t);
			CHECK_INT(b.n, w.n);
			CHECK(b.n == w.n && !memcmp(b.p, w.p, w.n));
			free(b.p);
		}
		/* and back: the same text with LF line ends */
		c = from_lisa(w.p, w.n, 0);
		CHECK_STR((char *)c.p, "  Pr\xc3\xbc" "fung \xe2\x80\x94 ok\n\tline two \xe2\x88\x9e\n");
		free(c.p);
		c = from_lisa(w.p, w.n, 7);
		CHECK_STR((char *)c.p, "  Pr\xc3\xbc" "fung \xe2\x80\x94 ok\n\tline two \xe2\x88\x9e\n");
		free(c.p);
		free(w.p);
	}

	/* pages: a line never crosses one, and a page holds at most 1,023 bytes of lines */
	{
		char *s = malloc(300 * 10 + 1);
		for (i = 0; i < 300; i++)
			memcpy(s + i * 10, "123456789\n", 10);
		b = to_lisa(s, 3000, 0, &t);
		CHECK_INT(t.lines, 300);
		CHECK_INT(b.n, 1024 + 3 * 1024);          /* 102 lines a page: 102, 102, 96 */
		CHECK(!memcmp(b.p + 1024 + 1010, "123456789\r\0\0\0", 13));
		CHECK(!memcmp(b.p + 2048, "123456789\r", 10));
		c = from_lisa(b.p, b.n, 100);
		CHECK_INT(c.n, 3000);
		CHECK(c.n == 3000 && !memcmp(c.p, s, 3000));
		free(c.p);
		free(b.p);
		free(s);
	}

	/* a line longer than a .TEXT line holds is broken in two */
	{
		char *s = malloc(1500);
		memset(s, 'x', 1500);
		b = to_lisa(s, 1500, 0, &t);
		CHECK_INT(t.lines, 2);
		CHECK_INT(b.n, 1024 + 2048);
		CHECK(b.p[1024 + 1000] == '\r' && b.p[2048 + 500] == '\r');
		free(b.p);
		free(s);
	}

	/* a .TEXT file's header is skipped whatever it holds (the Workshop's editor keeps its state there) */
	{
		u8 f[2048];
		memset(f, 0x55, 1024);
		memset(f + 1024, 0, 1024);
		memcpy(f + 1024, "\x10\x22x\r", 4);
		c = from_lisa(f, sizeof f, 0);
		CHECK_STR((char *)c.p, "  x\n");
		free(c.p);
	}

	/* names */
	{
		u8 n[40];
		char u[80];
		u32 k = lt_name_to_lisa("Caf\xc3\xa9 \xce\xa9 \xe4\xb8\xad.txt", n, sizeof n);
		CHECK_INT(k, 12);
		CHECK(!memcmp(n, "Caf\x8e \xbd ?.txt", 12));
		k = lt_name_to_lisa("abcdef", n, 4);
		CHECK_INT(k, 4);
		lt_name_from_lisa((const u8 *)"Caf\x8e \xbd", 6, u, sizeof u);
		CHECK_STR(u, "Caf\xc3\xa9 \xce\xa9");
		CHECK_INT(lt_lisa_byte(0x2122), 0xAA);     /* the trade mark sign */
		CHECK_INT(lt_unicode(0xA5), 0x2022);       /* the bullet */
	}
	T_DONE("t_lisa_text");
}
