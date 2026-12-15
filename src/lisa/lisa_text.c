/*
 * Lagoon - the Lisa's characters and the Workshop's text files (lisa_text.h has the backstory,
 * 15 December 2026).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "lisa_text.h"

#define DLE 0x10
#define CR  0x0D
#define MAX_INDENT (255 - 32)

/* Mac OS Roman 128..255 */
static const u16 roman[128] = {
	0x00C4, 0x00C5, 0x00C7, 0x00C9, 0x00D1, 0x00D6, 0x00DC, 0x00E1,
	0x00E0, 0x00E2, 0x00E4, 0x00E3, 0x00E5, 0x00E7, 0x00E9, 0x00E8,
	0x00EA, 0x00EB, 0x00ED, 0x00EC, 0x00EE, 0x00EF, 0x00F1, 0x00F3,
	0x00F2, 0x00F4, 0x00F6, 0x00F5, 0x00FA, 0x00F9, 0x00FB, 0x00FC,
	0x2020, 0x00B0, 0x00A2, 0x00A3, 0x00A7, 0x2022, 0x00B6, 0x00DF,
	0x00AE, 0x00A9, 0x2122, 0x00B4, 0x00A8, 0x2260, 0x00C6, 0x00D8,
	0x221E, 0x00B1, 0x2264, 0x2265, 0x00A5, 0x00B5, 0x2202, 0x2211,
	0x220F, 0x03C0, 0x222B, 0x00AA, 0x00BA, 0x03A9, 0x00E6, 0x00F8,
	0x00BF, 0x00A1, 0x00AC, 0x221A, 0x0192, 0x2248, 0x2206, 0x00AB,
	0x00BB, 0x2026, 0x00A0, 0x00C0, 0x00C3, 0x00D5, 0x0152, 0x0153,
	0x2013, 0x2014, 0x201C, 0x201D, 0x2018, 0x2019, 0x00F7, 0x25CA,
	0x00FF, 0x0178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02,
	0x2021, 0x00B7, 0x201A, 0x201E, 0x2030, 0x00C2, 0x00CA, 0x00C1,
	0x00CB, 0x00C8, 0x00CD, 0x00CE, 0x00CF, 0x00CC, 0x00D3, 0x00D4,
	0xF8FF, 0x00D2, 0x00DA, 0x00DB, 0x00D9, 0x0131, 0x02C6, 0x02DC,
	0x00AF, 0x02D8, 0x02D9, 0x02DA, 0x00B8, 0x02DD, 0x02DB, 0x02C7,
};

u32 lt_unicode(u8 b) { return b < 128 ? b : roman[b - 128]; }

u8 lt_lisa_byte(u32 cp)
{
	u32 i;
	if (cp < 128)
		return (u8)cp;
	for (i = 0; i < 128; i++)
		if (roman[i] == cp)
			return (u8)(128 + i);
	return 0;
}

/* one character from UTF-8 at p (n bytes there): its length, 0 if the sequence is cut short; a
   byte that starts no valid sequence is read as Latin-1, one byte */
static u32 utf8_char(const u8 *p, u32 n, u32 *cp)
{
	u32 len, c, i;
	if (p[0] < 0x80) { *cp = p[0]; return 1; }
	if (p[0] >= 0xC2 && p[0] < 0xE0) { len = 2; c = p[0] & 0x1F; }
	else if (p[0] >= 0xE0 && p[0] < 0xF0) { len = 3; c = p[0] & 0x0F; }
	else if (p[0] >= 0xF0 && p[0] < 0xF5) { len = 4; c = p[0] & 0x07; }
	else { *cp = p[0]; return 1; }
	for (i = 1; i < len; i++) {
		if (i >= n)
			return 0;
		if ((p[i] & 0xC0) != 0x80) { *cp = p[0]; return 1; }
		c = (c << 6) | (p[i] & 0x3F);
	}
	if ((len == 3 && c < 0x800) || (len == 4 && (c < 0x10000 || c > 0x10FFFF))) { *cp = p[0]; return 1; }
	*cp = c;
	return len;
}

u32 lt_name_to_lisa(const char *utf8, u8 *out, u32 max)
{
	const u8 *p = (const u8 *)utf8;
	u32 n = (u32)strlen(utf8), o = 0;
	while (n && o < max) {
		u32 cp, l = utf8_char(p, n, &cp);
		u8 b;
		if (!l)
			l = n;
		b = cp >= 32 && cp != 127 ? lt_lisa_byte(cp) : 0;
		out[o++] = b ? b : '?';
		p += l;
		n -= l;
	}
	return o;
}

static u32 put_utf8(u32 cp, char *out)
{
	if (cp < 0x80) { out[0] = (char)cp; return 1; }
	if (cp < 0x800) { out[0] = (char)(0xC0 | (cp >> 6)); out[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
	out[0] = (char)(0xE0 | (cp >> 12));
	out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
	out[2] = (char)(0x80 | (cp & 0x3F));
	return 3;
}

u32 lt_name_from_lisa(const u8 *p, u32 n, char *out, u32 max)
{
	u32 o = 0, i;
	if (!max)
		return 0;
	for (i = 0; i < n && p[i]; i++) {
		char b[4];
		u32 l = put_utf8(lt_unicode(p[i]), b);
		if (o + l >= max)
			break;
		memcpy(out + o, b, l);
		o += l;
	}
	out[o] = 0;
	return o;
}

/* ---- host text to .TEXT ---- */
void lt_to_lisa_begin(LtToLisa *t)
{
	memset(t, 0, sizeof *t);
}

static void page_out(LtToLisa *t, lt_sink put, void *ud)
{
	memset(t->page + t->used, 0, LT_PAGE - t->used);
	put(ud, t->page, LT_PAGE);
	t->used = 0;
	t->pages++;
}

static void header_out(LtToLisa *t, lt_sink put, void *ud)
{
	static const u8 zero[LT_PAGE];
	if (!t->started) {
		put(ud, zero, LT_PAGE);
		t->started = 1;
	}
}

static void line_out(LtToLisa *t, lt_sink put, void *ud)
{
	u8 coded[LT_PAGE + 2];
	u32 n = 0, indent = 0, i;
	while (indent < t->llen && t->line[indent] == ' ')
		indent++;
	if (indent >= 2) {
		u32 k = indent < MAX_INDENT ? indent : MAX_INDENT;
		coded[n++] = DLE;
		coded[n++] = (u8)(32 + k);
		i = k;
	} else
		i = 0;
	for (; i < t->llen; i++)
		coded[n++] = t->line[i];
	coded[n++] = CR;
	header_out(t, put, ud);
	if (t->used + n > LT_PAGE - 1)
		page_out(t, put, ud);
	memcpy(t->page + t->used, coded, n);
	t->used += n;
	t->llen = 0;
	t->lines++;
}

#define LINE_MAX_BYTES 1000u     /* longer lines are broken: a .TEXT line holds at most 1,023 bytes */

static void char_in(LtToLisa *t, u32 cp, lt_sink put, void *ud)
{
	u8 b;
	if (cp == '\n' && t->last_cr) {
		t->last_cr = 0;
		return;
	}
	t->last_cr = cp == '\r';
	if (cp == '\r' || cp == '\n') {
		line_out(t, put, ud);
		return;
	}
	if (cp == '\t')
		b = '\t';
	else if (cp < 32 || cp == 127 || cp == 0xFEFF)
		return;                                         /* other controls and a byte-order mark */
	else if (!(b = lt_lisa_byte(cp))) {
		t->dropped++;
		b = '?';
	}
	t->line[t->llen++] = b;
	if (t->llen >= LINE_MAX_BYTES)
		line_out(t, put, ud);
}

void lt_to_lisa_feed(LtToLisa *t, const u8 *p, u32 n, lt_sink put, void *ud)
{
	header_out(t, put, ud);
	while (t->npend && n) {                     /* finish a sequence the last piece cut */
		u32 cp, l;
		t->pend[t->npend++] = *p++;
		n--;
		l = utf8_char(t->pend, t->npend, &cp);
		if (l) {
			char_in(t, cp, put, ud);
			if (l < t->npend) {             /* the rest was not part of it: read it again */
				u8 rest[4];
				u32 k = t->npend - l;
				memcpy(rest, t->pend + l, k);
				t->npend = 0;
				lt_to_lisa_feed(t, rest, k, put, ud);
			} else
				t->npend = 0;
		} else if (t->npend == 4) {
			char_in(t, t->pend[0], put, ud);
			t->npend = 0;
		}
	}
	while (n) {
		u32 cp, l = utf8_char(p, n, &cp);
		if (!l) {
			memcpy(t->pend, p, n);
			t->npend = n;
			return;
		}
		char_in(t, cp, put, ud);
		p += l;
		n -= l;
	}
}

void lt_to_lisa_end(LtToLisa *t, lt_sink put, void *ud)
{
	u32 i, k = t->npend;
	t->npend = 0;
	for (i = 0; i < k; i++)
		char_in(t, t->pend[i], put, ud);        /* a cut sequence at the very end: as Latin-1 */
	header_out(t, put, ud);
	if (t->llen)
		line_out(t, put, ud);
	if (t->used || t->pages == 0)
		page_out(t, put, ud);
}

/* ---- .TEXT to host text ---- */
void lt_from_lisa_begin(LtFromLisa *t)
{
	memset(t, 0, sizeof *t);
}

int lt_from_lisa_feed(LtFromLisa *t, const u8 *p, u32 n, lt_sink put, void *ud)
{
	char buf[512];
	u32 o = 0, i;
	for (i = 0; i < n; i++, t->at++) {
		u32 in_page = t->at % LT_PAGE;
		u8 c = p[i];
		if (o > sizeof buf - 8) {
			put(ud, (const u8 *)buf, o);
			o = 0;
		}
		if (t->at < LT_PAGE)
			continue;                           /* the header */
		if (in_page == 0) {
			t->page_done = 0;
			t->dle = 0;
		}
		if (t->page_done)
			continue;
		if (t->dle) {
			u32 k = c > 32 ? c - 32u : 0;
			t->dle = 0;
			while (k--) {
				buf[o++] = ' ';
				if (o > sizeof buf - 8) {
					put(ud, (const u8 *)buf, o);
					o = 0;
				}
			}
			continue;
		}
		if (c == 0) {
			t->page_done = 1;
			continue;
		}
		if (c == DLE)
			t->dle = 1;
		else if (c == CR) {
			buf[o++] = '\n';
			t->lines++;
		} else
			o += put_utf8(lt_unicode(c), buf + o);
	}
	if (o)
		put(ud, (const u8 *)buf, o);
	return LN_OK;
}
