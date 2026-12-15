/*
 * Lagoon - the Lisa's characters and the Lisa Workshop's text files, for the Lisa's file service
 * (lisa_share.c). Portable C with no card calls: tests/t_lisa_text.c runs it on the host.
 *
 * Backstory (15 December 2026). A file copied from a share to the Lisa "as text" should open in
 * the Workshop's editor, so it becomes a .TEXT file, the form the Workshop keeps its sources in
 * (UCSD Pascal's): a 1,024-byte header (zeros for a new file), then pages of 1,024 bytes, each
 * holding whole lines that end in a carriage return, padded with NULs; leading spaces may be
 * packed as DLE and 32 plus their count. The layout was worked out for Aurora68's own converter
 * (tools/lisa/lisatext.py there) from the Workshop's sample files; this is the same rules in C,
 * in pieces, so the card never needs a whole file in memory. The Lisa's characters above 127 are
 * Mac OS Roman's; the table below was made from Python's mac_roman codec.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef LISA_TEXT_H
#define LISA_TEXT_H
#include "../core/ln_types.h"
#include "../core/ln_err.h"

#define LT_PAGE 1024u

/* one Unicode character as a Lisa byte: 0 when the Lisa has none */
u8   lt_lisa_byte(u32 cp);
/* a Lisa byte as Unicode */
u32  lt_unicode(u8 b);
/* a UTF-8 name as Lisa bytes, '?' for characters the Lisa lacks; the length written (at most max) */
u32  lt_name_to_lisa(const char *utf8, u8 *out, u32 max);
/* Lisa bytes as UTF-8 (NUL-terminated); the length written */
u32  lt_name_from_lisa(const u8 *p, u32 n, char *out, u32 max);

typedef void (*lt_sink)(void *ud, const u8 *p, u32 n);

/* host text (UTF-8, or Latin-1 where it is not UTF-8; LF, CR LF or CR) to a .TEXT file */
typedef struct LtToLisa {
	u8  page[LT_PAGE];
	u32 used;                /* bytes of page[] filled */
	u8  line[LT_PAGE];
	u32 llen;
	u8  pend[4];             /* a UTF-8 sequence cut by the end of a piece */
	u32 npend;
	int last_cr;             /* the last byte was CR: an LF after it ends nothing */
	int started;             /* the header has gone out */
	u32 pages;               /* pages after the header */
	u32 lines, dropped;      /* lines written; characters the Lisa has no place for */
} LtToLisa;
void lt_to_lisa_begin(LtToLisa *t);
void lt_to_lisa_feed(LtToLisa *t, const u8 *p, u32 n, lt_sink put, void *ud);
void lt_to_lisa_end(LtToLisa *t, lt_sink put, void *ud);

/* a .TEXT file to host text (UTF-8, LF) */
typedef struct LtFromLisa {
	u32 at;                  /* the file's bytes seen */
	int page_done;           /* a NUL ended this page's text */
	int dle;                 /* the last byte was DLE: this one is a count */
	u32 lines;
} LtFromLisa;
void lt_from_lisa_begin(LtFromLisa *t);
/* LN_OK. A page whose text does not end in a carriage return goes on into the next page's. */
int  lt_from_lisa_feed(LtFromLisa *t, const u8 *p, u32 n, lt_sink put, void *ud);
#endif
