/*
 * Lagoon - system services on the Lisa's network card (src/core/ln_sys.h).
 *
 * Backstory (15 December 2026): lisa_net.c tells why Lagoon runs on the card. Memory is the
 * card's pool, which Riptide's stack draws on too (riptide src/lisa/card_os.c; the card is built
 * with a larger pool when Lagoon is in it), so the Lisa's own memory is never used for a share.
 * The time is the stack's wall clock, which Riptide's SNTP sets; the card knows nothing of the
 * Lisa's time zone, so times go to the tool as UTC. The break is the Lisa's Apple-period, which
 * the tool passes on as the block's break flag.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdarg.h>
#include "card.h"
/* Riptide's u64 and s64 are unsigned long and long (the card is LP64), Lagoon's long long: the same
   width, other types to C. Lagoon's are renamed here, where both sets of headers meet; nothing in the
   calls between them is 64 bits wide. */
#define u64 ln_u64_
#define s64 ln_s64_
#include "../core/ln_sys.h"
#undef u64
#undef s64

int ln_log_level = 0;

void *ln_alloc(size_t n)
{
	return rt_zalloc(n ? n : 1);
}

void ln_free(void *p)
{
	if (p)
		rt_free(p);
}

void *ln_realloc(void *p, size_t old_n, size_t new_n)
{
	void *q = ln_alloc(new_n);
	if (!q)
		return NULL;
	if (p) {
		memcpy(q, p, old_n < new_n ? old_n : new_n);
		ln_free(p);
	}
	return q;
}

u32 ln_time_unix(void) { return rt_wallclock(); }
u32 ln_ms(void) { return rt_now_ms(); }
int ln_tz_minutes(void) { return 0; }
void ln_random(void *buf, size_t n) { rt_random_bytes(buf, n); }
int ln_break(void) { return con_break(); }

int ln_vsnprintf(char *buf, size_t n, const char *fmt, va_list ap);

void ln_log(int level, const char *fmt, ...)
{
	char b[200];
	va_list ap;
	va_start(ap, fmt);
	ln_vsnprintf(b, sizeof b, fmt, ap);
	va_end(ap);
	(void)level;
	port_log(b);
}

const char *ln_hostname(void) { return "Lisa"; }
