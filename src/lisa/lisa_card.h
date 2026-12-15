/*
 * Lagoon - what the Lisa's file service (lisa_share.c) takes from the network card's program
 * (riptide: src/lisa/card.h, where these are defined). Declared here so that the service builds
 * and is tested on a host with stand-ins for them (tests/t_lisa_share.c).
 *
 * lisacard.h is the card's interface, Aurora68's file (emu68/src/lisa/lisacard.h), carried in
 * Aurora68's, Riptide's and Lagoon's trees: keep the three the same.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef LISA_CARD_H
#define LISA_CARD_H
#include "lisacard.h"

struct lisacard_files *card_files(void);    /* this turn's extension of the block (it may move between turns) */
void card_turn(void);                       /* end this turn; the next begins when the tool comes back */
extern int card_ending;                     /* the tool has gone: no turn follows */
int  con_break(void);                       /* Apple-period since con_break_clear() */
void con_break_clear(void);
int  card_link(void);                       /* a network with its link up */
int  files_main(void);                      /* lisa_share.c: the service, from the first turn to the last */
#endif
