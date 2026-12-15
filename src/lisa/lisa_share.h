/*
 * Lagoon - the Lisa's file service: what the asks and says in the card's mailboxes carry
 * (lisacard.h's struct lisacard_files has the boxes and the rules for taking turns with them).
 *
 * Backstory (15 December 2026). The owner asked for Lagoon on the Lisa, working "with the limited
 * memory while still having functionality", and following the Lisa's standards like every tool.
 * So the Lisa's tool (Aurora68: tools/lisa/a68share/a68share.pas, "Lagoon") knows nothing of
 * SMB, AFP or NFS and keeps no list longer than its window: it asks the card for the rows it
 * shows, sends the commands chosen from its menus, and writes and reads the Lisa's files a piece
 * at a time as the card says. Everything else, the servers found, the shares, the folders, the
 * copying and the conversion of text, is on the card (lisa_share.c).
 *
 * Numbers are big-endian. A string is a Lisa string: a length byte and that many bytes in the
 * Lisa's characters (Mac OS Roman), as Lisa Pascal keeps a STRING. Every ask is answered by one
 * say whose say_answer is the ask's number; the says marked "unasked" come with say_answer 0.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef LISA_SHARE_H
#define LISA_SHARE_H

/* asks (tool to card) */
#define LF_ASK_HELLO    1   /* arg: rows the window shows. Answer VIEW (servers are looked for the first time) */
#define LF_ASK_ROWS     2   /* arg: the first row (0 the top); data: a byte, how many. Answer ROWS */
#define LF_ASK_OPEN     3   /* arg: a row (a server, share or folder). Answer VIEW, LOGIN or FAILED */
#define LF_ASK_BACK     4   /* up a level: the enclosing folder, the server's shares, the servers. Answer VIEW */
#define LF_ASK_CONNECT  5   /* data: three strings, address, name, password (an empty address: the server that
                               asked for a name with LOGIN). Answer VIEW, LOGIN or FAILED */
#define LF_ASK_FIND     6   /* look for servers again. Answer VIEW */
#define LF_ASK_GET      7   /* arg: a file's row; data: a byte, LF_MODE_*. The tool has made the Lisa file and the
                               card says WRITE for each piece, then DONE, or FAILED */
#define LF_ASK_WROTE    8   /* arg: 0, or less than 0 when the Lisa could not write the piece (or the person
                               stopped): the card gives up. Answer WRITE, DONE or FAILED */
#define LF_ASK_PUT      9   /* arg: the Lisa file's size; data: a byte, LF_MODE_*, then a string, the name it gets
                               in the open folder. Answer READ or FAILED */
#define LF_ASK_DATA    10   /* arg: the offset; data: the Lisa file's bytes from there (none: its end), or arg less
                               than 0 to give up. Answer READ, DONE or FAILED */
#define LF_ASK_CLOSE   11   /* disconnect from the server. Answer VIEW (the servers) */

/* says (card to tool) */
#define LF_SAY_VIEW     1   /* arg: rows now; data: a byte, LF_LEVEL_*, a byte of LF_VIEW_* flags, then two strings,
                               the title and a line of status */
#define LF_SAY_ROWS     2   /* arg: the first row; data: a byte, how many; then for each a byte LF_ROW_* and two
                               strings, the name and a line about it */
#define LF_SAY_WRITE    3   /* arg: the offset in the Lisa file; data: its bytes from there */
#define LF_SAY_READ     4   /* arg: the offset the card wants next; data: two bytes, at most how many */
#define LF_SAY_DONE     5   /* arg: bytes copied; data: a string to show */
#define LF_SAY_FAILED   6   /* arg: Lagoon's error (src/core/ln_err.h); data: a string to show */
#define LF_SAY_BUSY     7   /* unasked: data: a string, what the card is doing (connecting, looking) */
#define LF_SAY_LOGIN    8   /* data: a string, the server; it wants a name and a password (send CONNECT) */

#define LF_LEVEL_SERVERS 0
#define LF_LEVEL_SHARES  1
#define LF_LEVEL_FOLDER  2

#define LF_VIEW_BACK     1  /* BACK goes somewhere */
#define LF_VIEW_PUT      2  /* a folder is open: PUT has a place */
#define LF_VIEW_SERVER   4  /* connected to a server: CLOSE does something */

#define LF_ROW_SERVER    1
#define LF_ROW_SHARE     2
#define LF_ROW_FOLDER    3
#define LF_ROW_FILE      4
#define LF_ROW_NOTE      5  /* a line to read, nothing to open */

#define LF_MODE_ASIS     0  /* the bytes as they are */
#define LF_MODE_TEXT     1  /* text: a host text file one side, a Workshop .TEXT file the other (lisa_text.h) */

#define LF_ROWS_MAX     32  /* rows in one ROWS say */
#define LF_NAME_MAX     63  /* a row's name, in Lisa bytes */
#define LF_INFO_MAX     40
#define LF_PIECE      4096  /* a WRITE's or a DATA's bytes at most (LISACARD_FILES_DATA) */
#endif
