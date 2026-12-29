# Lagoon on the Apple Lisa

*15 December 2026.* Lagoon runs on the Apple Lisa that Aurora68 (github.com/farsonic/Aurora68,
branch `lisa`) makes of a Raspberry Pi. The Lisa itself has 2 MB of memory as Lisa OS sees it and
no TCP/IP, so Lagoon is split in two:

- **On the network card.** The Lisa's network card is a program on the Pi's ARM: Riptide
  (github.com/farsonic/riptide, branch `lisa-port`, `Makefile.lisa`). Built with `LAGOON=DIR`, it
  carries Lagoon's portable core (`src/core`: SMB 2/3, AFP, NFS v3, mDNS and NetBIOS discovery)
  and this tree's `src/lisa`, the file service. All protocol work, the lists of servers, shares and
  files, and the conversion of text happen there.
- **On the Lisa.** Aurora68's tool "Lagoon" (`tools/lisa/a68share/a68share.pas`, Lisa Pascal,
  about 23 KB) shows the rows its window has room for, sends what is chosen from its menus, and
  reads and writes the Lisa's files 4 KB at a time as the card asks.

*28 December 2026.* The card is shared. Until then the tool loaded the card's program for itself, and
while it did no other Lisa program had the network. The owner asked "why can our TCP stack only
support one tool at a time?" and then "Share Lagoon's card". Now the card that serves every LisaTCP
program carries the file service as well: the tool is a LisaTCP client like the others, and its asks
and says go through LisaTCP's FILES operation (Riptide's `docs/LISATCP.md`, section 16). One program at
a time has the file service; the network is everyone's.

## The files

| File | What |
|---|---|
| `src/lisa/lisa_share.h` | What the tool and the card say to each other: asks (`LF_ASK_*`), says (`LF_SAY_*`), the levels, the row kinds. Numbers big-endian, strings as Lisa Pascal keeps them. |
| `src/lisa/lisa_share.c` | The file service: `files_main()`, called by Riptide's `card_os.c` for a file-service terminal. Three levels: servers, a server's shares, a share's folders. |
| `src/lisa/lisa_text.c`, `.h` | Text both ways: UTF-8 (or Latin-1) with any line ends to a Workshop text file (`.TEXT`) in the Lisa's characters (Mac OS Roman), and back to UTF-8 with LF. |
| `src/lisa/lisa_net.c` | Lagoon's network layer (`ln_net.h`) on Riptide's sockets. |
| `src/lisa/lisa_sys.c` | Lagoon's system layer (`ln_sys.h`) on the card: memory from the card's heap, the clock, the log, Apple-period as `ln_break()`. |
| `src/lisa/lisa_card.h` | What the file service takes from Riptide's card (declared here so the host tests build without Riptide). |
| `src/lisa/lisacard.h` | The card block, Aurora68's `emu68/src/lisa/lisacard.h`, carried here unchanged. |

The mailboxes (`struct lisacard_files`) are one of 4 KB for the tool's asks and one for the card's
says, each with a number one higher per message. `lisacard.h` gives the rules for taking turns with
them. They were once in the card block after the terminal's bytes (a block of version 2, which still
works); since 28 December 2026 Riptide's LisaTCP provider keeps them and fills them from FILES
exchanges. When the program that had the service goes, the provider puts in an ask of its own,
`LISACARD_FILES_GONE`: the service forgets its server, goes back to the servers and answers DONE.

## Building

The Lisa side is built by Aurora68 (`tools/lisa/lisa-a68tools.sh`, part of its image build). The
card:

    make -f Makefile.lisa arm AURORA68=/path/to/Aurora68 LAGOON=/path/to/Lagoon

in Riptide's tree makes `build/lisa/lisa-net.a68` for the SD card's root; `host` in place of `arm`
makes the card as a PC process for Aurora68's emulator, `lisarun --card`.

## Tests

- `build/host/t_lisa_share` (`make test`): the file service against Lagoon's in-memory server,
  with a stand-in for the card: the levels, connecting with and without a password, rows in
  pieces, copies each way as text and as they are, a stop, a disconnect, and GONE.
- `build/host/t_lisa_text`: the character set both ways and the Workshop's text format.
- In Riptide, `tests/lisa/files_run.sh` (root, a TAP, this tree's private Samba): the card as
  the tool used it until 28 December 2026 (a block of version 2), over a real network; and
  `tests/lisa/ltcp_run.sh` with the card built with Lagoon: FILES through LisaTCP, one owner at a
  time, a second program refused the service but not the network, the handover after BYE.
- In Aurora68's emulator with Lisa OS and the tool itself: Aurora68's `docs/28-lisa.md`, section 51.

## Limits

- One share open at a time; files are copied, not mounted (Lisa OS has no network file system).
- Names longer than the Lisa's 32 characters are shortened for the Lisa file the copy makes.
- Characters the Lisa has no place for are left out of copied text (they are counted).
- Not yet tried on a real Pi with a real NAS, nor AFP and NFS from the Lisa.
