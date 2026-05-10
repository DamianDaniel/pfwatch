# Makefile for pfwatch -- place this in the source repo root
# Follows OpenBSD base system conventions (no GNU make required)

PROG=	pfwatch
SRCS=	pfwatch.c
MAN=	pfwatch.8

PREFIX?=	/usr/local
BINDIR?=	${PREFIX}/sbin
MANDIR?=	${PREFIX}/man/man

CFLAGS+=	-Wall -Wextra -Wno-unused-parameter

# OpenBSD base cc already links libc; nothing extra needed.

install: ${PROG} ${MAN}
	install -d ${DESTDIR}${BINDIR}
	install -d ${DESTDIR}${MANDIR}8
	install -o root -g bin -m 0555 ${PROG} ${DESTDIR}${BINDIR}/${PROG}
	install -o root -g bin -m 0444 ${MAN} ${DESTDIR}${MANDIR}8/${MAN}

clean:
	rm -f ${PROG} *.o

.PHONY: install clean
