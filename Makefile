CC     ?= cc
CFLAGS ?= -Wall -Wextra -O2 -std=c11

honeypot: honeypot.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f honeypot honeypot.log

.PHONY: clean
