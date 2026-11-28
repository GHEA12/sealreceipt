# SealReceipt - build on a QNX SDP 8.0 host.
#   source <sdp>/qnxsdp-env.sh && make        -> QNX x86_64 binaries
#   make host                                 -> host sealverify (audits a
#                                                ledger on any machine)
QCC    ?= qcc
TARGET ?= gcc_ntox86_64
CFLAGS ?= -Wall -O2
SRC    := src

all: seald sealcheck sealverify

seald: $(SRC)/seald.c $(SRC)/core.c $(SRC)/sha256.c $(SRC)/core.h $(SRC)/sha256.h
	$(QCC) -V $(TARGET) $(CFLAGS) -o $@ $(SRC)/seald.c $(SRC)/core.c $(SRC)/sha256.c

sealcheck: $(SRC)/sealcheck.c
	$(QCC) -V $(TARGET) $(CFLAGS) -o $@ $(SRC)/sealcheck.c

sealverify: $(SRC)/sealverify.c $(SRC)/core.c $(SRC)/sha256.c $(SRC)/core.h $(SRC)/sha256.h
	$(QCC) -V $(TARGET) $(CFLAGS) -o $@ $(SRC)/sealverify.c $(SRC)/core.c $(SRC)/sha256.c

host:
	$(CC) $(CFLAGS) -o sealverify-host $(SRC)/sealverify.c $(SRC)/core.c $(SRC)/sha256.c

clean:
	rm -f seald sealcheck sealverify sealverify-host

.PHONY: all host clean
