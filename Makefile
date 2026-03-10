CC = gcc
CFLAGS = -Wall -Werror -O2 -g -I.
TARGET = deduce_bounds_test
HEADERS = $(wildcard linux/*.h)
TGT_SRC=main.c deduce_bounds_new.c deduce_bounds_old.c
CBMC_SRC=cbmc_test.c deduce_bounds_new.c deduce_bounds_old.c

all: $(TARGET)

$(TARGET): $(TGT_SRC) $(HEADERS)
	bear -- $(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(TGT_SRC)

clean:
	rm -f $(TARGET) compile_commands.json

cbmc: $(CBMC_SRC) $(HEADERS)
	cbmc --trace -I. $(CBMC_SRC) --stop-on-fail

.PHONY: all clean cbmc
