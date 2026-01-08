CC := gcc
HOMEBREW_PREFIX := /home/linuxbrew/.linuxbrew
CFLAGS := -Wall -Wextra -pedantic -std=c11 -I$(HOMEBREW_PREFIX)/include
LDFLAGS := -L$(HOMEBREW_PREFIX)/lib -Wl,-rpath,$(HOMEBREW_PREFIX)/lib
LDLIBS := -lpcap
TARGET := cshark
SRC := cshark.c session.c filters.c utils.c decoder.c capture.c menu.c ui.c inspection.c
OBJ := $(SRC:.c=.o)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LDLIBS)

.PHONY: all clean

all: $(TARGET)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(TARGET) $(OBJ)
