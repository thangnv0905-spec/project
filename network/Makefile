CC    = gcc
CLANG = clang-10
TARGET = network_telemetry

ARCH = $(shell uname -m \
    | sed 's/x86_64/x86/' \
    | sed 's/aarch64/arm64/' \
    | sed 's/arm.*/arm/')

# Tìm libbpf include
LIBBPF_INCLUDE := $(shell \
    for p in /usr/include /usr/local/include; do \
        if [ -f "$$p/bpf/bpf_helpers.h" ]; then echo "$$p"; break; fi; \
    done)
ifeq ($(LIBBPF_INCLUDE),)
    LIBBPF_INCLUDE = /usr/include
endif

# BPF flags - dùng vmlinux.h, không dùng kernel headers
BPF_CFLAGS = \
    -g -O2 \
    -target bpf \
    -D__TARGET_ARCH_$(ARCH) \
    -I. \
    -I$(LIBBPF_INCLUDE) \
    -Ubpf \
    -Wno-error \
    -Wno-unknown-attributes

USER_CFLAGS  = -g -O2
USER_LDFLAGS = -lbpf -lelf -lz

.PHONY: all clean

all: $(TARGET)

$(TARGET).bpf.o: $(TARGET).bpf.c $(TARGET).h vmlinux.h
	@echo "[BPF]  Compiling kernel space with $(CLANG)..."
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	@echo "[BPF]  Done: $@"

$(TARGET): $(TARGET).c $(TARGET).h $(TARGET).bpf.o
	@echo "[CC]   Compiling user space..."
	$(CC) $(USER_CFLAGS) -o $@ $(TARGET).c $(USER_LDFLAGS)
	@echo "[CC]   Done: $@"

clean:
	rm -f $(TARGET) $(TARGET).bpf.o