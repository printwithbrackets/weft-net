# weft-net build system.
#
# Targets:
#   make               - build the static and shared libraries
#   make test          - build and run every unit + integration test (C)
#   make test-tsan     - build and run the multi-threaded tests under ThreadSanitizer
#   make test-bindings - run Python/Go/Rust binding tests (needs go, cargo, python3)
#   make examples      - build the example programs
#   make install       - install libs, header, and pkg-config file to $(PREFIX)
#   make dist          - package weft-net-$(VERSION).tar.gz (header + libs + .pc)
#   make clean         - remove build artifacts
#
# Requires: a C11 compiler, pthreads, and OpenSSL's libcrypto (headers +
# shared library). On most Linux distros: apt install libssl-dev (or
# equivalent). macOS: brew install openssl, then point CRYPTO_CFLAGS /
# CRYPTO_LIBS at it (see the commented example below).

CC      ?= cc
AR      ?= ar
# `override ... +=` appends the required defaults to any user-supplied
# CFLAGS/LDFLAGS (command line or environment): a plain `CFLAGS +=` would
# be silently DISCARDED, because a command-line assignment takes
# precedence over everything the makefile does without `override`. -MMD
# -MP writes a .d file per object so library sources rebuild when a
# header they include changes (include/weft_net.h edits would otherwise
# leave a stale lib quietly exporting an old ABI/version).
override CFLAGS  += -std=c11 -Wall -Wextra -O2 -fPIC -MMD -MP
# Hardening: export only the WN_API surface from the shared library (every
# internal wn_crypto_* / wn_channel_* / *_for_test symbol used to be public ABI),
# and turn on _FORTIFY_SOURCE so an overlong memcpy into a fixed buffer aborts
# instead of corrupting the stack. -U first because some distro compilers
# already define it and a plain -D would warn about the redefinition.
override CFLAGS  += -fvisibility=hidden -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
override LDFLAGS +=
# Full RELRO / immediate binding for the shared library (GNU ld only).
ifeq ($(shell uname -s),Linux)
override LDFLAGS += -Wl,-z,relro,-z,now
endif

# Keep in sync with WN_VERSION_* in include/weft_net.h and version fields
# in bindings/python, bindings/rust.
VERSION := 1.3.0

# --- OpenSSL location ---
# Default assumes libcrypto is discoverable via pkg-config. Override
# CRYPTO_CFLAGS/CRYPTO_LIBS if your system needs an explicit path, e.g.:
#   make CRYPTO_CFLAGS="-I/opt/homebrew/opt/openssl@3/include" \
#        CRYPTO_LIBS="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
CRYPTO_CFLAGS ?= $(shell pkg-config --cflags libcrypto 2>/dev/null)
CRYPTO_LIBS   ?= $(shell pkg-config --libs libcrypto 2>/dev/null || echo -lcrypto)

BUILD_DIR := build
SRC := src/endpoint.c src/connection.c src/channel.c src/seqbuf.c \
       src/fragment.c src/crypto.c src/util.c src/websocket.c
OBJ := $(SRC:src/%.c=$(BUILD_DIR)/%.o)

STATIC_LIB := $(BUILD_DIR)/libweft_net.a
SHARED_LIB := $(BUILD_DIR)/libweft_net.so

INCLUDES := -Iinclude -Isrc $(CRYPTO_CFLAGS)
LIBS := $(CRYPTO_LIBS) -lpthread

.PHONY: all clean test examples install

all: $(STATIC_LIB) $(SHARED_LIB)

ifneq (,$(wildcard $(BUILD_DIR)/*.d))
include $(wildcard $(BUILD_DIR)/*.d)
endif

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(STATIC_LIB): $(OBJ)
	$(AR) rcs $@ $(OBJ)

$(SHARED_LIB): $(OBJ)
	$(CC) -shared $(CFLAGS) $(LDFLAGS) $(OBJ) $(LIBS) -o $@

# --- tests ---
TEST_BIN_DIR := $(BUILD_DIR)/tests
TEST_CFLAGS := $(CFLAGS) -g -fsanitize=address,undefined $(INCLUDES)

.PHONY: test test-unit test-integration test-bindings test-tsan
test: all test-unit test-integration

# Language-binding tests (require `make` first, plus go/cargo/python3).
# Python uses pytest, matching .github/workflows/ci.yml (which pip-installs
# pytest first); falls back to the plain-script runner when pytest is not
# installed. The availability probe is quiet, but pytest itself runs with
# stderr visible so failures are readable instead of silenced.
test-bindings: all
	@echo "--- Python binding tests ---"
	cd bindings/python && WEFT_NET_LIBRARY_PATH=../../build/libweft_net.so \
		sh -c 'if python3 -m pytest --version >/dev/null 2>&1; then python3 -m pytest tests/ -v; else python3 tests/test_python_bindings.py; fi'
	@echo "--- Go binding tests ---"
	cd bindings/go && test -z "$$(gofmt -l .)"
	cd bindings/go && go vet ./... && go test -count=1 -timeout 120s ./...
	@echo "--- Rust binding tests ---"
	cd bindings/rust && cargo fmt --check && cargo test

test-unit: | $(BUILD_DIR)
	mkdir -p $(TEST_BIN_DIR)
	$(CC) $(TEST_CFLAGS) -o $(TEST_BIN_DIR)/test_seqbuf src/seqbuf.c tests/test_seqbuf.c
	$(CC) $(TEST_CFLAGS) -o $(TEST_BIN_DIR)/test_crypto src/crypto.c tests/test_crypto.c $(CRYPTO_LIBS)
	$(CC) $(TEST_CFLAGS) -o $(TEST_BIN_DIR)/test_fragment src/fragment.c tests/test_fragment.c
	$(CC) $(TEST_CFLAGS) -o $(TEST_BIN_DIR)/test_channel src/channel.c src/seqbuf.c src/fragment.c tests/test_channel.c
	$(CC) $(TEST_CFLAGS) -pthread -o $(TEST_BIN_DIR)/test_connection src/connection.c src/channel.c src/seqbuf.c src/fragment.c src/crypto.c tests/test_connection.c $(CRYPTO_LIBS)
	$(CC) $(TEST_CFLAGS) -o $(TEST_BIN_DIR)/test_network_simulation src/channel.c src/seqbuf.c src/fragment.c tests/test_network_simulation.c
	$(CC) $(TEST_CFLAGS) -o $(TEST_BIN_DIR)/test_websocket src/websocket.c src/crypto.c tests/test_websocket.c $(CRYPTO_LIBS)
	$(CC) $(TEST_CFLAGS) -o $(TEST_BIN_DIR)/test_framework tests/test_framework.c
	$(CC) $(TEST_CFLAGS) -pthread -o $(TEST_BIN_DIR)/test_migration src/connection.c src/channel.c src/seqbuf.c src/fragment.c src/crypto.c tests/test_migration.c $(CRYPTO_LIBS)
	@echo "--- running unit tests ---"
	$(TEST_BIN_DIR)/test_seqbuf
	$(TEST_BIN_DIR)/test_crypto
	$(TEST_BIN_DIR)/test_fragment
	$(TEST_BIN_DIR)/test_channel
	$(TEST_BIN_DIR)/test_connection
	$(TEST_BIN_DIR)/test_network_simulation
	$(TEST_BIN_DIR)/test_websocket
	$(TEST_BIN_DIR)/test_framework
	$(TEST_BIN_DIR)/test_migration

test-integration: | $(BUILD_DIR)
	mkdir -p $(TEST_BIN_DIR)
	$(CC) $(TEST_CFLAGS) -D_GNU_SOURCE -pthread -o $(TEST_BIN_DIR)/test_integration \
		$(SRC) tests/integration/test_integration.c $(CRYPTO_LIBS)
	$(CC) $(TEST_CFLAGS) -D_GNU_SOURCE -pthread -o $(TEST_BIN_DIR)/test_websocket_integration \
		$(SRC) tests/integration/test_websocket_integration.c $(CRYPTO_LIBS)
	$(CC) $(TEST_CFLAGS) -D_GNU_SOURCE -pthread -o $(TEST_BIN_DIR)/test_migration_integration \
		$(SRC) tests/integration/test_migration_integration.c $(CRYPTO_LIBS)
	@echo "--- running integration tests (real sockets) ---"
	$(TEST_BIN_DIR)/test_integration
	@echo "--- running integration tests (websocket transport) ---"
	$(TEST_BIN_DIR)/test_websocket_integration
	$(TEST_BIN_DIR)/test_migration_integration

# --- concurrency tests ---
#
# The ASan/UBSan suite above runs every test on one thread, so it cannot
# reach the races between the endpoint's I/O thread and user threads (the
# per-thread payload borrow, ep->io_thread_started, the connection and
# pending tables). These are built with ThreadSanitizer instead -- TSan and
# ASan cannot be combined in one binary.
TSAN_DIR := $(BUILD_DIR)/tsan
# WN_TEST_NO_LONGJMP: TSan cannot follow setjmp/longjmp (it aborts with "can't
# find longjmp buf"), so the harness exits on the first failure instead.
TSAN_CFLAGS := $(CFLAGS) -g -O1 -fsanitize=thread -DWN_TEST_NO_LONGJMP $(INCLUDES)
TSAN_SUPPRESSIONS := tests/tsan.supp

.PHONY: test-tsan
test-tsan: | $(BUILD_DIR)
	mkdir -p $(TSAN_DIR)
	$(CC) $(TSAN_CFLAGS) -D_GNU_SOURCE -pthread -o $(TSAN_DIR)/test_threading \
		$(SRC) tests/integration/test_threading.c $(CRYPTO_LIBS)
	$(CC) $(TSAN_CFLAGS) -D_GNU_SOURCE -pthread -o $(TSAN_DIR)/test_integration \
		$(SRC) tests/integration/test_integration.c $(CRYPTO_LIBS)
	@echo "--- running concurrency tests (ThreadSanitizer) ---"
	TSAN_OPTIONS="suppressions=$(TSAN_SUPPRESSIONS) halt_on_error=1" $(TSAN_DIR)/test_threading
	@echo "--- running integration tests (ThreadSanitizer) ---"
	# No halt_on_error here: this suite carries the races that only show up
	# under real timing, so stopping at the first report hides the rest.
	# Keep going and fail on the total.
	TSAN_OPTIONS="suppressions=$(TSAN_SUPPRESSIONS) halt_on_error=0" $(TSAN_DIR)/test_integration

# --- examples ---
examples: all | $(BUILD_DIR)
	mkdir -p $(BUILD_DIR)/examples
	$(CC) $(CFLAGS) $(INCLUDES) examples/echo_server.c $(STATIC_LIB) $(LIBS) -o $(BUILD_DIR)/examples/echo_server
	$(CC) $(CFLAGS) $(INCLUDES) examples/echo_client.c $(STATIC_LIB) $(LIBS) -o $(BUILD_DIR)/examples/echo_client

clean:
	rm -rf $(BUILD_DIR)

PREFIX ?= /usr/local
PKGCONFIG_DIR ?= $(PREFIX)/lib/pkgconfig

# pkg-config file for downstream consumers (`pkg-config --cflags --libs weft-net`).
$(BUILD_DIR)/weft_net.pc: | $(BUILD_DIR)
	@echo "prefix=$(PREFIX)"                    > $@
	@echo "exec_prefix=\$${prefix}"            >> $@
	@echo "libdir=\$${exec_prefix}/lib"        >> $@
	@echo "includedir=\$${prefix}/include"     >> $@
	@echo ""                                   >> $@
	@echo "Name: weft-net"                      >> $@
	@echo "Description: Secure UDP/WebSocket networking library" >> $@
	@echo "Version: $(VERSION)"                 >> $@
	@echo "Libs: -L\$${libdir} -lweft_net"      >> $@
	@echo "Libs.private: -lcrypto -lpthread"   >> $@
	@echo "Cflags: -I\$${includedir}"          >> $@

install: all $(BUILD_DIR)/weft_net.pc
	install -d $(PREFIX)/lib $(PREFIX)/include $(PKGCONFIG_DIR)
	install -m 644 $(STATIC_LIB) $(SHARED_LIB) $(PREFIX)/lib/
	install -m 644 include/weft_net.h $(PREFIX)/include/
	install -m 644 $(BUILD_DIR)/weft_net.pc $(PKGCONFIG_DIR)/

# Self-contained tarball of everything a downstream project needs: header,
# static + shared libraries, pkg-config file, license, README, examples.
dist: all $(BUILD_DIR)/weft_net.pc
	rm -rf $(BUILD_DIR)/dist
	mkdir -p $(BUILD_DIR)/dist/weft-net-$(VERSION)/include
	mkdir -p $(BUILD_DIR)/dist/weft-net-$(VERSION)/lib
	mkdir -p $(BUILD_DIR)/dist/weft-net-$(VERSION)/lib/pkgconfig
	mkdir -p $(BUILD_DIR)/dist/weft-net-$(VERSION)/examples
	cp include/weft_net.h $(BUILD_DIR)/dist/weft-net-$(VERSION)/include/
	cp $(STATIC_LIB) $(SHARED_LIB) $(BUILD_DIR)/dist/weft-net-$(VERSION)/lib/
	cp $(BUILD_DIR)/weft_net.pc $(BUILD_DIR)/dist/weft-net-$(VERSION)/lib/pkgconfig/
	cp LICENSE README.md CHANGELOG.md $(BUILD_DIR)/dist/weft-net-$(VERSION)/
	cp examples/echo_server.c examples/echo_client.c $(BUILD_DIR)/dist/weft-net-$(VERSION)/examples/
	tar -C $(BUILD_DIR)/dist -czf $(BUILD_DIR)/weft-net-$(VERSION).tar.gz weft-net-$(VERSION)
	@echo "Created $(BUILD_DIR)/weft-net-$(VERSION).tar.gz"
