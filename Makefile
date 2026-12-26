CXX := clang++
PKG_CONFIG ?= pkg-config
PYTHON ?= python3
STRESS_ROUNDS ?= 3

PACKAGES := openssl libsodium libcurl
CPPFLAGS += -I. $(shell $(PKG_CONFIG) --cflags $(PACKAGES))
LDLIBS += $(shell $(PKG_CONFIG) --libs $(PACKAGES))

COMMON_FLAGS := -std=c++23 -Wall -Wextra -Wpedantic -Wconversion -Wshadow
SAN_FLAGS := -O1 -g3 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
LDFLAGS += -fuse-ld=lld

CORE := rsa.cpp factordb.cpp
SOURCES := main.cpp $(CORE)
HEADERS := challenge.hpp selection.hpp

.PHONY: all clean debug test test-unit test-cli test-full stress sanitize

all: FlawRSA

FlawRSA: $(SOURCES) $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(COMMON_FLAGS) $(CXXFLAGS) -O3 $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

debug: FlawRSA-debug

FlawRSA-debug: $(SOURCES) $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(COMMON_FLAGS) $(CXXFLAGS) -O0 -g3 $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

FlawRSA-tests: tests/unit.cpp $(CORE) $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(COMMON_FLAGS) $(CXXFLAGS) -O3 tests/unit.cpp $(CORE) $(LDFLAGS) $(LDLIBS) -o $@

FlawRSA-test-cli: main.cpp rsa.cpp tests/mock_factordb.cpp $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(COMMON_FLAGS) $(CXXFLAGS) -O3 main.cpp rsa.cpp tests/mock_factordb.cpp $(LDFLAGS) $(LDLIBS) -o $@

test: test-unit test-cli

test-unit: FlawRSA-tests
	./FlawRSA-tests

test-cli: FlawRSA-test-cli
	$(PYTHON) tests/test_cli.py ./FlawRSA-test-cli

test-full: FlawRSA-test-cli
	$(PYTHON) tests/test_cli.py ./FlawRSA-test-cli --full

stress: FlawRSA-tests
	./FlawRSA-tests --stress $(STRESS_ROUNDS)

FlawRSA-tests-sanitize: tests/unit.cpp $(CORE) $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(COMMON_FLAGS) $(CXXFLAGS) $(SAN_FLAGS) tests/unit.cpp $(CORE) $(LDFLAGS) $(LDLIBS) -o $@

FlawRSA-test-cli-sanitize: main.cpp rsa.cpp tests/mock_factordb.cpp $(HEADERS) Makefile
	$(CXX) $(CPPFLAGS) $(COMMON_FLAGS) $(CXXFLAGS) $(SAN_FLAGS) main.cpp rsa.cpp tests/mock_factordb.cpp $(LDFLAGS) $(LDLIBS) -o $@

sanitize: FlawRSA-tests-sanitize FlawRSA-test-cli-sanitize
	./FlawRSA-tests-sanitize
	$(PYTHON) tests/test_cli.py ./FlawRSA-test-cli-sanitize

clean:
	rm -f FlawRSA FlawRSA-debug FlawRSA-tests FlawRSA-test-cli FlawRSA-tests-sanitize FlawRSA-test-cli-sanitize
