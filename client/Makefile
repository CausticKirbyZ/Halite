# Thin wrapper around CMake for the Qt client; see README.md for details.
# The root Makefile calls this via `make -C client`.

BUILD_DIR := build

.PHONY: all build clean

all: build

build:
	cmake -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release
	cmake --build $(BUILD_DIR) -j

clean:
	rm -rf $(BUILD_DIR)