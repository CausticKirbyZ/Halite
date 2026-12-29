# Thin wrapper around CMake for the Qt client; see README.md for details.
# The root Makefile calls this via `make -C client`.

BUILD_DIR := build

.PHONY: all build clean

all: build

build:
	cmake -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release
	cmake --build $(BUILD_DIR) -j

# Drop every CMake tree (build, build-debug, build-headless, ...) — they are
# all regenerable; .gitignore's client/build* covers the same set.
clean:
	rm -rf build*