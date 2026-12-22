# Thin wrapper around the Crystal toolchain; see README.md for details.
# The root Makefile calls this via `make -C server`.

BIN := bin/halite

.PHONY: all build spec clean

all: build

# Fresh clones need the shards fetched first; lib/ is gitignored.
# crystal build does not create the output's parent directory.
build:
	[ -d lib ] || shards install
	mkdir -p $(dir $(BIN))
	crystal build -p src/halite.cr -o $(BIN)

spec:
	crystal spec

clean:
	if [ -d ./bin ]; then rm -rf bin; fi 
	if [ -d ./lib ]; then rm -rf lib; fi 
	find . -name "*.db" -delete
	find -type f -name "shard.lock" -delete
 
	
	