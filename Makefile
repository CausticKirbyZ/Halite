# Convenience wrapper around the per-component Makefiles.
#
#   make all       build the server and the operator client (default)
#   make test      run the server's spec suite
#   make implant   cross-build the Windows implant (requires mingw-w64)
#   make clean     remove all build artifacts
#
# Each component can also be built on its own: make -C server, etc.

.PHONY: all server client implant test clean

all: server client

server:
	$(MAKE) -C server

client:
	$(MAKE) -C client

implant:
	$(MAKE) -C implant

test:
	$(MAKE) -C server spec

clean:
	$(MAKE) -C server clean
	$(MAKE) -C client clean
	$(MAKE) -C implant clean
	if [ -d ./payloads ]; then rm -rf ./payloads; fi 
	if [ -d ./client/payloads ]; then rm -rf ./client/payloads; fi
	if [ -f halite.exe ]; then rm halite.exe; fi 
	if [ -f geode.exe ]; then rm geode.exe; fi 
	if [ -f halite.db ]; then rm halite.db; fi 
	if [ -f halite.db-wal ]; then rm halite.db-wal; fi 
	if [ -f halite.db-shm ]; then rm halite.db-shm; fi 