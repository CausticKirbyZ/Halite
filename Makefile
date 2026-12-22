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
	if [ -f new_c2.exe ]; then rm new_c2.exe; fi 
	if [ -f newc2.exe ]; then rm newc2.exe; fi 
	if [ -f new_c2.db ]; then rm new_c2.db; fi 
	if [ -f new_c2.db-wal ]; then rm new_c2.db-wal; fi 
	if [ -f new_c2.db-shm ]; then rm new_c2.db-shm; fi 