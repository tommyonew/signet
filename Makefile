SIMULATOR ?= iPhone 17
export SIMULATOR

.PHONY: help setup server test drill audit simulator-off

help:
	@echo "make setup          make the test certificates in certs/"
	@echo "make server         start the test server on this Mac, until Ctrl-C"
	@echo "make test           run every test, the app's on the $(SIMULATOR) simulator"
	@echo "make drill          attack the library on that simulator"
	@echo "make audit          search the finished app for the names of the device checks"
	@echo "make simulator-off  shut that simulator down"

setup:
	@scripts/setup

server: setup
	@swift run --package-path Server signet-server --certs "$(CURDIR)/certs"

test:
	@scripts/test

drill:
	@scripts/drill

audit:
	@scripts/audit

simulator-off:
	@id="$$(scripts/simulator-id "$(SIMULATOR)")" || exit 1; \
	if scripts/limit 60 xcrun simctl list devices booted | grep -q "$$id"; then \
		scripts/limit 60 xcrun simctl shutdown "$$id"; \
	fi
