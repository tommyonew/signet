SIMULATOR ?= iPhone 17
export SIMULATOR

.PHONY: help test simulator-off

help:
	@echo "make test           run every test on the $(SIMULATOR) simulator"
	@echo "make simulator-off  shut that simulator down"

test:
	@scripts/test

simulator-off:
	@id="$$(scripts/simulator-id "$(SIMULATOR)")" && \
		scripts/limit 60 xcrun simctl shutdown "$$id" 2>/dev/null || true
