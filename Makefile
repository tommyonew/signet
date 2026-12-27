SIMULATOR ?= iPhone 17
export SIMULATOR

.PHONY: help test simulator-off

help:
	@echo "make test           run every test on the $(SIMULATOR) simulator"
	@echo "make simulator-off  shut that simulator down"

test:
	@scripts/test

simulator-off:
	@id="$$(scripts/simulator-id "$(SIMULATOR)")" || exit 1; \
	if scripts/limit 60 xcrun simctl list devices booted | grep -q "$$id"; then \
		scripts/limit 60 xcrun simctl shutdown "$$id"; \
	fi
