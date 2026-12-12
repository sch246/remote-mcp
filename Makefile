# Edit src/*.py only. The tracked root CLI is the standalone distribution.
.PHONY: check build sync verify
check: build
	cmp dist/rmcp.py rmcp.py
build:
	python3 src/build.py
sync: build
	install -m 755 dist/rmcp.py rmcp.py.new
	mv -f rmcp.py.new rmcp.py
verify: check
	python3 src/verify.py
