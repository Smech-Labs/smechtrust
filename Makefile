NAME    := ca-trust
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
DISTDIR := $(NAME)-$(VERSION)
TARBALL := $(DISTDIR).tar.gz

# Reproducible builds: pin the tarball timestamp to the last commit unless the
# caller overrides it.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
export SOURCE_DATE_EPOCH

.PHONY: build test dist distcheck clean

build:
	cargo build --release --locked

test:
	cargo test --locked

# Source tarball with every dependency vendored, so it builds with no network.
dist: test
	rm -rf vendor .cargo $(TARBALL)
	mkdir -p .cargo
	cargo vendor --locked vendor > .cargo/config.toml
	cargo build --offline --locked
	tar --sort=name \
	    --mtime="@$(SOURCE_DATE_EPOCH)" \
	    --owner=0 --group=0 --numeric-owner \
	    --transform 's,^,$(DISTDIR)/,' \
	    -cf - Cargo.toml Cargo.lock src tests README.md LICENSE SECURITY.md .cargo vendor \
	  | gzip -n > $(TARBALL)
	sha256sum $(TARBALL)

# Unpack the tarball in a clean dir and build it offline, the way a packager will.
distcheck: dist
	rm -rf $(DISTDIR)
	tar xf $(TARBALL)
	cd $(DISTDIR) && cargo build --offline --locked && cargo test --offline --locked
	rm -rf $(DISTDIR)
	@echo "distcheck OK: $(TARBALL) builds and tests offline"

clean:
	cargo clean
	rm -rf vendor .cargo $(NAME)-*.tar.gz $(DISTDIR)
