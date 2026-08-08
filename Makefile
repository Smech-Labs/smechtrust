NAME    := ca-trust
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
DISTDIR := $(NAME)-$(VERSION)
TARBALL := $(DISTDIR).tar.gz

PREFIX  ?= /usr
BINDIR  ?= $(PREFIX)/bin
MANDIR  ?= $(PREFIX)/share/man
DOCDIR  ?= $(PREFIX)/share/doc/$(NAME)

INSTALL ?= install

# Only needed to *regenerate* man pages, never to build or install them.
MD2MAN       ?= pandoc
# -smart: this tree is ASCII, so `--` must stay two hyphens and an apostrophe
# must stay an apostrophe, not become an en dash and a right single quote.
MD2MAN_FLAGS ?= -s -t man -f markdown-smart

MANPAGES := man/$(NAME).8

# Reproducible builds: pin the tarball timestamp to the last commit unless the
# caller overrides it.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
export SOURCE_DATE_EPOCH

.PHONY: build test man man-check man-read install dist distcheck clean

build:
	cargo build --release --locked

test:
	cargo test --locked

# --- man pages --------------------------------------------------------------
#
# Authored in markdown, and the rendered roff is committed alongside it. So
# building, testing and packaging need no markdown converter at all -- only
# whoever edits a page does, and only then.
#
#   pandoc      correct, but 200MB of Haskell for one file
#   go-md2man   correct, 3MB of Go            make man MD2MAN=go-md2man

man:
	@command -v $(MD2MAN) >/dev/null 2>&1 || { \
		echo "$(MD2MAN) not found. It is only needed to regenerate man pages;" >&2; \
		echo "the rendered pages are committed, so builds do not require it." >&2; \
		exit 1; }
	@for p in $(MANPAGES); do \
		echo "$(MD2MAN) $$p.md -> $$p"; \
		if [ "$(MD2MAN)" = "go-md2man" ]; then \
			$(MD2MAN) -in $$p.md -out $$p || exit 1; \
		else \
			$(MD2MAN) $(MD2MAN_FLAGS) $$p.md -o $$p || exit 1; \
		fi; \
	done

# Fail if the committed roff no longer matches the markdown it came from --
# the failure mode of committing generated files is forgetting to regenerate.
man-check:
	@command -v $(MD2MAN) >/dev/null 2>&1 || { echo "skipping: $(MD2MAN) not found"; exit 0; }
	@tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' EXIT; \
	for p in $(MANPAGES); do \
		$(MD2MAN) $(MD2MAN_FLAGS) $$p.md -o "$$tmp/$$(basename $$p)" || exit 1; \
		diff -u "$$p" "$$tmp/$$(basename $$p)" || { \
			echo "$$p is stale; run: make man" >&2; exit 1; }; \
	done; \
	echo "man pages are in sync with their markdown"

# Read them before shipping them.
man-read:
	@for p in $(MANPAGES); do man -l $$p || exit 1; done

# --- install ----------------------------------------------------------------

install: build
	$(INSTALL) -D -m 0755 target/release/$(NAME) $(DESTDIR)$(BINDIR)/$(NAME)
	@for f in $(MANPAGES); do \
		sec=$${f##*.}; \
		$(INSTALL) -D -m 0644 "$$f" \
			$(DESTDIR)$(MANDIR)/man$$sec/$${f#man/} || exit 1; \
	done
	$(INSTALL) -D -m 0644 README.md $(DESTDIR)$(DOCDIR)/README.md
	$(INSTALL) -D -m 0644 LICENSE $(DESTDIR)$(DOCDIR)/LICENSE

# --- dist -------------------------------------------------------------------

# Source tarball with every dependency vendored, so it builds with no network.
# Makefile and man/ ride along so a packager can `make install` from it.
dist: test
	rm -rf vendor .cargo $(TARBALL)
	mkdir -p .cargo
	cargo vendor --locked vendor > .cargo/config.toml
	cargo build --offline --locked
	tar --sort=name \
	    --mtime="@$(SOURCE_DATE_EPOCH)" \
	    --owner=0 --group=0 --numeric-owner \
	    --transform 's,^,$(DISTDIR)/,' \
	    -cf - Cargo.toml Cargo.lock Makefile src tests man README.md LICENSE SECURITY.md .cargo vendor \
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
