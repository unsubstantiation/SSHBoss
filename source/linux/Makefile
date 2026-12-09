# Convenience wrapper for the native Tauri desktop application.
TOP := ../..
CARGO ?= cargo
NPM ?= npm
PREFIX ?= $(HOME)/.local
.PHONY: all check clean install
all:
	cd $(TOP) && $(NPM) --prefix ui ci --no-audit --no-fund
	cd $(TOP) && $(NPM) --prefix ui run build
	cd $(TOP) && $(CARGO) build --locked --release -p sshboss-tauri --features native-shell -p sshboss-xtask
check:
	cd $(TOP) && $(CARGO) test --locked --workspace --all-targets
	cd $(TOP) && $(NPM) --prefix ui test
install: all
	install -d "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/share/applications" "$(DESTDIR)$(PREFIX)/share/pixmaps" "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps"
	install -m 0755 "$(TOP)/target/release/sshboss-gui" "$(DESTDIR)$(PREFIX)/bin/sshboss-gui"
	"$(TOP)/target/release/sshboss-xtask" install-desktop-entry --prefix "$(PREFIX)" --destdir "$(DESTDIR)" --template "$(TOP)/debian/sshboss.desktop"
	install -m 0644 "$(TOP)/debian/sshboss.png" "$(DESTDIR)$(PREFIX)/share/pixmaps/sshboss.png"
	install -m 0644 "$(TOP)/debian/sshboss.svg" "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/sshboss.svg"
clean:
	cd $(TOP) && $(CARGO) clean
