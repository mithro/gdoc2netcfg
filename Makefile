VENV := .venv
VENV_BIN := $(VENV)/bin
OUTPUT_DIR := out

# uv builds/syncs the venv. Resolve it to an absolute path: root's
# non-interactive PATH frequently omits uv's install dir (/usr/local/bin,
# ~/.local/bin), which would otherwise break `sudo make deploy` with
# "uv: No such file or directory". Falls back to bare `uv`; override with
# `make UV=/path/to/uv`.
UV ?= $(firstword $(shell command -v uv) $(wildcard /usr/local/bin/uv) $(wildcard $(HOME)/.local/bin/uv) uv)

# Create venv and install project with dev dependencies.
# Re-runs when pyproject.toml or uv.lock change.
$(VENV)/.stamp: pyproject.toml uv.lock
	$(UV) sync --dev
	touch $@

.PHONY: help
help: $(VENV)/.stamp ## Show this help message
	@grep -E '^[a-zA-Z_.-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'
	@echo ""
	@$(VENV_BIN)/gdoc2netcfg --help

.PHONY: setup
setup: $(VENV)/.stamp ## Create local development virtualenv

.PHONY: run
run: $(VENV)/.stamp ## Run gdoc2netcfg (use ARGS= for subcommands)
	$(VENV_BIN)/gdoc2netcfg $(ARGS)

.PHONY: generate
generate: $(VENV)/.stamp fetch ## Generate configs into out/ (use ARGS= for specific generators)
	rm -rf $(OUTPUT_DIR)
	$(VENV_BIN)/gdoc2netcfg generate --output-dir $(OUTPUT_DIR) $(ARGS)

.PHONY: fetch
fetch: $(VENV)/.stamp ## Download CSVs from Google Sheets
	$(VENV_BIN)/gdoc2netcfg fetch

.PHONY: reachability
reachability: $(VENV)/.stamp ## Ping all hosts and report which are up/down
	$(VENV_BIN)/gdoc2netcfg reachability $(ARGS)

.PHONY: scan
scan: $(VENV)/.stamp ## Run reachability check then all network scans
	@echo "=== reachability ==="
	$(VENV_BIN)/gdoc2netcfg reachability
	@echo ""
	@echo "=== sshfp ==="
	$(VENV_BIN)/gdoc2netcfg sshfp
	@echo ""
	@echo "=== ssl-certs ==="
	$(VENV_BIN)/gdoc2netcfg ssl-certs
	@echo ""
	@echo "=== snmp ==="
	$(VENV_BIN)/gdoc2netcfg snmp
	@echo ""
	@echo "=== bmc-firmware ==="
	$(VENV_BIN)/gdoc2netcfg bmc-firmware
	@echo ""
	@echo "=== bridge ==="
	$(VENV_BIN)/gdoc2netcfg bridge

.PHONY: test
test: $(VENV)/.stamp ## Run tests
	$(VENV_BIN)/pytest

.PHONY: lint
lint: $(VENV)/.stamp ## Run linter
	$(VENV_BIN)/ruff check src/ tests/

INSTALL_DIR := /opt/gdoc2netcfg
DNSMASQ_CONF_DIR := /etc/dnsmasq.d

# gdoc2netcfg version that produced the deployed /etc state (for etckeeper commits)
GDOC2NETCFG_VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo unknown)
# Path-scoped etckeeper commit of a deploy. Usage: $(ETCKEEPER_COMMIT) "<msg>" <path>
ETCKEEPER_COMMIT := $(VENV_BIN)/python scripts/etckeeper_commit.py --message

.PHONY: validate
validate: $(VENV)/.stamp ## Validate sheet data (deploys require 0 errors — never --force)
	$(VENV_BIN)/gdoc2netcfg validate

# dns-redesign layout: out/etc mirrors /etc (per-net dnsmasq leaves + pdns
# internal/external views + recursor forward-zones). The dnsmasq@internal /
# @external instances are retired — their deploy targets are gone with them.
DEPLOY_GENERATORS := dnsmasq_leaf dnsmasq_logrotate pdns_internal pdns_external recursor_forward nginx known_hosts

.PHONY: generate-deploy
generate-deploy: $(VENV)/.stamp fetch validate ## Fetch + validate + generate everything `deploy` needs
	rm -rf $(OUTPUT_DIR)
	$(VENV_BIN)/gdoc2netcfg generate $(DEPLOY_GENERATORS) --output-dir $(OUTPUT_DIR)

.PHONY: deploy-dns
deploy-dns: generate-deploy ## Deploy dnsmasq leaves + their logrotate + pdns zones + recursor (diff-aware; run with sudo)
	$(VENV_BIN)/python scripts/deploy_dns.py --out $(OUTPUT_DIR) --version-label "$(GDOC2NETCFG_VERSION)"

# Read-only. Generates into a scratch tree of its own, never $(OUTPUT_DIR) —
# that tree is written BY a deploy, so diffing against it would report a stale
# /etc as clean. Exit 1 means a deploy is pending; cron runs this daily at 05:00.
.PHONY: deploy-check
deploy-check: $(VENV)/.stamp ## Report generated config not yet deployed to /etc (exit 1 if pending)
	$(VENV_BIN)/gdoc2netcfg deploy-check

NGINX_CONF_DIR := /etc/nginx
NGINX_GEN_DIR := $(NGINX_CONF_DIR)/gdoc2netcfg

.PHONY: deploy-nginx
deploy-nginx: generate-deploy ## Generate and deploy nginx configs (run with sudo)
	rm -rf $(NGINX_GEN_DIR)/sites-available $(NGINX_GEN_DIR)/scripts $(NGINX_GEN_DIR)/conf.d $(NGINX_GEN_DIR)/stream.d
	mkdir -p $(NGINX_GEN_DIR)
	cp -r $(OUTPUT_DIR)/nginx/* $(NGINX_GEN_DIR)/
	touch $(NGINX_GEN_DIR)/status.txt && chown www-data:www-data $(NGINX_GEN_DIR)/status.txt
	nginx -t
	systemctl reload nginx
	$(ETCKEEPER_COMMIT) "gdoc2netcfg deploy nginx: $(GDOC2NETCFG_VERSION)" $(NGINX_GEN_DIR)

SSH_KNOWN_HOSTS := /etc/ssh/ssh_known_hosts

.PHONY: deploy-known-hosts
deploy-known-hosts: generate-deploy ## Generate and deploy system-wide SSH known_hosts (run with sudo)
	cp $(OUTPUT_DIR)/known_hosts $(SSH_KNOWN_HOSTS)
	$(ETCKEEPER_COMMIT) "gdoc2netcfg deploy known-hosts: $(GDOC2NETCFG_VERSION)" $(SSH_KNOWN_HOSTS)

LETSENCRYPT_DIR := /etc/letsencrypt

# The cert-creation scripts are a menu, not a schedule: renew-enabled.sh loops
# over certs-enabled/, so nothing here runs on its own. Renewals are driven by
# /etc/letsencrypt/renewal/*.conf via certbot-renew.service, so removing a
# script never affects an existing cert's renewal.
#
# Wipe-and-replace like deploy-nginx: a plain cp leaves scripts for hosts that
# have left the sheet (45 of them had accumulated by 2026-09-12), and a stale
# creation script is how you end up creating a cert for a host that no longer
# exists. etckeeper records the removals.
# Site-conditional: only welland deploys these scripts.  monarto has
# /etc/letsencrypt (certbot runs there) but no certs-available/, so an
# unconditional recipe would die on the cp and take the rest of `make deploy`
# with it — deploy-syslog would never run.  deploy-check already treats a
# missing certs-available/ as "not deployed at this site" rather than drift;
# this keeps the Makefile consistent with that.
.PHONY: deploy-letsencrypt
ifneq ($(wildcard $(LETSENCRYPT_DIR)/certs-available),)
deploy-letsencrypt: $(VENV)/.stamp ## Generate and deploy certbot cert-creation scripts (run with sudo)
	$(VENV_BIN)/gdoc2netcfg generate letsencrypt --output-dir $(OUTPUT_DIR)
	rm -f $(LETSENCRYPT_DIR)/certs-available/*
	cp $(OUTPUT_DIR)/letsencrypt/certs-available/* $(LETSENCRYPT_DIR)/certs-available/
	cp $(OUTPUT_DIR)/letsencrypt/renew-enabled.sh $(LETSENCRYPT_DIR)/renew-enabled.sh
	$(ETCKEEPER_COMMIT) "gdoc2netcfg deploy letsencrypt: $(GDOC2NETCFG_VERSION)" $(LETSENCRYPT_DIR)/certs-available $(LETSENCRYPT_DIR)/renew-enabled.sh
else
deploy-letsencrypt: ## Not deployed at this site (no $(LETSENCRYPT_DIR)/certs-available)
	@echo "skip deploy-letsencrypt: no $(LETSENCRYPT_DIR)/certs-available on this host"
endif

RSYSLOG_REMOTE_CONF := /etc/rsyslog.d/remote-logs.conf
RSYSLOG_REMOTE_NAMES := /etc/rsyslog.d/remote-logs.names.json
LOGROTATE_REMOTE_CONF := /etc/logrotate.d/remote-logs

.PHONY: deploy-syslog
deploy-syslog: $(VENV)/.stamp ## Deploy generated per-net remote syslog + logrotate config (run with sudo)
	$(VENV_BIN)/gdoc2netcfg generate rsyslog --output-dir $(OUTPUT_DIR)
	cp $(OUTPUT_DIR)/etc/rsyslog.d/remote-logs.names.json $(RSYSLOG_REMOTE_NAMES)
	cp $(OUTPUT_DIR)/etc/rsyslog.d/remote-logs.conf $(RSYSLOG_REMOTE_CONF)
	cp $(OUTPUT_DIR)/etc/logrotate.d/remote-logs $(LOGROTATE_REMOTE_CONF)
	rsyslogd -N1
	systemctl restart rsyslog
	$(ETCKEEPER_COMMIT) "gdoc2netcfg deploy syslog: $(GDOC2NETCFG_VERSION)" /etc/rsyslog.d /etc/logrotate.d

# One generated file, /etc/conserver/consoles/gdoc2netcfg.cf: a console per
# ESP32 serial-console adapter in the IoT sheet.  The script does nothing on a
# host with no /etc/conserver/consoles/ (so this is safe in `deploy` at a site
# without conserver), refuses with the exact `#include` line to add by hand
# when the hand-written config does not include the file yet, and runs
# `conserver -S` on the result before `systemctl reload conserver-server`,
# putting the previous file back if that check or the reload fails (so running
# the target again retries all of it).  It never edits the hand-written files
# and never stops or restarts conserver.  Last in `deploy`, so a missing
# include line cannot hold up the other components.
.PHONY: deploy-conserver
deploy-conserver: $(VENV)/.stamp ## Generate and deploy conserver consoles for the ESP32 console adapters (run with sudo)
	$(VENV_BIN)/gdoc2netcfg generate conserver --output-dir $(OUTPUT_DIR)
	$(VENV_BIN)/python scripts/deploy_conserver.py --out $(OUTPUT_DIR) --version-label "$(GDOC2NETCFG_VERSION)"

.PHONY: deploy
deploy: deploy-dns deploy-nginx deploy-known-hosts deploy-letsencrypt deploy-syslog deploy-conserver ## Run all deploy steps (run with sudo)

.PHONY: install
install: ## Install into /opt/gdoc2netcfg
	$(UV) venv $(INSTALL_DIR)
	$(UV) pip install --python $(INSTALL_DIR)/bin/python .

.PHONY: clean
clean: ## Remove generated output
	rm -rf $(OUTPUT_DIR)

.PHONY: dist-clean
dist-clean: clean ## Remove generated output and virtualenv
	rm -rf $(VENV)
