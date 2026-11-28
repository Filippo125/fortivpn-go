SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

ROOT_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD_ROOT ?= $(ROOT_DIR)/.local/ipsec

STRONGSWAN_VERSION := 5.9.14
STRONGSWAN_SHA256 := 728027ddda4cb34c67c4cec97d3ddb8c274edfbabdaeecf7e74693b54fc33678
STRONGSWAN_URL := https://download.strongswan.org/strongswan-$(STRONGSWAN_VERSION).tar.bz2
STRONGSWAN_ARCHIVE := $(BUILD_ROOT)/strongswan-$(STRONGSWAN_VERSION).tar.bz2
STRONGSWAN_SOURCE := $(BUILD_ROOT)/strongswan-$(STRONGSWAN_VERSION)
STRONGSWAN_VERIFIED := $(STRONGSWAN_ARCHIVE).verified
STRONGSWAN_EXTRACTED := $(STRONGSWAN_SOURCE)/.fortivpn-extracted
STRONGSWAN_PATCHED := $(STRONGSWAN_SOURCE)/.fortivpn-patched

RUNTIME_DIR ?= $(BUILD_ROOT)/runtime
RUNTIME_STAMP := $(RUNTIME_DIR)/.fortivpn-built
FORTIVPN_BIN ?= $(BUILD_ROOT)/fortivpn
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null || true)

PATCH_SCRIPT := $(ROOT_DIR)/scripts/patch-ipsec-macos.sh
BUILD_SCRIPT := $(ROOT_DIR)/scripts/build-ipsec-macos.sh
PATCHES := $(sort $(wildcard $(ROOT_DIR)/patches/strongswan/*.patch))
GO_SOURCES := $(shell find $(ROOT_DIR)/cmd $(ROOT_DIR)/internal -type f -name '*.go' -print)

.DEFAULT_GOAL := macos-ipsec

.PHONY: help macos-ipsec check-macos-prerequisites test

help:
	@printf '%s\n' \
	  'make macos-ipsec  Scarica, verifica, patcha e compila fortivpn + strongSwan per macOS' \
	  'make test         Esegue i test Go con il race detector' \
	  '' \
	  'Variabili opzionali:' \
	  '  BUILD_ROOT=/percorso/privato   Directory di lavoro e output' \
	  '  OPENSSL_PREFIX=/percorso       Prefisso di OpenSSL 3' \
	  '  RUNTIME_DIR=/percorso          Destinazione del runtime strongSwan' \
	  '  FORTIVPN_BIN=/percorso/file    Destinazione del client Go'

macos-ipsec: check-macos-prerequisites $(RUNTIME_STAMP) $(FORTIVPN_BIN)
	@printf '\nBuild macOS completata:\n  client:  %s\n  runtime: %s\n' \
	  '$(FORTIVPN_BIN)' '$(RUNTIME_DIR)'

check-macos-prerequisites:
	@[[ "$$(uname -s)" == Darwin ]] || { echo 'La build macOS richiede macOS.' >&2; exit 1; }
	@for tool in curl shasum tar patch go make cc; do \
	  command -v "$$tool" >/dev/null 2>&1 || { echo "Comando richiesto non trovato: $$tool" >&2; exit 1; }; \
	done
	@xcode-select -p >/dev/null 2>&1 || { echo 'Installare gli Apple Command Line Tools con: xcode-select --install' >&2; exit 1; }
	@[[ -n '$(OPENSSL_PREFIX)' && -f '$(OPENSSL_PREFIX)/include/openssl/ssl.h' ]] || { \
	  echo 'OpenSSL 3 non trovato. Installarlo o impostare OPENSSL_PREFIX.' >&2; exit 1; \
	}
	@[[ '$(BUILD_ROOT)' =~ ^[a-zA-Z0-9_./-]+$$ ]] || { \
	  echo 'BUILD_ROOT può contenere solo lettere, numeri, _, ., / e -.' >&2; exit 1; \
	}
	@mkdir -p '$(BUILD_ROOT)'

$(STRONGSWAN_ARCHIVE): | check-macos-prerequisites
	@temporary='$@.download'; \
	trap 'rm -f -- "$$temporary"' EXIT; \
	if ! curl --fail --location --retry 3 --output "$$temporary" '$(STRONGSWAN_URL)'; then \
	  echo 'Download di strongSwan non riuscito.' >&2; exit 1; \
	fi; \
	mv -- "$$temporary" '$@'; \
	trap - EXIT

$(STRONGSWAN_VERIFIED): $(STRONGSWAN_ARCHIVE)
	@actual="$$(shasum -a 256 '$<' | awk '{print $$1}')"; \
	[[ "$$actual" == '$(STRONGSWAN_SHA256)' ]] || { \
	  echo "SHA-256 strongSwan non valido: $$actual" >&2; exit 1; \
	}; \
	touch '$@'

$(STRONGSWAN_EXTRACTED): $(STRONGSWAN_VERIFIED)
	@if [[ ! -d '$(STRONGSWAN_SOURCE)' ]]; then \
	  tar -xjf '$(STRONGSWAN_ARCHIVE)' -C '$(BUILD_ROOT)'; \
	fi
	@[[ -x '$(STRONGSWAN_SOURCE)/configure' ]] || { \
	  echo 'Directory sorgente strongSwan incompleta; rimuoverla e riprovare.' >&2; exit 1; \
	}
	@touch '$@'

$(STRONGSWAN_PATCHED): $(STRONGSWAN_EXTRACTED) $(PATCH_SCRIPT) $(PATCHES)
	@'$(PATCH_SCRIPT)' '$(STRONGSWAN_SOURCE)'
	@touch '$@'

$(RUNTIME_STAMP): $(STRONGSWAN_PATCHED) $(BUILD_SCRIPT)
	@OPENSSL_PREFIX='$(OPENSSL_PREFIX)' '$(BUILD_SCRIPT)' \
	  '$(STRONGSWAN_SOURCE)' '$(RUNTIME_DIR)'
	@touch '$@'

$(FORTIVPN_BIN): go.mod go.sum $(GO_SOURCES) | check-macos-prerequisites
	@mkdir -p '$(@D)'
	@go build -trimpath -o '$@' ./cmd/fortivpn

test:
	@go test -race ./...
