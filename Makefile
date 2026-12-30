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
HOST_OS := $(shell uname -s)
ifeq ($(HOST_OS),Linux)
NATIVE_TARGET := linux-ipsec
OPENSSL_PREFIX ?= /usr
LIBCRYPTO_ARCHIVE ?= $(shell cc -print-file-name=libcrypto.a)
OPENSSL_LICENSE ?= /usr/share/doc/libssl-dev/copyright /usr/share/common-licenses/Apache-2.0
EMBED_DAEMON := $(ROOT_DIR)/internal/ipsec/embedded/charon-linux
NATIVE_TOOLS := readelf strip
BUILD_CGO := 0
else
NATIVE_TARGET := macos-ipsec
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null || true)
LIBCRYPTO_ARCHIVE := $(OPENSSL_PREFIX)/lib/libcrypto.a
OPENSSL_LICENSE := $(OPENSSL_PREFIX)/LICENSE.txt
EMBED_DAEMON := $(ROOT_DIR)/internal/ipsec/embedded/charon
NATIVE_TOOLS := codesign otool strip
BUILD_CGO := 1
endif

PATCH_SCRIPT := $(ROOT_DIR)/scripts/patch-ipsec-macos.sh
BUILD_SCRIPT := $(ROOT_DIR)/scripts/build-ipsec-macos.sh
EMBED_SCRIPT := $(ROOT_DIR)/scripts/build-embedded.sh
PATCHES := $(sort $(wildcard $(ROOT_DIR)/patches/strongswan/*.patch))
GO_SOURCES := $(shell find $(ROOT_DIR)/cmd $(ROOT_DIR)/internal -type f -name '*.go' -print)

.DEFAULT_GOAL := $(NATIVE_TARGET)

.PHONY: help linux-ipsec macos-ipsec macos-ipsec-external check-prerequisites test

help:
	@printf '%s\n' \
	  'make linux-ipsec  Compila il client Linux con strongSwan incorporato' \
	  'make macos-ipsec  Compila il client macOS con strongSwan incorporato' \
	  'make macos-ipsec-external  Compila anche il runtime separato di laboratorio' \
	  'make test         Esegue i test Go con il race detector' \
	  '' \
	  'Variabili opzionali:' \
	  '  BUILD_ROOT=/percorso/privato   Directory di lavoro e output' \
	  '  OPENSSL_PREFIX=/percorso       Prefisso di OpenSSL 3' \
	  '  RUNTIME_DIR=/percorso          Destinazione del runtime strongSwan' \
	  '  FORTIVPN_BIN=/percorso/file    Destinazione del client Go'

$(NATIVE_TARGET): check-prerequisites $(FORTIVPN_BIN) $(BUILD_ROOT)/THIRD-PARTY.txt
	@printf '\nClient $(HOST_OS) con strongSwan incorporato: %s\n' '$(FORTIVPN_BIN)'

ifeq ($(HOST_OS),Linux)
macos-ipsec macos-ipsec-external:
	@echo 'La build macOS richiede macOS.' >&2; exit 1
else
linux-ipsec:
	@echo 'La build Linux richiede Linux.' >&2; exit 1

macos-ipsec-external: macos-ipsec $(RUNTIME_STAMP)
	@printf 'Runtime esterno: %s\n' '$(RUNTIME_DIR)'
endif

check-prerequisites:
	@for tool in curl shasum tar patch go make cc python3 $(NATIVE_TOOLS); do \
	  command -v "$$tool" >/dev/null 2>&1 || { echo "Comando richiesto non trovato: $$tool" >&2; exit 1; }; \
	done
ifeq ($(HOST_OS),Darwin)
	@xcode-select -p >/dev/null 2>&1 || { echo 'Installare gli Apple Command Line Tools con: xcode-select --install' >&2; exit 1; }
endif
	@[[ -n '$(OPENSSL_PREFIX)' && -f '$(OPENSSL_PREFIX)/include/openssl/ssl.h' ]] || { \
	  echo 'OpenSSL 3 non trovato. Installarlo o impostare OPENSSL_PREFIX.' >&2; exit 1; \
	}
	@[[ '$(BUILD_ROOT)' =~ ^[a-zA-Z0-9_./-]+$$ ]] || { \
	  echo 'BUILD_ROOT può contenere solo lettere, numeri, _, ., / e -.' >&2; exit 1; \
	}
	@mkdir -p '$(BUILD_ROOT)'
	@[[ "$$(go env GOOS)" == "$$(uname -s | tr A-Z a-z)" && "$$(go env GOARCH)" == "$$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" ]] || { echo 'Build nativa richiesta.' >&2; exit 1; }

$(STRONGSWAN_ARCHIVE): | check-prerequisites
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

$(BUILD_ROOT)/THIRD-PARTY.txt: $(STRONGSWAN_VERIFIED) $(OPENSSL_LICENSE) Makefile
	@{ \
	  echo 'strongSwan $(STRONGSWAN_VERSION) - $(STRONGSWAN_URL)'; \
	  echo 'Local changes: patches/strongswan and scripts/build-embedded.sh'; \
	  tar -xOf '$(STRONGSWAN_ARCHIVE)' strongswan-$(STRONGSWAN_VERSION)/LICENSE strongswan-$(STRONGSWAN_VERSION)/COPYING; \
	  for file in des/des_crypter md4/md4_hasher; do \
	    tar -xOf '$(STRONGSWAN_ARCHIVE)' "strongswan-$(STRONGSWAN_VERSION)/src/libstrongswan/plugins/$$file.c" | sed -n '1,/^ \*\//p'; \
	  done; \
	  echo 'OpenSSL - https://openssl-library.org/source/'; \
	  grep 'define OPENSSL_VERSION_TEXT' '$(OPENSSL_PREFIX)/include/openssl/opensslv.h'; \
	  cat $(OPENSSL_LICENSE); \
	} > '$@.tmp'
	@mv '$@.tmp' '$@'

$(EMBED_DAEMON): $(STRONGSWAN_ARCHIVE) $(PATCH_SCRIPT) $(PATCHES) $(EMBED_SCRIPT) $(LIBCRYPTO_ARCHIVE) | check-prerequisites
	@[[ "$$(shasum -a 256 '$<' | awk '{print $$1}')" == '$(STRONGSWAN_SHA256)' ]] || { echo 'SHA-256 strongSwan non valido.' >&2; exit 1; }
	@OPENSSL_PREFIX='$(OPENSSL_PREFIX)' LIBCRYPTO_ARCHIVE='$(LIBCRYPTO_ARCHIVE)' '$(EMBED_SCRIPT)' '$<' '$@'

$(FORTIVPN_BIN): go.mod go.sum $(GO_SOURCES) $(EMBED_DAEMON) Makefile | check-prerequisites
	@mkdir -p '$(@D)'
	@CGO_ENABLED=$(BUILD_CGO) go build -trimpath -tags fortivpn_embedded -ldflags="-s -w" -o '$@' ./cmd/fortivpn

test:
	@go test -race ./...
