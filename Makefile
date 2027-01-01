RUST_TOOLCHAIN_NIGHTLY = nightly-2026-01-22
SOLANA_CLI_VERSION = v4.0.0-beta.7

nightly = +${RUST_TOOLCHAIN_NIGHTLY}

# zk-sdk's `baby_jubjub_backend` feature is non-additive and refuses to compile unless the
# top-level build opts in with this cfg (see zk-sdk/src/curve/mod.rs). The cfg has no effect
# unless that feature is enabled, so set it for every target, including the `--all-features`
# and feature-powerset runs.
UNSTABLE_CFG = --cfg zk_sdk_unstable_baby_jubjub
export RUSTFLAGS := $(strip $(RUSTFLAGS) $(UNSTABLE_CFG))
export RUSTDOCFLAGS := $(strip $(RUSTDOCFLAGS) $(UNSTABLE_CFG))

make-path = $1

rust-toolchain-nightly:
	@echo ${RUST_TOOLCHAIN_NIGHTLY}

solana-cli-version:
	@echo ${SOLANA_CLI_VERSION}

cargo-nightly:
	cargo $(nightly) $(ARGS)

audit:
	cargo audit \
			--ignore RUSTSEC-2022-0093 \
			--ignore RUSTSEC-2024-0421 \
			--ignore RUSTSEC-2024-0344 \
			$(ARGS)

spellcheck:
	cargo spellcheck --code 1 $(ARGS)

# Some features (e.g. zk-sdk's `baby_jubjub_backend`) swap out the default
# implementation rather than adding to it, so `--all-features` alone would leave
# the default build unchecked. Lint, document and doctest both configurations.
FEATURE_SETS = "" "--all-features"

clippy-%:
	for features in $(FEATURE_SETS); do \
		cargo $(nightly) clippy --manifest-path $(call make-path,$*)/Cargo.toml \
			--all-targets \
			$$features \
			-- \
			--deny=warnings \
			--deny=clippy::default_trait_access \
			--deny=clippy::arithmetic_side_effects \
			--deny=clippy::manual_let_else \
			--deny=clippy::used_underscore_binding $(ARGS) || exit 1; \
	done

format-check-%:
	cargo $(nightly) fmt --check --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

powerset-%:
	cargo $(nightly) hack check --feature-powerset --all-targets --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

check-no-std-alloc-%:
	cargo $(nightly) hack check \
		--target bpfel-unknown-none \
		--each-feature \
		--manifest-path $(call make-path,$*)/Cargo.toml \
		-Zbuild-std=alloc,core \
		$(ARGS)

semver-check-%:
	cargo semver-checks --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

shellcheck:
	git ls-files -- '*.sh' | xargs shellcheck --color=always --external-sources --shell=bash $(ARGS)

sort-check:
	cargo $(nightly) sort --workspace --check $(ARGS)

bench-%:
	cargo $(nightly) bench --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

format-rust:
	cargo $(nightly) fmt --all $(ARGS)

build-sbf-%:
	cargo build-sbf --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

build-wasm-js-node-%:
	wasm-pack build --target nodejs --out-dir dist/node --out-name index $(call make-path,$*)

build-wasm-js-%:
	make build-wasm-js-node-$*
	wasm-pack build --target web --out-dir dist/web --out-name index $(call make-path,$*)
	wasm-pack build --target bundler --out-dir dist/bundler --out-name index $(call make-path,$*)
	# Remove wasm-pack's generated `.gitignore` files; npm honours them when
	# packing and would strip the build output from the published tarball.
	find $(call make-path,$*)/dist -name .gitignore -exec rm -f {} +

# wasm-bindgen-test-runner fails a headless run once WASM_BINDGEN_TEST_TIMEOUT
# (default 20s) is used up, and the browser suite can take longer than that on
# slower CI runners.
test-wasm-js-%:
	wasm-pack test --node $(call make-path,$*) $(ARGS)
	WASM_BINDGEN_TEST_TIMEOUT=120 wasm-pack test --headless --firefox $(call make-path,$*) --features test-browser $(ARGS)
	WASM_BINDGEN_TEST_TIMEOUT=120 wasm-pack test --headless --chrome $(call make-path,$*) --features test-browser $(ARGS)
	pnpm i --dir $(call make-path,$*)/examples/node-integration && pnpm test --dir $(call make-path,$*)/examples/node-integration
	pnpm i --dir $(call make-path,$*)/examples/node-esm-integration && pnpm test --dir $(call make-path,$*)/examples/node-esm-integration
	pnpm i --dir $(call make-path,$*)/examples/web-integration && \
		pnpm i --dir $(call make-path,$*)/examples/vite-integration && \
		pnpm i --dir $(call make-path,$*)/examples/webpack-integration && \
		pnpm exec playwright install --with-deps && \
		pnpm exec playwright test --config $(call make-path,$*)/examples/playwright.config.js

build-wasm-%:
	cargo build --target wasm32-unknown-unknown --manifest-path $(call make-path,$*)/Cargo.toml --all-features $(ARGS)

build-doc-%:
	for features in $(FEATURE_SETS); do \
		RUSTDOCFLAGS="$$RUSTDOCFLAGS --cfg docsrs -D warnings" cargo $(nightly) doc $$features --no-deps --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS) || exit 1; \
	done

test-doc-%:
	for features in $(FEATURE_SETS); do \
		cargo $(nightly) test --doc $$features --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS) || exit 1; \
	done

format-check-js-zk-sdk-wasm-js:
	@echo "No JS format check needed for zk-sdk-wasm-js"

lint-js-zk-sdk-wasm-js:
	@echo "No JS lint needed for zk-sdk-wasm-js"

test-js-zk-sdk-wasm-js:
	make build-wasm-js-zk-sdk-wasm-js
	make test-wasm-js-zk-sdk-wasm-js

format-check-js-%:
	cd $(call make-path,$*) && pnpm install && pnpm format $(ARGS)

lint-js-%:
	cd $(call make-path,$*) && pnpm install && pnpm lint $(ARGS)

test-js-clients-js: build-wasm-js-node-zk-sdk-wasm-js
	make restart-test-validator
	cd $(call make-path,clients-js) && pnpm install && pnpm build && pnpm test $(ARGS)
	make stop-test-validator

test-js-%:
	make restart-test-validator
	cd $(call make-path,$*) && pnpm install && pnpm build && pnpm test $(ARGS)
	make stop-test-validator

test-%:
	SBF_OUT_DIR=$(PWD)/target/deploy cargo $(nightly) test --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

restart-test-validator:
	./scripts/restart-test-validator.sh

stop-test-validator:
	pkill -f solana-test-validator

generate-clients:
	exit 0

# Helpers for publishing
tag-name = $(lastword $(subst /, ,$(call make-path,$1)))
preid-arg = $(subst pre,--preid $2,$(findstring pre,$1))
package-version = $(subst ",,$(shell jq -r '.version' $(call make-path,$1)/package.json))
crate-version = $(subst ",,$(shell toml get $(call make-path,$1)/Cargo.toml package.version))

git-tag-js-%:
	@echo "$(call tag-name,$*)@v$(call package-version,$*)"

publish-js-%:
	cd "$(call make-path,$*)" && pnpm install && pnpm version $(LEVEL) --no-git-tag-version  $(call preid-arg,$(LEVEL),$(TAG)) && pnpm publish --no-git-checks --tag $(TAG)

git-tag-rust-%:
	@echo "$(call tag-name,$*)@v$(call crate-version,$*)"

publish-rust-%:
	cd "$(call make-path,$*)" && cargo release $(LEVEL) --tag-name "$(call tag-name,$*)@v{{version}}" --execute --no-confirm --dependent-version fix

publish-rust-dry-run-%:
	cd "$(call make-path,$*)" && cargo release $(LEVEL) --tag-name "$(call tag-name,$*)@v{{version}}"
