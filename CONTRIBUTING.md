# Contributing to Kairos Rails R4 (Java 21 & 8-Language Conformance Suite)

Thank you for your interest in contributing to **Kairos Rails R4**!

## License & Developer Certificate of Origin

All contributions are licensed under the **MIT License** (`SPDX-License-Identifier: MIT`). By submitting a pull request or patch, you certify that you have the right to submit the work under the MIT License and that it contains no third-party closed-source code or secrets.

Every source file MUST include an SPDX header:
- Java / TypeScript / JavaScript / Go / C11 / C++20: `// SPDX-License-Identifier: MIT` (or block comment)
- Rust: `//! SPDX-License-Identifier: MIT`
- Python / Shell / Makefile / Dockerfile: `# SPDX-License-Identifier: MIT`

## Engineering Standards

1. **Zero External Runtime Dependencies**: All 8 implementations (Java 21, TypeScript, JavaScript ESM, ISO C11, C++20, Go, Rust, and Python 3) MUST compile and run using standard libraries only.
2. **Strict Compiler Hygiene**:
   - Java 21: `javac --release 21 -Xlint:all -Werror`
   - ISO C11: `cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined`
   - C++20: `c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined`
   - Rust: `rustc -O -D warnings` and `rustc --test -D warnings`
   - Go: `go vet ./...`, `go test -race -count=1 ./...`, and `go run .`
   - TypeScript & JavaScript (ESM): `node --test` on Node 22+ (JS package supports Node 20+)
   - Python 3: `python3 -m unittest discover -s conformance/python -v` (stdlib only, Python 3.9+)
3. **8-Language Bit-for-Bit Conformance**: Any behavioral change to `AdaptiveAuditEngine`, `StakedProbationTree`, `SybilInvariantDemurrage`, or deterministic SHA-256 sampling MUST be mirrored across all 8 languages, updated in `conformance/vectors/kairos_r4_vectors.json`, and pass `bash scripts/verify_all.sh` with a `0`-byte `diff -u` across all 8 outputs.
4. **Adversarial Regression Tests**: Every bug fix or security hardening patch MUST include a dedicated failing-before / passing-after regression test.

## Running Full Local Verification

```bash
bash scripts/verify_all.sh
```
