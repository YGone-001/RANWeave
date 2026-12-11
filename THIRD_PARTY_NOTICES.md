# Third-party notices

RANWeave vendors third-party components under `src/ext/`. Their copyright and
license notices are retained in the component files and in the complete license
texts below. This file is an inventory, not a replacement for those notices.

| Component | License | Full text / notice |
|---|---|---|
| doctest | MIT | `src/ext/doctest/LICENSE.txt` |
| doctest CMake scripts | BSD-3-Clause | `src/ext/doctest/LICENSE-CMAKE-BSD-3.txt` |
| spdlog | MIT | `src/ext/spdlog/LICENSE` |
| fmt bundled with spdlog | MIT | `src/ext/spdlog/fmt/bundled/LICENSE.rst` |
| yaml-cpp | MIT | `src/ext/yaml-cpp/LICENSE` |
| micro-ecc | BSD-2-Clause | `src/ext/micro-ecc/LICENSE` |
| compact25519 / c25519 | Public domain | `src/ext/compact25519/LICENSE` |
| crypt-ext OpenSSL cmac | Apache-2.0 | `src/ext/crypt-ext/LICENSE-APACHE-2.0` |
| crypt-ext hmac-sha256 / apicheck | MIT | `src/ext/crypt-ext/LICENSE-MIT` |
| crypt-ext Milenage | BSD-3-Clause (selected; upstream dual GPL-2.0/BSD) | `src/ext/crypt-ext/LICENSE-MILENAGE-BSD` |
| crypt-ext tiny-AES-c | Public domain / Unlicense | `src/ext/crypt-ext/LICENSE-TINY-AES-PUBLIC-DOMAIN` |
| crypt-ext sha256 / x963kdf / rotate-bits | Public domain | `src/ext/crypt-ext/LICENSE-PUBLIC-DOMAIN` |

The main tree is used internally and non-commercially; it does not carry a
project-level license file. Third-party terms remain in force for their
components. See `docs/architecture/source-provenance-and-licensing.md`.

srsRAN 4G reference material and test fixtures are not vendored in `src/ext`;
their AGPL-3.0-or-later attribution is retained in the referring source and
documentation.
