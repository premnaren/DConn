# Third-Party Notices

DConn builds upon open-source foundations and Apple platform cryptography frameworks.
All original license notices from referenced upstream components are preserved below.

---

## 1. BitChat (Permissionless Tech)

- **Repository:** https://github.com/permissionlesstech/bitchat
- **Pinned Reference Commit:** `18cfe41e06418dd5aec1818c29a17c765a8dd5de` (preserved untouched on Git branch `bitchat-reference`)
- **License:** The Unlicense (Public Domain)

```text
This is free and unencumbered software released into the public domain.

Anyone is free to copy, modify, publish, use, compile, sell, or
distribute this software, either in source code form or as a compiled
binary, for any purpose, commercial or non-commercial, and by any
means.

In jurisdictions that recognize copyright laws, the author or authors
of this software dedicate any and all copyright interest in the
software to the public domain. We make this dedication for the benefit
of the public at large and to the detriment of our heirs and
successors. We intend this dedication to be an overt act of
relinquishment in perpetuity of all present and future rights to this
software under copyright law.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.

For more information, please refer to <https://unlicense.org>
```

---

## 2. libsecp256k1 (Referenced in `bitchat-reference` only; not linked in DConn BLE Core)

If optional Nostr bridging (`BitSecp256k1` / `BitNostrCore`) is ever enabled in a future optional module, the vendored `bitcoin-core/secp256k1` sources carry the MIT License (`localPackages/BitSecp256k1/Sources/CLibSecp256k1/COPYING` on branch `bitchat-reference`):

```text
Copyright (c) 2013 Pieter Wuille

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.
```

---

## 3. Excluded Upstream Components

DConn's offline-first BLE mesh core deliberately excludes:
- **Arti / Tor (`localPackages/Arti`)** — Apache-2.0 / MIT Rust Tor client; not needed for offline BLE mesh operation.
- **BitChat Push Gateway (`push-gateway/`)** — Server-side APNs relay; excluded to uphold zero mandatory centralized infrastructure.
- **BitNostrCore / Cashu / Blossom** — Internet-dependent protocols; excluded from the DConn core architecture.
