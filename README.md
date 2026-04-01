# RSA Page

A fully client-side hybrid encryption tool built with **Rust** and **WebAssembly**. No server, no backend, no network requests beyond loading the static files. Everything runs in the browser.

## What it does

RSA Page lets two people exchange encrypted messages over any insecure channel (email, chat, carrier pigeon) using only a web browser.

### Flow

1. **Generate keys** -- Enter a passphrase (or click "Random key-pair"). The same passphrase always produces the same RSA key pair.
2. **Share your public key** -- Give your public key to anyone who wants to send you encrypted messages.
3. **Compose** -- Paste the recipient's public key, write a message, hit Send. The output contains the encrypted message, a digital signature, and your public key for replying.
4. **Inbox** -- Paste a received message, hit Process. It decrypts, verifies the signature, extracts the sender's public key, and offers a Reply button.

### Message format

Outgoing messages look like this:

```
--- BEGIN ENCRYPTED MESSAGE ---
<base64-encoded ciphertext>
--- END ENCRYPTED MESSAGE ---

--- BEGIN SIGNATURE ---
<base64-encoded RSA-PSS-SHA256 signature>
--- END SIGNATURE ---

--- BEGIN SENDER PUBLIC KEY ---
-----BEGIN PUBLIC KEY-----
...
-----END PUBLIC KEY-----
--- END SENDER PUBLIC KEY ---

Fingerprint: AA:BB:CC:DD:...
```

This can be copy-pasted into any medium -- email body, chat message, text file.

## Cryptographic details

### Key derivation

```
passphrase
    |
    v
SHA-256("rsapage-argon2-salt-v1-" || passphrase)  -->  salt (32 bytes)
    |
    v
Argon2id(passphrase, salt, m=8192 KiB, t=3, p=1)  -->  seed (32 bytes)
    |
    v
ChaCha20Rng::from_seed(seed)  -->  deterministic RNG
    |
    v
RSA key generation (2048 bits)
```

The key derivation is **deterministic**: same passphrase always produces the same key pair. This means:

- No key storage needed -- just remember your passphrase
- The passphrase IS the private key, effectively
- Argon2id provides resistance to GPU/ASIC brute-force attacks (8 MiB memory-hard)

### Encryption (hybrid RSA + AES-256-GCM)

Messages are encrypted using a hybrid scheme:

1. Generate a random **AES-256 key** (32 bytes) and **GCM nonce** (12 bytes)
2. Encrypt the plaintext with **AES-256-GCM** (authenticated encryption)
3. Encrypt the AES key with the recipient's RSA public key using **OAEP-SHA256** padding
4. Output = `[RSA-encrypted AES key (256 bytes)] [nonce (12 bytes)] [AES-GCM ciphertext]`

This allows encrypting messages of arbitrary length (AES has no size limit), while RSA secures only the 32-byte AES key.

### Signing (RSA-PSS-SHA256)

Every outgoing message is signed:

- The **ciphertext** (raw bytes, before base64) is signed with the sender's private key using **RSA-PSS with SHA-256**
- The recipient verifies the signature against the sender's public key (included in the message)
- This proves the message was created by the holder of the sender's private key

### Fingerprints

Each public key has a fingerprint: the **SHA-256 hash** of its DER-encoded form, displayed as colon-separated hex bytes (e.g., `A3:9F:B2:1D:...`).

Fingerprints are included in every message and verified on receipt. To defeat man-in-the-middle attacks, users should compare fingerprints over a separate channel (phone call, in person).

## Security properties

| Property | Status |
|---|---|
| Confidentiality | AES-256-GCM + RSA-OAEP-SHA256 |
| Authentication | RSA-PSS-SHA256 signatures |
| Integrity | AES-GCM authentication tag |
| Key derivation | Argon2id (memory-hard) |
| Forward secrecy | **No** -- same keys forever |
| Replay protection | **No** -- no sequence numbers |
| Deniability | **No** -- signatures are non-repudiable |

## Known weaknesses

These are honest and by design:

- **Passphrase strength = key strength.** A weak passphrase can be brute-forced. The attacker only needs your public key (which is... public) to verify guesses. Argon2id slows this down but cannot fix a bad passphrase.
- **No forward secrecy.** The same key pair is used for every message, forever. If the passphrase is compromised at any point, all past and future messages are readable.
- **MITM on first key exchange.** The very first time you share your public key, an attacker can substitute their own. Fingerprint verification over a separate channel mitigates this.
- **No replay/reorder protection.** Messages have no sequence numbers or timestamps. An attacker with channel access can replay, drop, or reorder messages.
- **Host trust.** Whoever serves the HTML/WASM could modify it to exfiltrate keys. Users must trust the host or build from source and serve locally.
- **Browser environment.** Extensions, devtools, or malware can read the DOM and WASM memory.
- **Deterministic salt.** The Argon2 salt is derived from the passphrase itself (domain-separated). This is necessary for deterministic key generation but means two users with the same passphrase get the same keys.

## Building

### Prerequisites

- [Rust](https://rustup.rs/) (edition 2024)
- [wasm-pack](https://rustwasm.github.io/wasm-pack/installer/)

### Build

```bash
wasm-pack build --target web
```

This compiles the Rust code to WebAssembly and generates the `pkg/` directory with the JS bindings.

### Serve

Any static file server works:

```bash
python3 -m http.server 8000
# open http://localhost:8000
```

### Test

```bash
cargo test
```

Runs 10 roundtrip tests, each with a different passphrase and lorem ipsum message. Every test verifies:
- Key generation from passphrase
- Hybrid encrypt/decrypt roundtrip
- RSA-PSS sign/verify roundtrip
- Fingerprint stability

## Project structure

```
index.html        -- Single-page UI (inline CSS, no frameworks)
src/
  lib.rs          -- WASM entry point, DOM interaction, email format parsing
  crypto.rs       -- Pure crypto functions (testable without browser)
Cargo.toml        -- Dependencies
```

### Dependencies

| Crate | Purpose |
|---|---|
| `rsa` | RSA key generation, OAEP encryption, PSS signing |
| `aes-gcm` | AES-256-GCM authenticated encryption |
| `argon2` | Argon2id password hashing for key derivation |
| `sha2` | SHA-256 for OAEP, PSS, and fingerprints |
| `rand` / `rand_chacha` | Random number generation (ChaCha20 for deterministic keygen) |
| `base64` | Base64 encoding/decoding for the message format |
| `signature` | Trait for sign/verify operations |
| `wasm-bindgen` / `web-sys` | Rust-to-WASM bindings and DOM API |
| `getrandom` (js feature) | Entropy source in the browser via `crypto.getRandomValues` |

## Passphrase recommendations

| Type | Example | Entropy | Brute-force time* |
|---|---|---|---|
| 4 random words | `crater digital bronze affair` | ~51 bits | ~7 years |
| 5 random words | `climb curtain drill buffalo cabin` | ~64 bits | ~58,000 years |
| 6 random words | `marble bridge falcon honest kernel velvet` | ~77 bits | ~4.7 billion years |
| 8 random words (Random button) | `crater-digital-bronze-affair-climb-curtain-drill-buffalo` | ~103 bits | heat death of universe |

*At 10,000 Argon2id guesses/second (high-end GPU cluster).

Use the **Random key-pair** button for maximum security. Save the passphrase -- it cannot be recovered.

## Not a substitute for

- **Signal** -- has forward secrecy, modern ratcheting, metadata protection
- **PGP/GPG** -- has key servers, web of trust, revocation
- **Age** -- simpler, modern file encryption

RSA Page is a **learning tool** and a demonstration of applied cryptography. Use it to understand how hybrid encryption works. For real security-critical communication, use established tools.

## License

MIT
