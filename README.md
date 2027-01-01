# CRYPTO-11

**A Cryptographic Library Implementation for PDP-11 (EIS) running RSX-11M**

**NOTICE: This project uses agentic-generated code. Use at your own risk. If this isn't for you, look somewhere else.**

## Overview

CRYPTO-11 is a cryptographic library designed to bring modern security algorithms to the classic PDP-11 platform running RSX-11M. This project implements essential cryptographic primitives needed for protocols like SMB, SSH, and TLS on vintage hardware. The library includes a complete P-256 ECDSA implementation, enabling use with public CA certificates for HTTPS and TLS 1.3 server authentication. It also carries post-quantum primitives (ML-KEM-768, sntrup761 and SLH-DSA) and the SHA-3/SHAKE functions that ML-KEM needs. P-256 signing uses HMAC_DRBG for deterministic nonce generation under RFC 6979.

## PDP-11 Compatibility

Much of this code depends on the PDP-11 **EIS (Extended Instruction Set)**. In practice, CRYPTO-11 targets RSX-11M systems where EIS is present and enabled.

### PDP-11 processors with EIS support

- **EIS built-in (common RSX-11M targets):**
	- PDP-11/34A, 11/44, 11/45, 11/50, 11/55, 11/60, 11/70
	- PDP-11/53, 11/73, 11/83, 11/84, 11/93, 11/94
- **EIS optional (depends on installed options/chipset):**
	- PDP-11/23, 11/23+, 11/24

If you are running on early or cut-down PDP-11 hardware (or an emulator config without EIS), expect failures or missing instruction traps.

## Credits

- **Claude (Anthropic)** - For helping flesh out the design and architecture
- **Codex (OpenAI)** - As the tireless coding intern
- **Johnny Billquist** - For answering countless RSX-11M questions, getting me unstuck when needed, and his BQTCPIP and library.

## RN0 entropy device

`RN0:` is a loadable program-transfer driver. It mixes caller seed material
and fork-level time and accounting data into a ChaCha20-conditioned pool.
`rngcli` imports an initial seed from a trusted host, and saves and restores
seed material across restarts. Site startup and shutdown procedures invoke the
utility. Only privileged callers may write to the device, and it refuses reads
until one of them has seeded it. See the
[driver specification](doc/RNG_DEVICE.md)
and [installation steps](#rn0-entropy-device-installation).

## Security Advisories

> **Broken algorithms:** MD4, MD5, and SHA-1 are cryptographically broken (MD4/MD5
> collision attacks demonstrated 1995–2008; SHA-1 SHAttered 2017). They are included
> for protocol compatibility (NTLMv1, SMB1, legacy SSH handshake) only. Do not use
> them for new security-sensitive designs. Prefer SHA-256 or SHA-512.

> **RNG / key generation:** The key-generation entry points do not gather their
> own randomness: `X25KEY`, `EDKEYG`, `MLKKG` and `NTRKG` take a caller-supplied
> seed, and `P256KG` draws from a caller-supplied HMAC_DRBG context. Keys are only
> as good as that input. See [Random Numbers](#random-numbers-rnget). In
> `CRYPTO.OLB`, `RNGET` returns with carry set, and writes nothing, when it
> cannot seed from `RN0:`; **callers must test carry**. The `CRPSMB`, `CRPSSH`,
> `CRPSHD` and `CRPTLS` supervisor libraries behave the same way: there is no
> system-clock fallback. Seed `RN0:` before starting anything that uses them;
> until then they return carry set and no random data. No entropy credit is
> assigned to `RN0:` yet (see [doc/RNG_DEVICE.md](doc/RNG_DEVICE.md)).
> ECDSA nonces from `RFC6979K` are deterministic from the private key and message
> hash and are **not** affected by RNG quality.

> **Key zeroization:** Caller-owned context buffers (P25KSZ, EDCTX, X25519 workspace)
> may contain private key material after use. Callers are responsible for zeroing these
> buffers before releasing them. No automatic zeroization is performed.

> **Correctness:** All implemented algorithms are validated against official RFC and NIST
> test vectors (see `test/`). The "vibe-coding" description in the overview refers to the
> development methodology, not to the correctness or security properties of the
> implementations.

## Implemented Algorithms

The `Supervisor Lib` column lists which of the four focused supervisor-mode shareable
libraries (see [Supervisor Mode Libraries](#supervisor-mode-libraries-crpsmb-crpssh-crpshd-crptls)
below) carry the module: `SMB` = `CRPSMB`, `SSH` = `CRPSSH`, `SHD` = `CRPSHD`, `TLS` = `CRPTLS`.
`—` means the module currently ships only in the `CRYPTO.OLB` object library (or, for
`math32.mac`/`digest.mac`, only as an assembly-time macro library), with no
supervisor-mode image.

| Algorithm | Module | Test | Documentation | Status | Supervisor Lib |
|-----------|--------|------|---------------|--------|--------|
| **Hash Functions** |
| MD4 ⚠️ | [src/md4.mac](src/md4.mac) | [test/testmd4.mac](test/testmd4.mac) | RFC 1320 | ✅ | SMB |
| MD5 ⚠️ | [src/md5.mac](src/md5.mac) | [test/testmd5.mac](test/testmd5.mac) | RFC 1321 | ✅ | SMB |
| SHA-1 ⚠️ | [src/sha1.mac](src/sha1.mac) | [test/testsha1.mac](test/testsha1.mac) | RFC 3174 | ✅ | SMB, TLS |
| SHA-256 | [src/sha256.mac](src/sha256.mac) | [test/tsts256.mac](test/tsts256.mac) | FIPS 180-4 | ✅ | SMB, SSH, SHD, TLS |
| SHA-512 | [src/sha512.mac](src/sha512.mac) | [test/tsts512.mac](test/tsts512.mac) | FIPS 180-4 | ✅ | SSH, SHD, TLS |
| SHA3-256/512, SHAKE-128/256 | [src/keccak.mac](src/keccak.mac) | [test/tsts3.mac](test/tsts3.mac), [test/tstshk.mac](test/tstshk.mac), [test/tstkck.mac](test/tstkck.mac) | FIPS 202 | ✅ | SSH |
| **HMAC (Keyed-Hash)** |
| HMAC-MD5 ⚠️ | [src/hmacmd5.mac](src/hmacmd5.mac) | [test/tsthmd5.mac](test/tsthmd5.mac) | RFC 2104 | ✅ | SMB |
| HMAC-SHA1 ⚠️ | [src/hmacsha1.mac](src/hmacsha1.mac) | [test/tsthmsh1.mac](test/tsthmsh1.mac) | RFC 2104 | ✅ | SMB |
| HMAC-SHA256 | [src/hmsha256.mac](src/hmsha256.mac) | [test/tsths256.mac](test/tsths256.mac) | RFC 2104 | ✅ | SMB, TLS |
| **Key Derivation** |
| HKDF-SHA256 | [src/hkdf.mac](src/hkdf.mac) | [test/tsthkdf.mac](test/tsthkdf.mac) | RFC 5869, RFC 8446, RFC 8448, [doc/hkdf-rsx11m.md](doc/hkdf-rsx11m.md) | ✅ | TLS |
| SMB SP 800-108 HMAC-SHA256 KDF | [src/smbkdf.mac](src/smbkdf.mac) | [test/tstsmbkd.mac](test/tstsmbkd.mac) | NIST SP 800-108, MS-SMB2 | ✅ | SMB |
| PBKDF2-HMAC-SHA1 ⚠️ | [src/pbkdf2.mac](src/pbkdf2.mac) | [test/tstpbk2.mac](test/tstpbk2.mac), [test/tstpbk2l.mac](test/tstpbk2l.mac) | RFC 8018 (vectors from Python `hashlib`) | ✅ | SMB |
| **Block Ciphers** |
| AES-128/AES-256 Core | [src/aes256.mac](src/aes256.mac) | [test/tstaesall.mac](test/tstaesall.mac) | FIPS 197, NIST SP 800-38A | ✅ | SMB |
| **Stream Ciphers** |
| ChaCha20 | [src/chacha20.mac](src/chacha20.mac) | [test/tstcc20.mac](test/tstcc20.mac) | RFC 8439 | ✅ | SMB, SSH, SHD, TLS |
| RC4 (legacy; NTLM key exchange only) | [src/rc4.mac](src/rc4.mac) | [test/tstrc4.mac](test/tstrc4.mac) | RFC 6229 | ✅ | SMB |
| **MACs** |
| AES-128-CMAC | [src/aescmac.mac](src/aescmac.mac) | [test/tstcmac.mac](test/tstcmac.mac) | RFC 4493 | ✅ | SMB |
| Poly1305 | [src/poly1305.mac](src/poly1305.mac) | [test/tstpoly.mac](test/tstpoly.mac) | RFC 8439 | ✅ | SSH, TLS |
| **AEAD** |
| ChaCha20-Poly1305 (AEAD-XR, reduced-context) | [src/aeadxr.mac](src/aeadxr.mac) | [test/tstaeadxr.mac](test/tstaeadxr.mac), [test/tstaexdx.mac](test/tstaexdx.mac) | RFC 8439, [doc/tls-crypto.md](doc/tls-crypto.md) | ✅ | TLS |
| **Elliptic Curve** |
| X25519 (ECDH) | [src/x25519.mac](src/x25519.mac) | [test/tstcurve.mac](test/tstcurve.mac) | RFC 7748 | ✅ | SSH, TLS |
| Ed25519 (Signatures) | [src/ed25519.mac](src/ed25519.mac) | [test/tsedcur.mac](test/tsedcur.mac) | RFC 8032, [doc/ed25519-rsx11m-design.md](doc/ed25519-rsx11m-design.md) | ✅ | SSH, SHD, TLS |
| **P-256 / ECDSA** |
| P-256 Field Arithmetic | [src/p256fld.mac](src/p256fld.mac) | [test/tstp252.mac](test/tstp252.mac) | FIPS 186-5, [doc/p256-implementation.md](doc/p256-implementation.md) | ✅ | TLS |
| P-256 Scalar Arithmetic | [src/p256sca.mac](src/p256sca.mac) | [test/tstp253.mac](test/tstp253.mac) | FIPS 186-5 | ✅ | TLS |
| P-256 Jacobian Point Ops | [src/p256pt.mac](src/p256pt.mac) | [test/tstp254.mac](test/tstp254.mac) | FIPS 186-5 | ✅ | TLS |
| P-256 Scalar Multiply | [src/p256scm.mac](src/p256scm.mac) | [test/tstp255.mac](test/tstp255.mac) | FIPS 186-5 | ✅ | TLS |
| P-256 Key Generation | [src/p256kg.mac](src/p256kg.mac) | [test/tstp257.mac](test/tstp257.mac) | FIPS 186-5, RFC 6979 | ✅ | TLS |
| P-256 ECDSA Sign | [src/p256sn.mac](src/p256sn.mac) | [test/tstp257.mac](test/tstp257.mac) | FIPS 186-5, RFC 6979 | ✅ | TLS |
| P-256 ECDSA Verify | [src/p256vr.mac](src/p256vr.mac) | [test/tstp257.mac](test/tstp257.mac) | FIPS 186-5 | ✅ | TLS |
| **Deterministic RNG** |
| HMAC_DRBG + RFC 6979 | [src/hmacdrbg.mac](src/hmacdrbg.mac) | [test/tstp256.mac](test/tstp256.mac) | NIST SP 800-90A, RFC 6979 | ✅ | TLS |
| **Post-Quantum Cryptography** |
| ML-KEM-768 (KEM) | [src/mlkem.mac](src/mlkem.mac), [src/mlkntt.mac](src/mlkntt.mac), [src/mlkpol.mac](src/mlkpol.mac) | [test/tstmkk.mac](test/tstmkk.mac), [test/tstmkp.mac](test/tstmkp.mac), [test/tstmlp.mac](test/tstmlp.mac) | FIPS 203 | ✅ | SSH |
| sntrup761 (KEM) | [src/ntrup.mac](src/ntrup.mac), [src/ntrpk.mac](src/ntrpk.mac), [src/ntrpol.mac](src/ntrpol.mac), [src/ntrct.mac](src/ntrct.mac) | [test/tstntp1.mac](test/tstntp1.mac), [test/tstntp.mac](test/tstntp.mac), [test/tstntpk.mac](test/tstntpk.mac) | OpenSSH `sntrup761x25519-sha512`, [doc/ntrup-ssh.md](doc/ntrup-ssh.md) | ✅ | SSH |
| SLH-DSA-SHA2-128f-simple | [src/slhdsa.mac](src/slhdsa.mac) | [test/tstslh.mac](test/tstslh.mac), [test/tstslh9.mac](test/tstslh9.mac) | FIPS 205 | ✅ | TLS |
| **Field Math** |
| Curve25519 Field Ops | [src/fldmath.mac](src/fldmath.mac) | [test/tstfield.mac](test/tstfield.mac), [test/tstbits.mac](test/tstbits.mac), [test/tstmont.mac](test/tstmont.mac) | - | ✅ | SSH, SHD, TLS |
| **Utilities** |
| RNG Core | [src/rngcore.mac](src/rngcore.mac) | [test/testrng.mac](test/testrng.mac), [test/tstrnk.mac](test/tstrnk.mac) | - | uses ChaCha20 | SMB, SSH, SHD, TLS |
| RNG Entropy Mixer (internal to RNGET) | [src/rngmix.mac](src/rngmix.mac) | [test/tstrngf.mac](test/tstrngf.mac) | - | ⚠️ Primitive | SMB, SSH, SHD, TLS |
| 32-bit Arithmetic | [src/math32.mac](src/math32.mac) | [test/testmath.mac](test/testmath.mac) | - | ✅ | — |
| Multi-precision Arithmetic | [src/arith.mac](src/arith.mac) | - | - | ✅ | — |
| 32-bit Operations | [src/m32ops.mac](src/m32ops.mac) | - | - | ✅ | SMB, SSH, SHD, TLS |
| Digest Helper Macros | [src/digest.mac](src/digest.mac) | - | - | ✅ | — |

⚠️ = provided for protocol compatibility only; broken for new security-sensitive use

## Architecture

The library is structured as a collection of MACRO-11 modules that can be linked into RSX-11M applications or application specific supervisor libraries. Each cryptographic primitive is implemented as a standalone module with defined entry points and context structures.

### Common API Conventions

Most crypto modules follow a shared calling pattern so they are easy to swap and compose:

- **Context-first calling**: `R0` is typically the context pointer.
- **Init / Update / Final flow**:
	- initialize context,
	- feed message bytes,
	- finalize into output buffer.
- **Update shape is consistent** across digest/MAC modules:
	- `R0` = context,
	- `R1` = input buffer,
	- `R2` = input length in bytes.
- **Final shape is consistent**:
	- `R0` = context,
	- `R1` = output buffer.
- **Symbol naming is compact but patterned**:
	- MD4: `MD4INI` / `MD4UPD` / `MD4FIN`
	- MD5: `MD5INI` / `MD5UPD` / `MD5FIN`
	- SHA-1: `SHA1INI` / `SHA1UPD` / `SHA1FIN`
	- SHA-256: `SHAINI` / `SHAUPD` / `SHAFIN`
	- SHA-512: `S512IN` / `S512UP` / `S512FI`
	- SHA-3: `SHA3IN` / `SHA3UP` / `SHA3FI`
	- SHAKE: `SHKINI` / `SHKABS` / `SHKFIN` / `SHKSQZ`
	- Poly1305: `POLYIN` / `POLYUP` / `POLYFN`
- **HMAC modules mirror digest lifecycle** with their own prefixes (for example `HMACMI/HMACMU/HMACMF` and `HMACSI/HMACSU/HMACSF`).
- **HKDF follows the existing crypto composition style**:
	- `HKEXTR` for HKDF-Extract,
	- `HKEXPD` for HKDF-Expand,
	- `HKEXPL` for TLS 1.3 `HKDF-Expand-Label` (`R0` points to the
	  supervisor-safe `HX.*` argument block),
	- `DRSECR` for TLS 1.3 `Derive-Secret`,
	- with caller-supplied context in `R5` except where it is carried in the
	  `HKEXPL` argument block.

`HKEXPL` uses a caller-owned, word-aligned 14-byte argument block so the same
ABI works from an object library and through an RSX-11M-PLUS supervisor-mode
library transfer vector. Stack-passed public parameters are not supported.

| Offset | Equate | Value |
| ---: | --- | --- |
| 0 | `HX.OUT` | Output buffer pointer |
| 2 | `HX.SEC` | 32-byte secret pointer |
| 4 | `HX.LAB` | Label pointer, without the `tls13 ` prefix |
| 6 | `HX.LLN` | Label length in bytes |
| 8 | `HX.CTX` | 32-byte context pointer, or zero for an empty context |
| 10 | `HX.OLN` | Requested output length in bytes |
| 12 | `HX.WRK` | Caller-owned `HKFCSZ`-byte HKDF context pointer |

Example:

```text
        .PSECT  DATA,D,RW
ARG:    .BLKB   HX.ASZ

        .PSECT  CODE,I,RO
        MOV     #OUTBUF,ARG+HX.OUT
        MOV     #SECRET,ARG+HX.SEC
        MOV     #LABEL,ARG+HX.LAB
        MOV     #LABLEN,ARG+HX.LLN
        CLR     ARG+HX.CTX
        MOV     #32.,ARG+HX.OLN
        MOV     #HKFCTX,ARG+HX.WRK
        MOV     #ARG,R0
        JSR     PC,HKEXPL
```

- **AES-128/AES-256 follows the block-cipher context pattern**:
	- `AESI12` with `R0=key16, R4=context`,
	- `AESINI` with `R0=key32, R4=context`,
	- `AESENC` with `R0=block16, R4=context`,
	- `AESDEC` with `R0=block16, R4=context`,
	- operating in place on a 16-byte block buffer.
- **AES-128-CMAC follows a reset/update/final lifecycle**:
	- `CMACIN` initializes the caller-owned `CMCSZ` context once per key,
	- `CMACRS` resets per-message state, `CMACUP` accepts byte segments, and
	  `CMACFI` writes or `CMACVF` verifies the full 16-byte tag,
	- `CMAC1S` remains the one-shot reference path used by the oracle tests.
- **SMB signing-key derivation is supervisor-safe**: `SMBKDF` takes `R0`
  pointing to a caller-owned `SK.ASZ` argument block containing output,
  session-key, dialect, optional SMB 3.1.1 preauth-hash, HMAC workspace, and
  32-byte temporary pointers. No public parameter is stack-passed.
- **X25519 follows operation-oriented entry points**:
	- `X25KEY` for key generation,
	- `X25SHR` for shared-secret derivation,
	- with helper primitives like `X25CLM` (clamp) and `MONLAD` (ladder).
- **Ed25519 follows a top-level context API plus explicit status contract**:
	- `EDKEYG`, `EDSIGN`, `EDVERI` all take `R0=CTX`,
	- success returns `CLC` + `R0=0`, failure returns `SEC` + `R0=1`.
- **P-256 ECDSA uses caller-owned workspace registers**:
	- `P256KG` with `R0=P25KSZ workspace, R1=HMAC_DRBG context, R2=private scalar output (32 bytes), R3=affine public key output (64 bytes)`,
	- `P256SN` with `R0=P25NSZ workspace, R1=private scalar (32 bytes), R2=SHA-256 digest (32 bytes), R3=raw signature output r||s (64 bytes)`,
	- `P256VR` with `R0=P25VSZ workspace, R1=affine public key (64 bytes), R2=SHA-256 digest (32 bytes), R3=raw signature r||s (64 bytes)`, returns `R0=1` if valid, `0` otherwise.
	- All scalars and field elements are little-endian 32-byte values; TLS/X.509 DER wrapping is protocol glue outside the library.
- **HMAC_DRBG follows the SP 800-90A instantiate/generate pattern**:
	- `DRBGINIT` (instantiate) and `DRBGGEN` (generate bytes), both driving the
	  shared `DRBGUP` update step internally; there is no separate public
	  reseed entry point,
	- with caller-supplied `HDBCSZ`-byte context; also drives RFC 6979 deterministic nonce generation for ECDSA.
- **ML-KEM-768 follows a deterministic KEM API** (the caller supplies the randomness; `MLKCSZ`-byte context):
	- `MLKKG` with `R0=CTX, R1=d||z (64 bytes), R2=ek (1184), R3=dk (2400)`,
	- `MLKEC` with `R0=CTX, R1=ek, R2=m (32 bytes), R3=ct (1088), R4=ss (32)`,
	- `MLKDC` with `R0=CTX, R1=dk, R2=ct, R3=ss` (implicit rejection).
- **PBKDF2-HMAC-SHA1** (`PB2SH1`) takes `R0` pointing to a caller-owned `PB.ASZ` argument block, with a `PB2CSZ`-byte workspace; the derived key is 1 to 255 bytes.
- **sntrup761 follows
	- `NTRKG` with `R0=CTX, R1=seed32, R2=pk, R3=sk`,
	- `NTREC` with `R0=CTX, R1=pk, R2=coins32, R3=ct, R4=ss`,
	- `NTRDC` with `R0=CTX, R1=ct, R2=sk, R3=ss`.
- **SLH-DSA follows the same top-level status contract style as Ed25519**:
	- `SLHKGN`, `SLHSGN`, `SLHVERI` all take `R0=CTX`,
	- success returns `CLC` + `R0=0`, failure returns `SEC` + `R0=1`.
- **ChaCha20 follows a stream-cipher lifecycle API**:
	- `CH20IN` (init), `CH20CT` (counter set), `CH20BL` (block), `CH20CR` (encrypt/decrypt stream),
	- with `R4` as the ChaCha20 context in operational calls.
- **RC4 follows the same stream-cipher lifecycle** (legacy; present only for NTLMSSP key exchange, where
  the random session key is wrapped with RC4 under the KeyExchangeKey -- do not use it for anything new):
	- `RC4IN` takes `R0` = key, `R1` = key length (1 to 256) and `R4` = the `RC4CSZ`-byte context;
	  carry is set when the length is 0 or above 256,
	- `RC4CR` takes `R0` = input, `R1` = output (may equal `R0`), `R2` = length and `R4` = context;
	  the keystream continues across calls at any byte boundary, a zero length is a no-op,
	- RC4 is its own inverse, so the same call encrypts and decrypts,
	- both entries preserve `R0`-`R5`; `RC4CR` returns with carry clear,
	- **not constant time** (the S-box is indexed by secret bytes); acceptable only for the one-shot
	  16-byte key wrap it exists for.
- **ChaCha20-Poly1305 AEAD uses a supervisor-safe argument block**:
	- `AEXENC` and `AEXDEC` (the reduced-context AEAD-XR implementation, built
	  on `CH20XR`; see [doc/tls-crypto.md](doc/tls-crypto.md)) take `R0`
	  pointing to a caller-owned, word-aligned `AE.ASZ`-byte block,
	- `AE.CTX`, `AE.KEY`, `AE.NON`, `AE.AAD`, and `AE.DAT` hold pointers,
	- `AE.DLN` and `AE.ALN` hold the data and AAD lengths in bytes,
	- no public AEAD parameters are passed on the stack,
	- the caller-owned context is `AEXCSZ` (134) bytes; each AEAD-XR call
	  must carry the complete record payload in one call (`AEXENC`/`AEXDEC`
	  are one-shot, not a streaming API).
- **Shared helpers in tests**: `HEXENC` + `VERIFY` are reused by most test harnesses to compare computed digest text against RFC vectors.

These conventions are intentional and reused throughout the codebase to keep integration predictable for SMB/SSH/TLS call sites.

### Random Numbers (RNGET)

`RNGET` is the only entry point of the random generator. It seeds itself from
`RN0:` on first use; there is no separate initialize or reseed call.

| Register | Input |
|---|---|
| `R0` | context: `RNGCSZ` (156) bytes, word aligned, zero before the first call |
| `R1` | output buffer |
| `R2` | number of bytes wanted |
| `R3` | LUN for `RN0:` |
| `R4` | event flag for the QIO |

On return carry is clear and the buffer holds `R2` bytes. `R3`-`R5` are
preserved; `R0`-`R2` are clobbered.

Carry is set only when the context has never been seeded and `RN0:` cannot be
read. Nothing is written to the buffer, and the next call tries again. Callers
must test carry and must not use the buffer.

Pass a valid `R3` and `R4` on **every** call, not just the first. `RNGET`
assigns that LUN to `RN0:` whenever it reads.

```
        .INCLUDE /CRYPTO$LIB:CRYPTO.INC/

RNCTX:  .BLKB   RNGCSZ          ; zero in the task image
KEY:    .BLKB   32.

        MOV     #RNCTX,R0
        MOV     #KEY,R1
        MOV     #32.,R2
        MOV     #RNLUN,R3
        MOV     #RNEFN,R4
        CALL    RNGET
        BCS     NORAND          ; no random data: give up
```

A context on the stack or in reused memory must be cleared (all `RNGCSZ`
bytes) before its first call. Clear it again when you have finished with it.

Behind the call:

- Each ChaCha20 block gives 32 bytes of output and the next 32-byte key. The
  old key is overwritten and delivered bytes are erased, so a context cannot
  reproduce output it has already returned.
- Every 4 KB of output, 32 fresh bytes from `RN0:` are mixed into the key. If
  that read fails, `RNGET` carries on with its existing key and tries again
  later. No error is returned.

This applies to `CRYPTO.OLB` and to the `CRPSMB`, `CRPSSH`, `CRPSHD` and
`CRPTLS` supervisor libraries, which contain the same modules. `RNINIT` is not
exported by any of them. A task linked against an earlier build of a
supervisor library must be relinked.

### Memory Management

Context sizes are defined in [src/crypto.inc](src/crypto.inc):
- MD4, MD5: 88 bytes each
- SHA-1: 416 bytes
- SHA-256: 392 bytes
- SHA-512: 364 bytes
- HMAC-SHA256: 880 bytes; HMAC-SHA1: 916 bytes; HMAC-MD5: 256 bytes
- PBKDF2-HMAC-SHA1 workspace: 538 bytes
- HKDF: 1336 bytes
- SHA-3 / SHAKE: 208 bytes
- ML-KEM-768: 5424 bytes
- ChaCha20-Poly1305 (AEAD-XR): 134 bytes
- RNG: 156 bytes
- AES-128/AES-256: 258 bytes
- AES-128-CMAC: 258 bytes (overlays the unused AES-128 schedule tail)
- Field math / X25519 workspace: 132 bytes
- ChaCha20: 112 bytes
- RC4: 258 bytes (S-box plus the i and j indexes)
- Poly1305: 84 bytes
- HMAC_DRBG: 1040 bytes
- P-256 field/scalar workspace: 714 bytes (P25CSZ) / 1528 bytes (P25SSZ)
- P-256 key generation workspace: 1656 bytes
- P-256 ECDSA sign workspace: 2856 bytes
- P-256 ECDSA verify workspace: 2168 bytes
- Ed25519: 1152 bytes
- sntrup761 workspace: 15880 bytes
- sntrup761 diagnostic/oracle workspace: 16048 bytes
- SLH-DSA workspace: 2048 bytes
- And more...

> **Memory requirements for post-quantum operations:** ML-KEM-768 requires a 5424-byte context
> plus an 1184-byte encapsulation key, 2400-byte decapsulation key and 1088-byte ciphertext.
> sntrup761 requires ~15880 bytes for
> the context plus 1158 bytes for the public key, 1763 bytes for the secret key, and 1039
> bytes for the ciphertext — approximately 20 KB total for a full encapsulation cycle.
> SLH-DSA requires a 2048-byte context plus 17088 bytes for the signature output. On a
> PDP-11 with a 64 KB address space, plan your heap layout accordingly before enabling
> post-quantum operations.

Output object sizes for the PQ code are also fixed in [src/crypto.inc](src/crypto.inc):
- sntrup761 public key: 1158 bytes
- sntrup761 secret key: 1763 bytes
- sntrup761 ciphertext: 1039 bytes
- sntrup761 shared secret: 32 bytes
- SLH-DSA public key: 32 bytes
- SLH-DSA secret key: 64 bytes
- SLH-DSA detached signature: 17088 bytes

Applications generally allocate contexts in their data sections and pass pointers to the crypto routines. `x25519.mac` uses the caller-owned `FLDWSZ` workspace tail for hybrid ladder scratch plus a small transient stack slot, while `arith.mac` exposes a small global status word.

Static data `PSECT`s in the core library sources under `src/` are:
- [src/arith.mac](src/arith.mac): `DATA` = 2 bytes read-write (`$ZEROX`)

Every other module carries no module-resident data `PSECT`. Round constants in `sha256.mac` and `sha512.mac` are assembly-time EQU symbols used as immediate operands; `md4.mac` and `md5.mac` use the same approach for their round schedules and shift tables. `aes256.mac` is bitsliced and constant time: the S-box and inverse S-box are Boyar-Peralta logic circuits (`ASBOX`, `AISBOX`) over eight 16-bit plane words, with no table, no secret-dependent branch or address, and round constants carried as a public word on the stack. Its leaf routines are generated and verified by `tools/aesbs_model.py`, and `tools/ctaudit.py` checks the hand-written control code. The Curve25519 field prime and the X25519 base point in `fldmath.mac` and `x25519.mac` are stack-allocated at call time. The Ed25519 base point is loaded into the caller-supplied context via `EDBS` using immediate `MOV` instructions. The `tls13 ` label prefix in `hkdf.mac` is assembled as an immediate byte sequence.

The PQ modules ([src/ntrup.mac](src/ntrup.mac), [src/ntrpk.mac](src/ntrpk.mac), [src/ntrct.mac](src/ntrct.mac), [src/ntrpol.mac](src/ntrpol.mac), [src/slhadr.mac](src/slhadr.mac), [src/slhwot.mac](src/slhwot.mac), [src/slhxms.mac](src/slhxms.mac), [src/slhfor.mac](src/slhfor.mac), and [src/slhdsa.mac](src/slhdsa.mac)) likewise declare no data `PSECT`s; their working memory is caller-owned through `NTRCSZ`, `NTRDGSZ`, and `SLDCSZ`.

Tests and utilities define their own local vector and buffer `PSECT`s, but those are harness-specific and are not part of the reusable library footprint above.

## Library Distribution

### Object Library (CRYPTO.OLB)

The full library is available as `CRYPTO.OLB`, an RSX-11M object library. Any application can link against it using TKB to include the specific modules it needs. All algorithms listed in the table above are included (`arith.mac` is not part of it).

### Supervisor Mode Libraries: CRPSMB, CRPSSH, CRPSHD, CRPTLS

There is no single generic supervisor-mode library. Instead, the project builds four
focused, installable RSX-11M supervisor-mode shareable libraries, one per application
consumer. Splitting by consumer keeps each
resident image to just the modules that protocol actually needs instead of linking
every algorithm in `CRYPTO.OLB` into every installed library.

Module membership follows each library’s source list in
[rsx11m.build.json](rsx11m.build.json). See also
the `Supervisor Lib` column in [Implemented Algorithms](#implemented-algorithms) above.

**`CRPSMB`** -- SMB/NTLM/Kerberos-oriented primitives:

| Category | Algorithms |
|----------|------------|
| Hash Functions | MD4, MD5, SHA-1, SHA-256 |
| HMAC | HMAC-MD5, HMAC-SHA1, HMAC-SHA256 |
| Key Derivation | SMB SP 800-108 KDF, PBKDF2-HMAC-SHA1 |
| Block Ciphers | AES-128, AES-256 |
| MACs | AES-128-CMAC |
| Stream Ciphers | ChaCha20, RC4 (legacy, NTLM key exchange) |
| Utilities | 32-bit Operations, RNG Core, RNG Entropy Mixer |

**`CRPSSH`** -- classic + post-quantum-hybrid SSH primitives:

| Category | Algorithms |
|----------|------------|
| Hash Functions | SHA-256, SHA-512, SHA-3, SHAKE |
| Stream Ciphers | ChaCha20 |
| MACs | Poly1305 |
| Elliptic Curve | X25519 (ECDH), Ed25519 (signatures), Curve25519 field ops |
| Post-Quantum | ML-KEM-768 KEM, sntrup761 KEM |
| Utilities | 32-bit Operations, RNG Core, RNG Entropy Mixer |

**`CRPSHD`** -- SSH daemon primitives for signing, hashing, and stream encryption:

| Category | Algorithms |
|----------|------------|
| Hash Functions | SHA-256, SHA-512 |
| Stream Ciphers | ChaCha20 |
| Elliptic Curve | Ed25519 (signatures), Curve25519 field ops |
| Utilities | 32-bit Operations, RNG Core, RNG Entropy Mixer |

**`CRPTLS`** -- TLS 1.3 server-authentication primitives:

| Category | Algorithms |
|----------|------------|
| Hash Functions | SHA-1, SHA-256, SHA-512 |
| HMAC | HMAC-SHA256 |
| Key Derivation | HKDF-SHA256 |
| Stream Ciphers | ChaCha20 |
| MACs | Poly1305 |
| AEAD | ChaCha20-Poly1305 |
| Elliptic Curve | X25519 (ECDH), Ed25519 (signatures), Curve25519 field ops |
| P-256 / ECDSA | Field arithmetic, scalar arithmetic, Jacobian point ops, scalar multiply, key generation, sign, verify |
| Deterministic RNG | HMAC_DRBG + RFC 6979 |
| Post-Quantum | SLH-DSA-SHA2-128f-simple |
| Utilities | 32-bit Operations, RNG Core, RNG Entropy Mixer |

`math32.mac`, `arith.mac`, and `digest.mac` are not linked into any of the four
supervisor libraries. `math32`/`digest` are assembly-time macro libraries
(`CRYPTO.MLB`) rather than linked object modules.

## Tools

**DNSUPD** ([dns/](dns/)) is a one-shot task that publishes the host's IPv4 `A`
record with a TSIG-signed (HMAC-SHA256) DNS UPDATE. Configuration, key file and
wire behavior are in [doc/dnsupd.md](doc/dnsupd.md). This is an example showing the use of the crypto library in a real application.

## Build

The crypto project depends on an RSX-11M system with the BQT TCPIP stack.
Build targets, their sources and their tests are declared in
[rsx11m.build.json](rsx11m.build.json).

The release `crypto.dsk.gz` (GitHub Releases page) is an ODS-1 disk image, label
`CRYPTO`, holding the sources and a makefile per target. You can build on the RSX-11M
system itself, without a cross toolchain:

1. Unpack it (`gunzip crypto.dsk.gz`) and transfer `crypto.dsk` to the RSX-11M
   system with FTP in **binary** type and **block** mode (`bin`, then `quote block`)
   to preserve the Files-11 file attributes. Put it in a directory with room for
   a 20 MB file.
2. Connect and mount it. With SIMH, attach the image to a drive instead.

   ```
   VCP CONN CRYPTO.DSK        ! prints the unit, for example VF0:
   ALLOCATE VF0:
   MOUNT VF0:CRYPTO
   SET DEFAULT VF0:[CRYPTO]
   ```

   `VCP CONN` lasts only as long as your login session, so run the whole build in
   one session. Add `/RO` to connect the image read-only.
3. Point the logical name `CRYPTO$LIB` at the directory holding `crypto.olb`, the
   `crypto.inc` / `crypto.mlb` files and the other products, so dependent projects
   (and `rndrv`) find them without a hard-coded device or UIC. For the build a
   session-local definition is enough, and it needs no privilege:

   ```
   DFL VF0:[CRYPTO]=CRYPTO$LIB
   ```

   To keep it permanently for all users, make it global once the image or a copy
   of the directory is installed (requires privilege), for example in
   `LB:[IP]IPINS.CMD`:

   ```
   DFL LB:[CRYPTO]=CRYPTO$LIB/GBL
   ```

   `DFL =CRYPTO$LIB` deletes a session-local definition.
4. Use `MKE` to build each target from its own makefile. One makefile per target keeps
   each within the memory limits of the native `MKE`:

   ```
   MKE/MAKEFILE:CRYPTO.MKE/SUMMARY      ! CRYPTO.OLB, the library
   MKE/MAKEFILE:CRPSMB.MKE/SUMMARY
   MKE/MAKEFILE:CRPSSH.MKE/SUMMARY      ! CRPSSH and CRPSHD
   MKE/MAKEFILE:CRPTLS.MKE/SUMMARY
   MKE/MAKEFILE:RNDRV.MKE/SUMMARY       ! the RN0: entropy driver and its RNGCLI utility
   MKE/MAKEFILE:DNSUPD.MKE/SUMMARY
   ```

   The complete `makefile.xxx` is provided as an example for building other targets
   such as the test targets. It is too large for the native `MKE` as it is, so edit it
   as needed and do not rely on it.
5. When done, leave the disk and release the unit:

   ```
   SET DEFAULT SY:
   DFL =CRYPTO$LIB
   DISMOUNT VF0:
   DEALLOCATE VF0:
   VCP DISCONNECT VF0:
   ```

The release image is built without assembler listings (`mkegen.py --no-listing`):
`MAC` writes a listing for every module otherwise, which fills a 20 MB disk.

## Test

Each test is a target in [rsx11m.build.json](rsx11m.build.json). A new or updated
test should list the sources it exercises and link them directly, not through
`CRYPTO.OLB`, so that it always tests the current code (`tsts256`, `tsths256` and
`tsthkdf` follow this pattern; some older tests still link the object library).
Assembly still needs the `CRYPTO.MLB` macro library on the target.

`tstsperf` and `tstaperf` time SHA-256/HMAC and AES/CMAC/SMBKDF. The model includes many known-answer tests.

## Install

Install the supervisor libraries as needed. They can be added to `LB:[IP]IPINS.CMD`
to be installed on boot:

```
.ifnins crpsmb ins CRYPTO$LIB:CRPSMB/RON=YES
.ifnins crpssh ins CRYPTO$LIB:CRPSSH/RON=YES
.ifnins crpshd ins CRYPTO$LIB:CRPSHD/RON=YES
.ifnins crptls ins CRYPTO$LIB:CRPTLS/RON=YES
```

The crypto supervisor libraries are factored into logical groupings that would be
used by specific implementations of TLS, SSH, and SMB. These are representative and
should not imply that such applications currently exist.

### RN0 entropy device installation

`RN0:` (see the [driver specification](doc/RNG_DEVICE.md)) ships as
part of this distribution, but it's a loadable driver rather than a linked
library, so it installs and starts independently of the supervisor libraries
above.

1. Load `RNDRV.TSK`/`RNDRV.STB` and `RNGCLI.TSK` and bring the device online
   (see `test/loadrn.cmd` for the full sequence). `RNDRV` is a vectored
   driver, so its `TSK`/`STB` pair installs under the library UIC rather than
   the system UIC, and `LOAD` requires the `/VEC` keyword:

   ```
   PIP LB:[3,54]RNDRV.TSK/CO=SY:[CRYPTO]RNDRV.TSK
   PIP LB:[3,54]RNDRV.STB=SY:[CRYPTO]RNDRV.STB
   PIP LB:[1,54]RNGCLI.TSK=SY:[CRYPTO]RNGCLI.TSK
   LOA RN:/PAR=GEN/VEC
   CON
   CON>ONLINE RN0:
   CON>^Z
   DEV RN0:
   ```

   The driver refuses reads until it has been seeded. Run steps 2 and 3
   from a privileged account or terminal; the same applies to the startup
   command files.

2. Import a seed generated on a Unix host. Do this on the first install, and
   again whenever the RNG must be [restarted](#restarting-the-rng). On a Linux
   or macOS host:

   ```sh
   umask 077
   od -An -v -tx1 -N32 /dev/urandom | tr -d ' \n' > install.hex
   printf '\n' >> install.hex
   ```

   The file holds 32 random bytes as 64 hex digits. Generate a new one for every
   machine and every import. Never commit it, log it or ship it on a disk image.

   Move it to `SY:[1,54]INSTALL.HEX` as a text file, over a confidential path.
   FTP sends it in the clear, so use it only on a network you trust. You can
   also paste the line into a console session:

   ```
   PIP SY:[1,54]INSTALL.HEX=TI:
   (paste the 64 digits, press Return, then Ctrl/Z)
   ```

   Restrict the file, import it, and save a new seed at once. Delete the import
   file only after both commands report success, then remove `install.hex` from
   the host:

   ```
   PIP SY:[1,54]INSTALL.HEX/PR/SY:RWED/OW:RWED/GR/WO
   RUN LB:[1,54]RNGCLI/CMD="RNG IMPORT SY:[1,54]INSTALL.HEX"
   RUN LB:[1,54]RNGCLI/CMD="RNG SAVE"
   PIP SY:[1,54]INSTALL.HEX;*/DE
   ```

   `RNG IMPORT filespec` accepts exactly 64 hex digits in either case, ignoring
   spaces, tabs and line breaks. Anything else is rejected before `RN0:` is
   written. The filespec is required.

3. On later boots, restore the saved seed and save its replacement:

   ```
   RUN LB:[1,54]RNGCLI/CMD="RNG RESTORE"
   RUN LB:[1,54]RNGCLI/CMD="RNG SAVE"
   ```

   Always save after a restore, so that a crash cannot make the same seed load
   twice. Do not save if the restore failed: that would replace the good seed
   with output from an unseeded pool.

   `RNG SAVE [filespec]` reads a fresh 32-byte export from `RN0:` into a seed
   file, default `SY:[1,54]RNGSEED.DAT`. An existing seed file is overwritten in
   place, so no version keeps the old seed, and its protection is unchanged. A
   missing file is created with owner/system access only. If the file is not a
   seed file, `SAVE` leaves it alone and creates a new version. `RNG RESTORE [filespec]` reads exactly one such
   file, absorbs it into the pool with `IO.WVB`, and advances the state. Both
   `RESTORE` and `IMPORT` check that the next export differs from the seed. See
   [doc/RNG_DEVICE.md](doc/RNG_DEVICE.md) for the full contract.

#### Restarting the RNG

Import a fresh host seed, as in step 2, when:

- the seed file is missing, unreadable or possibly disclosed;
- the system disk was cloned, or restored from a backup or emulator snapshot
  (the saved seed has been used before).

Versions left by earlier releases of `rngcli` still hold old seeds; the purge
below deletes them.

`IMPORT` mixes the new seed into the current pool. It does not clear the pool,
so there is no need to unload the driver. Afterwards, purge old seed versions
with `PIP SY:[1,54]RNGSEED.DAT/PU`, and restart services that already hold
random state: they do not pick up the new seed at once.

The driver stays seeded across an unload and reload, and becomes unseeded at a
reboot. Until it is seeded, reads fail with `IE.DNR` and `RNG SAVE` fails. Run
these steps before starting services that generate keys.

4. Wire `RN0:` into the site's boot and shutdown sequence. This repo ships
   two ready-to-use indirect command files that no-op safely (via
   `.IFNLOA RN:`) on a system where `RN0:` was never loaded:

   - `test/rnstartup.cmd` restores `LB:[1,54]RNGSEED.DAT` into `RN0:` via
     `RNGCLI RESTORE`, saves its replacement with `RNGCLI SAVE`, and purges any
     older seed-file versions. Run this after `RN0:` is loaded and online,
     before any key-generating service starts.
   - `test/rnshutup.cmd` runs `RNGCLI SAVE` — run this after stopping any
     consumer that could still request random data, before taking `RN0:`
     offline or unloading the driver.

   Copy both to wherever the site's command procedures live (e.g.
   `LB:[1,54]`) and `@`-indirect them from `STARTUP.CMD` and the shutdown
   procedure respectively; this repository does not contain the site's own
   `STARTUP.CMD`/shutdown procedure, so that wiring has to happen outside it.

## License

BSD-3-Clause License (see [LICENSE.md](LICENSE.md))

Portions Copyright © 2026 by John Brezak. All rights reserved.

## Contributing

Contributions are welcome!
