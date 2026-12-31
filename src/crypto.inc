;======================================================================
;  CRYPTO.INC CRYPTO
;  DEC/RSX-11M MACRO-11 Implementation
;
;  This file implements CRYPTO cryptographic and helper routines for RSX-11M.
;
;  (c) 2026 by John Brezak. All rights reserved.
;  This software is licensed under the BSD-3-Clause License (see LICENSE).
;----------------------------------------------------------------------
;  MODULE:   CRYPTO
;  VERSION:  1.00
;======================================================================

MD4CSZ   = 88.
; MD5
MD5CSZ   = 88.
; SHA1
SH1CSZ   = 416.
; SHA256
SH2CSZ = 392.
; SHA512
SH5CSZ = 364.
; SHA1 context field offsets (bytes): H0..H4, bit count, buffer index, 64-byte
; buffer, then the 80-word message schedule.  SHA1CR consumes W[0..15].
SH1LEN   = 20.
SH1IDX   = 28.
SH1BUF   = 30.
SH1WOF   = 96.
; HMAC-SHA1 (2 * SH1CSZ + 64 + 20)
HS1CSZ   = 916.
; PBKDF2-HMAC-SHA1 (PB2SH1) workspace: one SHA-1 context, the inner and outer
; pad states, U, T, digest/counter scratch.  Caller-owned, word aligned.
PB2CSZ   = SH1CSZ + 122.
; PB2SH1 caller-owned argument block (nine word fields, word aligned)
PB.PWD   = 0.                   ; password pointer
PB.PLN   = 2.                   ; password length in bytes
PB.SLT   = 4.                   ; salt pointer
PB.SLN   = 6.                   ; salt length in bytes
PB.ITL   = 8.                   ; iteration count, low word
PB.ITH   = 10.                  ; iteration count, high word
PB.OUT   = 12.                  ; derived key destination
PB.OLN   = 14.                  ; derived key length in bytes (1..255)
PB.WRK   = 16.                  ; PB2CSZ-byte workspace
PB.ASZ   = 18.
; HMAC-MD5 (2 * MD5CSZ + 64 + 16)
HM5CSZ   = 256.
; HMAC-SHA256 (2 * SH2CSZ + 64 + 32)
HS256CSZ = 880.
; HMAC_DRBG / RFC6979 context (K,V,HMAC ctx,temp,x,h)
HDBCSZ   = 1040.
; HKDF context (HMAC work + Tprev + SHA256 context + SHA256 hash output)
HKFCSZ   = 1336.
; HKEXPL caller-owned argument block (seven word fields)
HX.OUT   = 0.
HX.SEC   = 2.
HX.LAB   = 4.
HX.LLN   = 6.
HX.CTX   = 8.
HX.OLN   = 10.
HX.WRK   = 12.
HX.ASZ   = 14.
; AEXENC/AEXDEC caller-owned argument block (seven word fields)
AE.CTX   = 0.
AE.KEY   = 2.
AE.NON   = 4.
AE.AAD   = 6.
AE.DAT   = 8.
AE.DLN   = 10.
AE.ALN   = 12.
AE.ASZ   = 14.
; NTLM OWF
NTLMSZ = 16.
; UUID
UUIDSZ  = 16.
; AES-128/AES-256 core context (max schedule + scratch + rounds/pad)
AESCSZ  = 258.
; AES-CMAC context overlays unused AES-128 schedule capacity
CMCSZ   = AESCSZ
; AES core ABI version reported by AESVER: high byte major, low byte minor.
; 2.00 = bitsliced core: sliced round keys, word-aligned context, format marker.
CRYVER  = ^X0200
; AESVER caller-owned result block (six word fields).  A task compares these
; with the sizes it was assembled against, so a stale library or a stale task
; fails loudly instead of overrunning a context.
AV.VER  = 0.                    ; CRYVER of the library
AV.AES  = 2.                    ; AESCSZ
AV.CMC  = 4.                    ; CMCSZ
AV.SH1  = 6.                    ; SH1CSZ
AV.HS1  = 8.                    ; HS1CSZ
AV.PB2  = 10.                   ; PB2CSZ
AV.ASZ  = 12.
; SMBKDF caller-owned argument block (six word fields)
SK.OUT  = 0.                    ; 16-byte signing-key destination
SK.KEY  = 2.                    ; 16-byte session key
SK.DIA  = 4.                    ; SKD300 or SKD311
SK.PRE  = 6.                    ; 64-byte preauth hash (SKD311 only)
SK.WRK  = 8.                    ; HS256CSZ HMAC workspace
SK.TMP  = 10.                   ; 32-byte temporary/digest workspace
SK.ASZ  = 12.
SKD300  = 0.                    ; SMB 3.0 / 3.0.2
SKD311  = 1.                    ; SMB 3.1.1
; sntrup761 production workspace context
NTRCSZ  = 15880.
; sntrup761 diagnostic/oracle workspace context
NTRDGSZ = 16048.
; sntrup761 encapsulation-only workspace context
NTRECSZ = 3434.
; sntrup761 public key
NTRPKZ  = 1158.
; sntrup761 secret key
NTRSKZ  = 1763.
; sntrup761 ciphertext
NTRCTZ  = 1039.
; sntrup761 rounded polynomial encoding (ciphertext body without confirm hash)
NTRRBZ  = 1007.
; sntrup761 shared secret
NTRSSZ  = 32.
; sntrup761 deterministic seed/coins input
NTRSDZ  = 32.
; SLH-DSA-SHA2-128f-simple hash bytes
SLHN    = 16.
; SLH-DSA address bytes
SLHADZ  = 32.
; SLH-DSA SHA2 hashed ADRS prefix bytes
SLHAHZ  = 22.
; SLH-DSA public key
SLHPKZ  = 32.
; SLH-DSA secret key
SLHSKZ  = 64.
; SLH-DSA detached signature
SLHSGZ  = 17088.
; SLH-DSA seed input for deterministic keygen
SLHSDZ  = 48.
; SLH-DSA hypertree height
SLHHGT  = 66.
; SLH-DSA hypertree layers
SLHDLY  = 22.
; SLH-DSA subtree height
SLHTHT  = 3.
; SLH-DSA FORS tree height
SLHFHT  = 6.
; SLH-DSA FORS tree count
SLHFTT  = 33.
; SLH-DSA FORS message bytes
SLHFMZ  = 25.
; SLH-DSA WOTS len1
SLHWL1  = 32.
; SLH-DSA WOTS len2
SLHWL2  = 3.
; SLH-DSA WOTS chains
SLHWLN  = 35.
; SLH-DSA WOTS bytes
SLHWBZ  = 560.
; SLH-DSA XMSS auth path bytes (height 3)
SLHXAZ  = 48.
; SLH-DSA XMSS subtree signature bytes
SLHXSZ  = 608.
; SLH-DSA FORS signature bytes (k * (n + a*n) = 33 * 112)
SLHFSZ  = 3696.
; SLH-DSA caller-owned working context
SLDCSZ  = 2048.
; SLH-DSA ADRS offsets (byte-oriented; do not treat as native words)
SLAOLY  = 0.
SLAOTR  = 1.
SLAOTY  = 9.
SLAOKH  = 12.
SLAOKL  = 13.
SLAOCH  = 17.
SLAOHA  = 21.
SLAOTH  = 17.
SLAOTI  = 18.
; SLH-DSA ADRS type constants
SLATWO  = 0.
SLATWP  = 1.
SLATHT  = 2.
SLATFT  = 3.
SLATFP  = 4.
SLATWF  = 5.
SLATFF  = 6.
; ChaCha20
CH20CSZ = 112.
; ChaCha20 fixed-state-only context (S.STA: key+counter+nonce), for the
; CH20XR entry point -- no persisted mid-block keystream position, see
; chacha20.mac's CH20XR header comment for the caller contract this trades
; for the smaller size.
CH20SC  = 48.
; RC4 (ARCFOUR) context: S-box[256] followed by the i and j index bytes.
; Legacy cipher, present only for NTLMSSP key exchange (MS-NLMP KEY_EXCH).
RC4CSZ  = 258.
; ChaCha20 RNG
RNGCSZ   = 156.
; Poly1305
PLYCSZ   = 84.
; ChaCha20-Poly1305 reduced-context AEAD for one-shot record users (TLS
; records, one AEXENC/AEXDEC call per record -- see doc/tls-crypto.md).
; 2 bytes of padding sit between the embedded CH20SC ChaCha state and the
; embedded Poly1305 context: CH20IN/CH20CT write a 1-byte "force new
; block" marker at ctx+CH20SC (S.BUF's position in a full CH20CSZ
; context) even when given a bare CH20SC context, and without this pad
; that stray write lands on Poly1305's live PRKEY limb. See
; src/aeadxr.mac.
AEXCSZ   = CH20SC+2+PLYCSZ       ; 48+2+84 = 134
; Curve25519/X25519
C25CSZ   = 32.
; Field math workspace plus X25519 hybrid ladder scratch (68 + 64 bytes)
FLDWSZ   = 132.
; P-256 point arithmetic caller-owned workspace -- shrunk from 768 to
; the measured high-water (test/tsthw1.mac's guard-fill probe, O7
; compaction pass): 714 bytes, set by src/p256scm.mac's MADDGA.
P25CSZ   = 714.
; P-256 scalar multiply caller-owned workspace -- grew from 1344 to
; 1646 for O3's 3-bit-window fixed-generator P25SCG (src/p256scm.mac's
; SGEND); shrunk again to 1528 by O7's compaction pass (measured via
; test/tsthw1.mac). P25KSZ/P25NSZ/P25VSZ below track the same delta.
P25SSZ   = 1528.
; P25SC4 (four-tooth comb) workspace; P256SN lends it its RFC 6979 area
P25MSZ   = 2026.
; P-256 ECDSA caller-owned workspaces
P25KSZ   = 1656.
P25NSZ   = 2856.
P25VSZ   = 2168.
; Ed25519 context (1024 workspace + 128 base point B scratch)
EDBSC    = 1024.
EDCSZ    = 1152.
; Keccak-f[1600] state plus rate, position, domain, and alignment words
KCKCSZ   = 208.

; ML-KEM NTT workspace and Mod-3329 constants
MLKTWZ   = 1024.
MLKTBS   = 256.
MLKQ     = 3329.
MLKQIV   = -3327.
; Module-local equates avoid duplicate LBR entry points from this include.
MLKPKZ   = 1184.
MLKPSZ   = 1152.
MLKSKZ   = 2400.
MLKCTZ   = 1088.
MLKSSZ   = 32.
MLKSDZ   = 64.
MKTWTB   = 0.
MKKCXB   = 1024.
MKKBRB   = 1232.
MKMSGB   = 1264.
MKTMPB   = 1296.
MKXCTB   = MKTMPB
MKXDFB   = MKTMPB+2.
MKW0B    = 1328.
MKW1B    = 2864.
MKW2B    = 4400.
MKASCB   = 4912.
MLKECZ   = 5424.
MLKDCZ   = 5424.
MLKCSZ   = 5424.
