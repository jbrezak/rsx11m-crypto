;======================================================================
;  RNGCLI.INC
;  DEC/RSX-11M MACRO-11 Implementation
;
;  Shared equates and the work-context layout for the RNGCLI modules.
;
;  (c) 2026 by John Brezak. All rights reserved.
;  This software is licensed under the BSD-3-Clause License (see LICENSE).
;----------------------------------------------------------------------
;  MODULE:   RNGCLI
;  VERSION:  1.00
;----------------------------------------------------------------------
;  The command routines keep no static data.  The caller supplies an
;  RXCSZ-byte, word-aligned context in R5, zero-filled before first use.
;  The FDB is first, so R5 is also the FDB address for FCS calls.
;======================================================================

        .MCALL  FDOF$L
        FDOF$L

SEEDSZ  =32.
LINSZ   =132.                   ; longest IMPORT text record

; BQTLIB .MSG owns its default TILUN 5.  Keep RN I/O on a distinct LUN.
RNLUN   =6
RNEFN   =1
FSLUN   =1
FSEFN   =2
FNBFL   =96.
PRSSZ   =40.

; Routine result codes, returned in R0 when C is set
RXE.FI  =1                      ; seed file parse, open, read or write
RXE.QI  =2                      ; RN0: QIO failed or short transfer
RXE.FM  =3                      ; IMPORT text is not exactly 64 hex digits
RXE.CM  =4                      ; RN0: output equals the absorbed seed

; Work context
RX.OPN  =S.FDB                  ; nonzero while the FDB is open
RX.IOS  =RX.OPN+2               ; IOSB of the last RN0: QIO (2 words)
RX.DSW  =RX.IOS+4               ; $DSW if that QIO was rejected, else 0
RX.BAD  =RX.DSW+2               ; IMPORT format error flag
RX.DSD  =RX.BAD+2               ; PFCS dataset descriptor (6 words)
RX.NSZ  =RX.DSD+12.             ; PFCS resultant string length
RX.PRS  =RX.NSZ+2               ; PFCS parse block
RX.NAM  =RX.PRS+PRSSZ           ; PFCS resultant string
RX.SD   =RX.NAM+FNBFL           ; seed bytes
RX.RD   =RX.SD+SEEDSZ           ; RN0: verification output
RX.LIN  =RX.RD+SEEDSZ           ; IMPORT record buffer
RXCSZ   =RX.LIN+LINSZ
