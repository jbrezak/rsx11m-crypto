; KGCASE: verify one complete deterministic ML-KEM KeyGen ACVP case.
; R0=context, R1=d, R2=z, R3=expected ek, R4=expected dk,
; R5=expected H(ek).
        .ENABL  LSB
KGCASE::
        PUSH    <R1,R2,R3,R4,R5>
        SUB     #12.,SP
        MOV     R0,0.(SP)
        MOV     R1,2.(SP)
        MOV     R2,4.(SP)
        MOV     R3,6.(SP)
        MOV     R4,8.(SP)
        MOV     R5,10.(SP)

        MOV     2.(SP),R4
        MOV     #KSEED,R3
        MOV     #32.,R2
10$:
        MOVB    (R4)+,R0
        MOVB    R0,(R3)+
        SOB     R2,10$
        MOV     4.(SP),R4
        MOV     #KSEED+32.,R3
        MOV     #32.,R2
20$:
        MOVB    (R4)+,R0
        MOVB    R0,(R3)+
        SOB     R2,20$

        ; Check the K-PKE key and the ML-KEM key from the same case.
        MOV     0.(SP),R0
        MOV     2.(SP),R1
        MOV     #KPUB,R2
        MOV     #KSEC,R3
        JSR     PC,MLKEPK
        MOV     #KSEC,R0
        MOV     8.(SP),R1
        MOV     #MLKPSZ,R2
        JSR     PC,VFYBY
        TST     R0
        BNE     80$
        MOV     #KPUB,R0
        MOV     6.(SP),R1
        MOV     #MLKPKZ,R2
        JSR     PC,VFYBY
        TST     R0
        BNE     80$

        MOV     0.(SP),R0
        MOV     #KSEED,R1
        MOV     #KPUB,R2
        MOV     #KDK,R3
        JSR     PC,MLKKG
        MOV     #KPUB,R0
        MOV     6.(SP),R1
        MOV     #MLKPKZ,R2
        JSR     PC,VFYBY
        TST     R0
        BNE     80$
        MOV     #KDK,R0
        MOV     8.(SP),R1
        MOV     #MLKSKZ,R2
        JSR     PC,VFYBY
        TST     R0
        BNE     80$
        MOV     #KDK+2336.,R0
        MOV     10.(SP),R1
        MOV     #32.,R2
        JSR     PC,VFYBY
        TST     R0
        BNE     80$
        CLR     R0
        BR      90$
80$:
        MOV     #1.,R0
90$:
        ADD     #12.,SP
        POP     <R5,R4,R3,R2,R1>
        RETURN
