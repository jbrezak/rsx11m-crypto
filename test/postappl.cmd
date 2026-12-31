.; Restore the RN state - continue the entropy
        .IFNLOA RN: .GOTO NORNFI
        .TESTFILE LB:[1,54]RNGSEED.DAT
        .IF <FILERR> <> 1 .GOTO NORNFI
        .TESTFILE LB:[1,54]RNGCLI.TSK
        .IF <FILERR> <> 1 .GOTO NORNFI
        RUN LB:[1,54]RNGCLI/TASK=RNG/CMD="RNG RESTORE LB:[1,54]RNGSEED.DAT"
        .IF <EXSTAT> <> 1 .GOTO RNGERR
.; Replace the used seed at once, so a crash cannot make it restore twice
        RUN LB:[1,54]RNGCLI/TASK=RNG/CMD="RNG SAVE LB:[1,54]RNGSEED.DAT"
        .IF <EXSTAT> <> 1 .GOTO RNGERR
        PIP LB:[1,54]RNGSEED.DAT/PU
        .GOTO NORNFI
.RNGERR:
; RN0: seed restore or save failed
.NORNFI:
