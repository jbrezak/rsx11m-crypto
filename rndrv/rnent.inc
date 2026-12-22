;======================================================================
; RNENT.INC - bounded entropy-harvest context shared by RNENTR/TESTENTR
;======================================================================

EHABTP==0                       ; translated address of $ABTIM low word
EHFEAT==2                       ; Executive feature-word snapshot
EHSABV==4                       ; source SAB descriptor, zero if absent
EHFAIL==6                       ; test-only injected failure phase
EHSTAT==10                      ; result flags
EHTIME==12                      ; coherent $ABTIM low,high words
EHCNTR==16                      ; bounded-entry counter low,high words
EHSHF==22                       ; B.SHF low,high
EHDIR==26                       ; B.DIR low,high
EHQIO==32                       ; B.QIO low,high
EHCPU==36                       ; B.CPU low,high
EHRND==42                       ; B.RND low,high
EHSIZE==46                      ; context byte size

ES.TIM==1                       ; coherent time/counter snapshot present
ES.ACN==2                       ; accounting fields copied from mapped SAB
EF.ACN==20                      ; F2.ACN Executive feature-word bit
