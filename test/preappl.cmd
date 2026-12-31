.; load the RNDRV
.IFNLOA RN: LOA RN:/VEC/HIGH/PAR=GEN
.IFLOA RN: CON ONLINE RN0:
.; Install the crypto libraries
.ifnins crpsmb ins CRYPTO$LIB:CRPSMB/RON=YES
.ifnins crpssh ins CRYPTO$LIB:CRPSSH/RON=YES
.ifnins crpshd ins CRYPTO$LIB:CRPSHD/RON=YES
.ifnins crptls ins CRYPTO$LIB:CRPTLS/RON=YES
