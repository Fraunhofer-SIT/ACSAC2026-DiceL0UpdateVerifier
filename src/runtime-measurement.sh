#!/bin/bash

# Steps:
# 1. Trial Policy session
# 2. Create Policy
# 3. Create Key with embedded Policy
# 4. Duplicate Key
# 5. Write to NV to set counter / bitmap
# 6. Externally: Sign DeviceID pub key with duplicated key
# 7. Start Audit session
# 8. Verify signature
# 9. End Audit session
set -e

mkdir -p /tmp/shared/tmp

FILE=/tmp/shared/log.txt

echo -n "" > $FILE

for i in $(seq 0 $NO_OF_RUNS);
do
	echo $i: >> $FILE
done


for i in StartAuthSession1, StartAuthSession2, PolicyCC, PolicyOR, VerifySignature, Flush, GetSessionAudit
do
	sed -i "s/^0.*/& $i/g" $FILE
done 

#if [[ $TPM2TOOLS_TCTI == *"ltt2go"* ]]; then
	echo "Startup simulator"
	tpm2 startup -c
#fi

tpm2 startauthsession -S session.ctx
tpm2 policycommandcode -S session.ctx -L policy.verify TPM2_CC_VerifySignature
tpm2 flushcontext session.ctx

tpm2 startauthsession -S session.ctx
tpm2 policycommandcode -S session.ctx -L policy.duplicate TPM2_CC_Duplicate
tpm2 flushcontext session.ctx

tpm2 startauthsession -S session.ctx
tpm2 policyor -S session.ctx -L policy.or sha256:policy.duplicate,policy.verify
tpm2 flushcontext session.ctx

tpm2 createprimary -C o -g sha256 -G ecc -c primary.ctx
sleep 0.5
tpm2 create -C primary.ctx -L policy.or -G hmac -a 'sensitivedataorigin|sign' -c hmac.ctx
tpm2 flushcontext -t
tpm2_create -C primary.ctx -c signing.ctx -u signing.pub -r signing.priv
tpm2 flushcontext -t

tpm2_startauthsession -S session.ctx --policy-session
tpm2 policycommandcode -S session.ctx TPM2_CC_Duplicate
tpm2_policyor -S session.ctx sha256:policy.duplicate,policy.verify
tpm2_duplicate -C n -G null -c hmac.ctx -r dup.key -s dup.seed -p session:session.ctx
tpm2 flushcontext session.ctx

xxd -s 76 dup.key | cut -d' ' -f2-9 | xxd -r -p > key.bin
echo "DeviceID Pub Key Representation" > devid.pub
openssl dgst -sha256 -out devid.pub.sha256 -binary devid.pub
openssl dgst -sha256 -mac hmac -macopt "hexkey:$(xxd -p -c 32 key.bin)" -out openssl.digest -binary devid.pub.sha256
printf "\x00\x05\x00\x0b" | cat - openssl.digest > new.digest | mv new.digest openssl.digest

for i in $(seq 1 $NO_OF_RUNS);
do 
 	echo "Iteration: $i"

	start=`date +%s.%N`
	tpm2_startauthsession -Q -S audit.ctx --audit-session

	prestartauth2=`date +%s.%N`
	tpm2_startauthsession -Q -S session.ctx --policy-session
	prepolicycc=`date +%s.%N`
	tpm2 policycommandcode -Q -S session.ctx TPM2_CC_VerifySignature
	prepolicyor=`date +%s.%N`
	tpm2_policyor -Q -S session.ctx sha256:policy.duplicate,policy.verify
	preverify=`date +%s.%N`
	tpm2 verifysignature -Q -c hmac.ctx -m devid.pub -s openssl.digest -S audit.ctx
	preflush=`date +%s.%N`
	tpm2 flushcontext session.ctx

	presessionaudit=`date +%s.%N`
	tpm2 getsessionauditdigest -c signing.ctx -m audit.data -s audit.sig -S audit.ctx
	end=`date +%s.%N`

	echo "$( echo "$prestartauth2 - $start" | bc -l )," >> /tmp/shared/tmp/log_1.txt
	echo "$( echo "$prepolicycc - $prestartauth2" | bc -l )," >> /tmp/shared/tmp/log_2.txt
	echo "$( echo "$prepolicyor - $prepolicycc" | bc -l )," >> /tmp/shared/tmp/log_3.txt
	echo "$( echo "$preverify - $prepolicyor" | bc -l )," >> /tmp/shared/tmp/log_4.txt
	echo "$( echo "$preflush - $preverify" | bc -l )," >> /tmp/shared/tmp/log_5.txt
	echo "$( echo "$end - $presessionaudit" | bc -l )," >> /tmp/shared/tmp/log_6.txt

	tpm2 flushcontext --transient-object

done

for i in /tmp/shared/tmp/* ; do
	j=1
    while IFS= read -r line
    do
		sed -i "s/^$j:.*/& $line/g" $FILE
		j=$((j+1))
    done < "$i"
 done

rm -rf /tmp/shared/tmp
echo "Runtime Measurement finished!"
