#!/bin/bash
set -euo pipefail
umask 077

# Demonstration policy:
#   1. PolicyCommandCode(VerifySignature)
#   2. PolicySigned(DA) -> PolicyCommandCode(Duplicate)
#   3. PolicyNV(factory flag == 0) -> PolicyCommandCode(Duplicate)
#
# Assumptions:
# - Fresh container with D-Bus and tpm2-abrmd not already running.
# - Software TPM transport is available through TCTI_SETTINGS.
# - NV_INDEX is free.
# - Owner and platform hierarchy authorizations are empty.
# - Patched TSS/tools support the supplied VerifySignature invocation.
# - PolicySigned supports --raw-data, --cphash-input, and -x.
#
# Limitations:
# - The DA private key is generated locally.
# - The destination parent resides on the same TPM.
# - Platform creation prevents OWNER deletion, not PLATFORM deletion.
# - Software TPM state replacement/rollback remains outside this protection.
# - Key extraction uses the original demonstration-specific blob offset.

#: "${TCTI_SETTINGS:?Set TCTI_SETTINGS for the software TPM transport}"

NV_INDEX="${NV_INDEX:-0x1500016}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf -- "$WORK_DIR"' EXIT
cd "$WORK_DIR"

########################################################################
# Start D-Bus and the resource manager in a fresh container
########################################################################

echo "Starting the resource manager..."

mkdir -p /run/dbus
dbus-daemon --system --fork

nohup tpm2-abrmd \
    --allow-root \
    --tcti="$TPM2TOOLS_TCTI" \
    > /var/log/tpm2-abrmd.log 2>&1 &

# Fixed startup delay for this container demonstration.
sleep 2

export TPM2TOOLS_TCTI="tabrmd:bus_type=system"

# Accept an already-started TPM, including startup by the resource manager.
if ! tpm2_startup -c > startup.log 2>&1; then
    if ! grep -Eq '0x0*100([^[:xdigit:]]|$)' startup.log; then
        cat startup.log >&2
        exit 1
    fi
fi

########################################################################
# Initialize a platform-created factory flag
########################################################################

printf '\x00\x00\x00\x00\x00\x00\x00\x00' > factory.zero

# No existence check: this demonstration assumes the index is free.
# Platform creation prevents the owner hierarchy from deleting the index.
# Platform authorization remains able to delete it.
tpm2_nvdefine "$NV_INDEX" \
    -C p \
    -s 8 \
    -a 'platformcreate|ppwrite|ownerread|nt=bits'

# Establish TPMA_NV_WRITTEN before calculating PolicyNV.
# Subsequent bit-setting then does not change the NV Name.
tpm2_nvsetbits "$NV_INDEX" -C p -i 0

########################################################################
# Create the demonstration Duplication Authority
########################################################################

openssl genpkey \
    -algorithm RSA \
    -pkeyopt rsa_keygen_bits:2048 \
    -out da.private.pem

openssl pkey \
    -in da.private.pem \
    -pubout \
    -out da.public.pem

tpm2_loadexternal \
    -C o \
    -G rsa \
    -u da.public.pem \
    -c da.ctx

# Trial sessions do not verify the signature.
dd if=/dev/zero of=da.trial.sig bs=256 count=1 status=none

########################################################################
# Calculate the three policy branches
########################################################################

# Branch 1: verification.
tpm2_startauthsession -g sha256 -S session.ctx

tpm2_policycommandcode \
    -S session.ctx \
    -L policy.verify \
    TPM2_CC_VerifySignature

tpm2_flushcontext session.ctx

# Branch 2: DA-authorized duplication.
tpm2_startauthsession -g sha256 -S session.ctx

tpm2_policysigned \
    -S session.ctx \
    -c da.ctx \
    -g sha256 \
    -f rsassa \
    -s da.trial.sig \
    -t 0

tpm2_policycommandcode \
    -S session.ctx \
    -L policy.duplicate \
    TPM2_CC_Duplicate

tpm2_flushcontext session.ctx

# Branch 3: factory duplication while the flag equals zero.
tpm2_startauthsession -g sha256 -S session.ctx

tpm2_policynv \
    -C o \
    -S session.ctx \
    -i factory.zero \
    --offset 0 \
    "$NV_INDEX" eq

tpm2_policycommandcode \
    -S session.ctx \
    -L policy.factory_duplicate \
    TPM2_CC_Duplicate

tpm2_flushcontext session.ctx

# Preserve the same ordering in every PolicyOR invocation.
POLICY_BRANCHES="sha256:policy.duplicate,policy.verify,policy.factory_duplicate"

tpm2_startauthsession -g sha256 -S session.ctx

tpm2_policyor \
    -S session.ctx \
    -L policy.or \
    "$POLICY_BRANCHES"

tpm2_flushcontext session.ctx

########################################################################
# Create the DSK and audit-signing key
########################################################################

tpm2_createprimary \
    -C o \
    -g sha256 \
    -G ecc \
    -c primary.ctx

# Omit userwithauth to require policy authorization.
# Omit fixedtpm/fixedparent to permit duplication.
tpm2_create \
    -C primary.ctx \
    -g sha256 \
    -G hmac \
    -L policy.or \
    -a 'sensitivedataorigin|sign' \
    -c hmac.ctx

tpm2_flushcontext -t

tpm2_create \
    -C primary.ctx \
    -c signing.ctx \
    -u signing.pub \
    -r signing.priv

tpm2_flushcontext -t

########################################################################
# Factory provisioning: export the DSK
########################################################################

echo "Exporting the DSK through the factory branch..."

tpm2_startauthsession \
    -g sha256 \
    -S session.ctx \
    --policy-session

tpm2_policynv \
    -C o \
    -S session.ctx \
    -i factory.zero \
    --offset 0 \
    "$NV_INDEX" eq

tpm2_policycommandcode -S session.ctx TPM2_CC_Duplicate
tpm2_policyor -S session.ctx "$POLICY_BRANCHES"

# Null-parent export is intentionally unwrapped for the OpenSSL simulation.
tpm2_duplicate \
    -C n \
    -G null \
    -c hmac.ctx \
    -r dup.key \
    -s dup.seed \
    -p session:session.ctx

# Close the authorized factory session before locking provisioning.
tpm2_flushcontext session.ctx

########################################################################
# Lock factory provisioning and test rejection
########################################################################

echo "Setting the factory flag..."

tpm2_nvsetbits "$NV_INDEX" -C p -i 1

tpm2_startauthsession \
    -g sha256 \
    -S session.ctx \
    --policy-session

if tpm2_policynv \
    -C o \
    -S session.ctx \
    -i factory.zero \
    --offset 0 \
    "$NV_INDEX" eq
then
    echo "ERROR: factory authorization succeeded after locking." >&2
    tpm2_flushcontext session.ctx
    exit 1
fi

tpm2_flushcontext session.ctx
echo "Factory PolicyNV rejected after locking, as expected."

########################################################################
# DA-authorized maintenance duplication after factory lockout
########################################################################

echo "Demonstrating DA-authorized maintenance duplication..."

# Stand-in for a vetted destination TPM storage parent.
tpm2_createprimary \
    -C o \
    -g sha256 \
    -G rsa \
    -c destination.ctx

tpm2_flushcontext -t

tpm2_startauthsession \
    -g sha256 \
    -S session.ctx \
    --policy-session

# Compute the exact command's cpHash without executing duplication.
tpm2_duplicate \
    -c hmac.ctx \
    -C destination.ctx \
    -G null \
    -r maintenance.dup \
    -s maintenance.seed \
    --cphash maintenance.cphash

# Bind the DA request to the session nonce and command cpHash.
tpm2_policysigned \
    -S session.ctx \
    -c da.ctx \
    -g sha256 \
    -t 0 \
    -x \
    --cphash-input maintenance.cphash \
    --raw-data maintenance.request

openssl dgst \
    -sha256 \
    -sign da.private.pem \
    -out maintenance.sig \
    maintenance.request

tpm2_policysigned \
    -S session.ctx \
    -c da.ctx \
    -g sha256 \
    -f rsassa \
    -s maintenance.sig \
    -t 0 \
    -x \
    --cphash-input maintenance.cphash

tpm2_policycommandcode -S session.ctx TPM2_CC_Duplicate
tpm2_policyor -S session.ctx "$POLICY_BRANCHES"

# Non-null destination parent supplies the outer duplication wrapper.
tpm2_duplicate \
    -c hmac.ctx \
    -C destination.ctx \
    -G null \
    -r maintenance.dup \
    -s maintenance.seed \
    -p session:session.ctx

tpm2_flushcontext session.ctx
tpm2_flushcontext -t

echo "DA-authorized maintenance duplication succeeded."

########################################################################
# Simulated DICE: generate an HMAC outside the TPM
########################################################################

# Demonstration-specific extraction, not a general duplication-blob parser.
xxd -s 76 dup.key \
    | cut -d' ' -f2-9 \
    | xxd -r -p > key.bin

if [[ "$(wc -c < key.bin)" -ne 32 ]]; then
    echo "Unexpected DSK size; check the duplication extraction offset." >&2
    exit 1
fi

echo "DeviceID Pub Key Representation" > devid.pub

openssl dgst \
    -sha256 \
    -binary \
    -out devid.pub.sha256 \
    devid.pub

openssl dgst \
    -sha256 \
    -mac hmac \
    -macopt "hexkey:$(xxd -p -c 32 key.bin)" \
    -binary \
    -out openssl.digest \
    devid.pub.sha256

# Marshal TPMT_SIGNATURE: HMAC (0x0005), SHA-256 (0x000b).
{
    printf '\x00\x05\x00\x0b'
    cat openssl.digest
} > new.digest

mv new.digest openssl.digest

########################################################################
# Verify once and generate the audit transcript
########################################################################

echo "Verifying the simulated DICE authentication tag..."

tpm2_startauthsession \
    -g sha256 \
    -S audit.ctx \
    --audit-session

tpm2_startauthsession \
    -g sha256 \
    -S session.ctx \
    --policy-session

tpm2_policycommandcode -S session.ctx TPM2_CC_VerifySignature
tpm2_policyor -S session.ctx "$POLICY_BRANCHES"

# Retain the supplied patched-stack invocation.
# Only audit.ctx is explicitly passed here; confirm that your patch
# also applies session.ctx as intended.
tpm2_verifysignature \
    -c hmac.ctx \
    -m devid.pub \
    -s openssl.digest \
    -S audit.ctx

tpm2_flushcontext session.ctx

tpm2_getsessionauditdigest \
    -c signing.ctx \
    -m audit.data \
    -s audit.sig \
    -S audit.ctx

tpm2_flushcontext audit.ctx
tpm2_flushcontext -t

echo "Verification and audit-transcript generation completed."
echo "Factory flag remains set at NV index $NV_INDEX."
echo "Temporary demonstration files will be removed on exit."