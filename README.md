# ACSAC2026-DiceL0UpdateVerifier

This is a demo container for the l0 update paper. It tests the Verification on the side of the TPM.
By default, the containers below are using a SWTPM. Thus, runtime measurements do not reflect a real TPM.
To get real results, take the steps at the end of this file.

# Repo contents

The core of the repository are two shell scripts. The policy-and-verification-poc.sh demonstrates the all TPM-side steps:
It demonstrates policy creation, DSK generation and duplication in the factory, NV memory usage, duplication after
DA authorization and L0_auth verification in an audit session. The L0_auth is generated freshly in the script to simulate
a device running DICE.

The runtime-meauserement uses a more minimal policy, concentrating on evaluating verification overhead of the audit session,
policy verification and L0_auth verification. The more minimal policy does not influence runtime here as the policy 
branch that needs to be satisfied is the same as with the full policy.

## Manage containers with docker-compose

```
docker compose build  # build containers defined in docker-compose.yml
docker compose up -d  # create and start containers (add -d to start in background)
docker compose stop   # stop the containers
docker compose down   # stop and remove the containers
```

## Access HPC container

Exit with Ctrl+d or type exit.

```
# Access HPC container
docker compose exec hpc bash

# in the container (to measure runtime):
tpm2_startup -c
NO_OF_RUNS=20 ./runtime_measurement.sh
```
Afterward, the measurements are in the shared folder.

## Access SWTPM container

Usually this shouldn't be needed, but you can do this to access the SWTPM container:

```
docker compose exec swtpm bash
```

## Replace SWTPM with USB-TPM
Buy and attach the USB TPM:
https://buyzero.de/products/letstrust-tpm2go

Then run all docker compose commands above with this additional parameter:
```
docker compose -f docker-compose-hw.yml build  # build containers defined in docker-compose.yml
docker compose -f docker-compose-hw.yml up -d  # create and start containers (add -d to start in background)
docker compose -f docker-compose-hw.yml stop   # stop the containers
docker compose -f docker-compose-hw.yml down   # stop and remove the containers
```

The other commands do not change.