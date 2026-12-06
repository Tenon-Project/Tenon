ARG RUSTFS_RC_IMAGE=rustfs/rc:v0.1.37@sha256:7e93fd410a8fe51514f89373e093392c92095b98dc6140335fcfe956810c4c80

FROM ${RUSTFS_RC_IMAGE} AS rustfs_client

FROM postgres:13-alpine@sha256:fb9065b6e3e213bdc07edd372a5b2a26245840b7fb65d1fd8b6700106d51805c

COPY --from=rustfs_client /usr/bin/rc /usr/local/bin/rc

RUN apk add --no-cache coreutils git python3 tar
