FROM scratch
COPY --chmod=0555 build/ledger /ledger
USER 10001:10001
ENTRYPOINT ["/ledger"]
