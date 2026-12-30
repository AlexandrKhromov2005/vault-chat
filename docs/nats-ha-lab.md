# Kubernetes JetStream HA acceptance (lab)

This test is isolated. It requires the already marked disposable QEMU guest
used by the Patroni runner, a local Docker socket and an exact pinned official
NATS OCI archive. The three kind nodes share a physical host. The test does not
establish physical availability or kindnet NetworkPolicy enforcement.

Build the synthetic probe from the same commit, as a static Go binary in a
scratch image `vault-chat/nats-ha-probe:course-lab` (entrypoint `/probe`).
Stage that image and the exact `kindest/node` image in the disposable guest,
then run:

```sh
python3 tests/ops/nats_ha_acceptance.py --archive /private/nats-pinned.tar \
  --archive-sha VERIFIED_ARCHIVE_SHA256
```

The fixture checks the selected digest in all three nodes; it issues separate
client and route CAs, validates the three bound volumes and Raft replication
for stream and consumer, then crashes **only** the owned logical node containing
the stream leader. The Auth probe stays connected to the initial leader until
the crash and must reconnect to a survivor and consume the retained signal.
The Chat probe verifies PubAck and deduplication by repeating the stable signal
ID. New delivery is checked while one broker is down, then the original node
is rejoined and both Raft groups must become current before another write/read.
The test rejects an unrelated certificate identity issued by the client CA.
On success only the owned kind resources are deleted; failed labs may be
retained in the disposable guest for diagnostics. Never invoke these fault
checks on a production cluster.
