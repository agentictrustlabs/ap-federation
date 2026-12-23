# AP Commons private finality reader

The deployment opts into `commons-qbft-v1` explicitly in [TRUST](../trust/README.md). The public Commons Besu node does not serve the finalized RPC tag. This profile verifies QBFT commits before trusting registry reads. No transaction, balance, private record or signing key belongs here.

## Profile and data

The deployment pins chain 3431798, epoch `ep_cec0271ae98be2b6`, genesis, the two original validators in order and the last checked archive header at height 4542. See [the profile and checkpoint](../src/commons-qbft.ts). A separate operator archive holds every public header from genesis through the checkpoint. Its SHA-256 digest is `3ef4e469764ff579d0b7281b46454d7e2214dd152863c29c7683b871a6332cfb`. The [offline replay test](../test/commons-archive.test.ts) checks every parent and all 9,084 commit signatures. CI also exercises [public header samples](../test/commons-headers.json) from that archive and its next successor from the Commons gateway.

The verifier uses Viem and Besu's [header order](https://github.com/besu-eth/besu/blob/f2557d7cf650ea5595f3ddd46a260a3c16da7af8/ethereum/core/src/main/java/org/hyperledger/besu/ethereum/core/BlockHeader.java#L274), [QBFT extra data](https://github.com/besu-eth/besu/blob/f2557d7cf650ea5595f3ddd46a260a3c16da7af8/consensus/qbft/src/main/java/org/hyperledger/besu/consensus/qbft/QbftExtraDataCodec.java#L111) and [quorum](https://github.com/besu-eth/besu/blob/f2557d7cf650ea5595f3ddd46a260a3c16da7af8/consensus/common/src/main/java/org/hyperledger/besu/consensus/common/src/main/java/org/hyperledger/besu/consensus/common/bft/BftHelpers.java#L42). Both validators must commit the actual round. The block hash excludes the seals and uses round zero. The profile stops on a vote, roster change, incompatible header or height 30000. Reassess the deployment and replay the archive before renewing these pins.

## Operation

Run these checks from the repository root. Supply the absolute path of the existing operator archive.

```sh
AP_COMMONS_ARCHIVE=/path/to/commons-headers.ndjson.gz pnpm --filter @ap-federation/email-worker test
(cd apps/federated-email/qbft && node ../../../scripts/wrangler-deploy.mjs --env split --dry-run)
```

Use the split manifest, without public routes. Provision `COMMONS_RPC_TOKEN` separately on this Worker and TRUST as a read-only app token for the pinned gateway. Rotate it before expiry. No tokens travel through service arguments, URLs or redirects. Install this Worker before TRUST. Bind `COMMONS_QBFT` to `ap-federation-commons-qbft-split`. Its private `verifiedHead()` returns a fresh checked checkpoint or null.

Every two minutes and on demand, the deployment's single Durable Object revalidates chain, genesis and the previously checked header. It retrieves up to twelve consecutive numbered successors and verifies all of them. A gap takes additional refreshes. A partial, changing, stale, future or unavailable observation cannot authorize a grant. A header expires 300 seconds after its block time. An idle chain can expire. The reader never generates transactions to change that.

TRUST independently compares the exact height, hash, timestamp and state root at entry and exit. It uses canonical EIP-1898 block hashes on contract calls and code reads, including grantor status signatures. Contract responses depend on the pinned gateway's execution of calls against that state. The verifier checks the signed block commitment and does not replay the EVM. Validator signatures establish the quorum of this deployment. The two validators can have the same operator.
