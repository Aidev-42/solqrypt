# SolQrypt M5.6 — Devnet evidence (rehearsal-localnet)

> **Rehearsal on a local validator — not Devnet evidence.**

- Program: `Hxi5zYoTkLGzpYJ6PXvCvaKo5YpJHaW5fD3FbiLCTdo6`
- Program ELF SHA-256 (deployed = local build): `66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc`
- Genesis hash: `CDdE7mhaTFfGcFw7Si3fnisQPbRX95WCPvr6bZDSWsEP`
- ML-DSA-65 backend: native; commitment: finalized
- Disposable accounts: owner-a `4DG8sqS2mbREF3koETrMzEAXecet5emYFKkiSWmL9rdk`, relayer `9Vi9UGFjBBkobe5cZZ2xvfmnCGD5VRhdWhzBkU4bR734`, owner-b `4jw6VEZEn1QXE6FPAnosDvEhFMkFA3Hymfv4uZmnoL1B`
- Deployment record: `FWyyhBSdBmN2WeWamMFv1RhY9gnRxL4KLXgSTRg5HNd2`; deployed SHA-256 `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324` (expected `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324`); upgrade authority `HfzuYfzG9Lw8ZKCuVR5qjMempWUMyiBTUJZDP4cvkR7F`; last deploy slot 201
- Deployment cost: 107 transactions; deployer spent 0.666569320 SOL against an estimate of 0.666569320 SOL (within ±10 %)
- Rehearsal: the Devnet build was deployed to exercise the deployment mechanics; the scenario ran against a separate localnet-build program (the Devnet build binds the Devnet network id).
- Re-verification (D8): PASS — 154 transactions, 0 mismatches

## Gates

| Gate                              | Result |
| --------------------------------- | ------ |
| D1 cluster                        | PASS   |
| D3 enrollment                     | PASS   |
| D4 increments                     | PASS   |
| D5 refusals                       | PASS   |
| D6 revocation and rent recovery   | PASS   |
| owner B interrupted and cancelled | PASS   |
| D2 program hash                   | PASS   |
| D7 limits and costs               | PASS   |

## Transactions

| Step                       | Transaction                                | Signature           | Slot | Bytes | Compute units |   Fee | Result                   |
| -------------------------- | ------------------------------------------ | ------------------- | ---: | ----: | ------------: | ----: | ------------------------ |
| deploy: deployment         | create buffer                              | `4P1XSpMJ…ZNgocs19` |  135 |     — |          2520 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5dGb8MUm…bzyWh4Ui` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3jvmHZDf…cNG61SPK` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2zLCRqv8…rDjrdghD` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2cYp22Px…uzLdqgH8` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `7gF62qEz…R1Ak1TEY` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `gCvigVj7…XK2rtxhP` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3XC3ZFLH…PuG6Aqd1` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3ivXPWKc…RYz44FTd` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5kZg55bh…XN6qteBw` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5Ce1Drhf…155zozD8` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `j8e2mnRm…8htcfts9` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3ZNpP7CY…BUknYSYo` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `51ci5L7f…8a1KA3io` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `xd5bUuHG…dMMcZkwF` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5Drk1Ti6…Adz8CsfR` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2CBdakVM…j3Ufv3fW` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4uKGgKaA…zWZ4fQJG` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2KVZbKBb…s89uoi5t` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5sFfHdNR…W37NWDHa` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5KM8mUmQ…8KvxFvDV` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3Hf4ZGh6…nyoPnzLJ` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4aVz9LEr…FR2HA3yD` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `1iCegvjQ…7hN1H26V` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `37GwMvcD…PsGWaZ8T` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5WUSjR5a…XdAchetx` |  167 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2emJuxLM…8SNPQDRK` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5AsFzGTX…QvvXb2yg` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `33ospA5N…9eZSoVzs` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2UyU7jyf…U3fzGwts` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2m6fjxdM…1KT3q7NK` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `Dm7VgA5B…GSnmkUNb` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4xwrRJjG…QdrowXQd` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3MQvpzQk…7ANTsyQY` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2Au2hyee…wvc498GU` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3RjxPFQg…wKDSTNGH` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4hu4YT3n…VR2RnRiw` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `37ty3xky…4N1SaLDk` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `39MQepc2…7KeQXrwd` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5vz1NKma…q7cvvrmv` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `524VY8Yf…GoJ7Y3yw` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3rEU22Se…XjACSJTB` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5zCFyoAp…1m2igEc4` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `WiMcokvP…eLs9pNWc` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2sVcmaQC…3kRjjR8W` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `219exHVX…NHd3VhJN` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `62oUjxR4…EhnArk5v` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5HJLCs7s…U7CzMgJc` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3qA6RyLo…JY15uRcR` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4LN7ucFM…YVqZ5nGk` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5DDMAd9B…1T66XAKF` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5Mn4fokr…PqT6mxuG` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4uYutiRG…ezJsoxxe` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `VMozbTHa…K3Zayne3` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3cGhMKEE…Yk2GVnVs` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3FMawRRT…pahfUESs` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4nip1toq…Xq9atYjX` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4tUnocJq…7WGd59Qj` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `416sFe4T…EJYGmqQT` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `632gf1jH…vinMAhXF` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `7MrrW2Vb…UbdcYW7C` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2bjpTbaC…j12iG6SW` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `56VHswG1…AbNFkmcr` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4HATZx2X…eAEunjE9` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4JVtfi5d…trj7Z65A` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2kKBF5GN…ti6mmsC7` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5RjoYncu…uWbgpsfQ` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `dD1Nedni…f1PoNmkv` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `28JELfoJ…brPh2ggJ` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `39gqbKgG…TP7rC29C` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3tEsDFxx…fnCvCvVE` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `G26FMP1Y…3E11sDZ1` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `yaDiUzSA…43vQ2Ck7` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5XY41G6H…2Qta43zr` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3EiPAqGp…5h5ofYFp` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4uTbuMjc…2HMh1oK1` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5SA2UgtV…F3HEmnM4` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4174Zg9T…jA6wgN22` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3FDyiy61…4AxHYkv4` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `51bDdNdc…cC8giVWA` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `YZLZHP9R…ZUkDhg9P` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3WNfVuS5…Fj6SVijw` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `bV43Wsmq…y5yE72rA` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `6sGgxSDS…PfjwVNxd` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2poZ4Q8p…vrg7bhtF` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `24x1pjEN…f94Qfqqf` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2yvMmDjH…LLNJMiaw` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2zA1C3Gn…69o9mjir` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `26vjdEZr…WJ269pVW` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `25Z3nfGY…sW5phQXE` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4TBuEeKH…QN7BTXtS` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `21Kp9FYg…7wBbQnKZ` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2K1Buhsv…CeQTgRSg` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5BUXCQZT…sKgcBjGV` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `66WBXRvE…rGhGtWpg` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3s1BMad7…wFLb5oZs` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2kJozBVh…CE4f9X3a` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5xYgx43q…813Px7Bm` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `k6DRFHtK…mvXqgg2v` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `RxeVAUvd…mYfuQLqX` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `PnvWFLri…e3bkGHiv` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4Avc3RUM…Q87eYcgR` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5eTB325U…vnqLds2r` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4h8idbHf…SdGp9tHo` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2Gr13pt3…jPgALorL` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `MRGwQtwV…6HaewzAW` |  168 |     — |          2370 | 10000 | success                  |
| deploy: deployment         | deploy (loader-v3 DeployWithMaxDataLen)    | `3orDTqxV…9FSFpYUw` |  201 |     — |          2670 | 15000 | success                  |
| D3 enrollment              | begin + create stage                       | `2zitGo1K…pCjjr2U6` |  335 |   311 |         57281 |  5000 | success                  |
| D3 enrollment              | upload key 1/2                             | `65hA8QQL…9xocoeNx` |  368 |  1216 |          3941 |  5000 | success                  |
| D3 enrollment              | upload key 2/2 (seal)                      | `3RDc8Ztf…CWzZC4Vi` |  401 |  1216 |          5101 |  5000 | success                  |
| D3 enrollment              | precompute init grow x3 derive 0-6         | `Kkq17A5y…7Y7ixDjk` |  434 |   380 |        439887 |  5000 | success                  |
| D3 enrollment              | precompute derive 7-21                     | `3yFLXU5e…CqEuHkxg` |  467 |   314 |       1019505 |  5000 | success                  |
| D3 enrollment              | precompute derive 22-36 finalize           | `61LDKkdT…cb6gRJFn` |  500 |   322 |       1046363 |  5000 | success                  |
| D3 enrollment              | stage fragment 1/4                         | `474vz4mi…Xt5FhfwE` |  534 |  1199 |          4112 |  5000 | success                  |
| D3 enrollment              | stage fragment 2/4                         | `3g1SXm22…fRMpfr8o` |  566 |  1199 |          4084 |  5000 | success                  |
| D3 enrollment              | stage fragment 3/4                         | `2DoB3jFp…kq4KQzNd` |  600 |  1199 |          4084 |  5000 | success                  |
| D3 enrollment              | stage fragment 4/4                         | `5QZ578AA…rFvDXbb4` |  633 |   736 |          4082 |  5000 | success                  |
| D3 enrollment              | activate (proof of possession)             | `3H69BwJm…e5krxqhj` |  666 |   343 |        908891 |  5000 | success                  |
| D4 counter                 | create counter                             | `35hqnPPw…a7ksja4e` |  699 |   270 |          5577 |  5000 | success                  |
| D4 increments              | create stage                               | `2YsoajPN…mcHSj4HV` |  732 |   270 |         25767 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `R45ds1Nw…uxhZV8qF` |  765 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `52TLu1a7…J7peTouE` |  798 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `2vECJDhX…obYCwxUq` |  830 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `33cjPFwU…PDB6Ypv8` |  864 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `G27DbtCP…VHTVSaRA` |  897 |   376 |        910534 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `TQZ84w4E…Te3GLnFV` |  930 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `4xnnTFB8…FQHCgkVT` |  963 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `3sb4Sbmj…EN3yyQxG` |  996 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `AJT84GhK…kKU66Gum` | 1029 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `4sBmoAAZ…nJVtKiJr` | 1062 |   376 |        910426 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `2svTjFsA…NbpsuVeG` | 1095 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `tEEUWFB9…szCMGs6i` | 1128 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `47uL34LH…669EfQ2Q` | 1161 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `5t2ENd6C…4svKHaMP` | 1194 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `643GMFrY…G3huJUnb` | 1227 |   376 |        910462 |  5000 | success                  |
| D5 replay staging          | replay fragment 1/4 (old nonce)            | `3UzBMyC6…NEsFZvjs` | 1260 |  1199 |          4112 |  5000 | success                  |
| D5 replay staging          | replay fragment 2/4 (old nonce)            | `4yctzkWw…Qc5hGwg8` | 1292 |  1199 |          4084 |  5000 | success                  |
| D5 replay staging          | replay fragment 3/4 (old nonce)            | `4MVVxZba…bTLkcoqo` | 1324 |  1199 |          4084 |  5000 | success                  |
| D5 replay staging          | replay fragment 4/4 (old nonce)            | `K2FWJFNT…x3V6SJNr` | 1356 |   736 |          4082 |  5000 | success                  |
| D5 landed failures         | replayed increment (landed failure)        | `8rkhcPgu…CRAwMy7d` | 1388 |   376 |          7760 |  5000 | failed: NONCE_MISMATCH   |
| D5 landed failures         | classical-only revocation (landed failure) | `4WZxPBCo…9ghi4hCc` | 1420 |   343 |          6030 |  5000 | failed: STAGE_INCOMPLETE |
| D6 revocation              | stage fragment 1/4                         | `58Cd1HJC…X6yiM4Cm` | 1452 |  1199 |          4112 |  5000 | success                  |
| D6 revocation              | stage fragment 2/4                         | `4aFtxSzY…PyreGzWb` | 1485 |  1199 |          4084 |  5000 | success                  |
| D6 revocation              | stage fragment 3/4                         | `33VyQkax…GGJL1SLd` | 1518 |  1199 |          4084 |  5000 | success                  |
| D6 revocation              | stage fragment 4/4                         | `6LsrFtL5…HRYWYbKb` | 1551 |   736 |          4082 |  5000 | success                  |
| D6 revocation              | revoke                                     | `3tVoetXB…8ZvzV2Fe` | 1584 |   343 |        908615 |  5000 | success                  |
| D6 rent recovery           | close revoked key material                 | `5iUvrNXn…BXVniCdX` | 1617 |   270 |          7554 |  5000 | success                  |
| D6 rent recovery           | close stage                                | `5Hp34xvE…vAJr2ggY` | 1649 |   204 |          1942 |  5000 | success                  |
| D6 rent recovery           | close stage                                | `3T9ZxQkK…KJ3Tt3HA` | 1682 |   204 |          1942 |  5000 | success                  |
| owner B cancellation       | cancel enrollment                          | `3WV54epS…zLUBUTe7` | 1814 |   237 |          4187 |  5000 | success                  |
| owner B cancellation       | close stage                                | `2d76n4PR…3skUe6GS` | 1847 |   204 |          1942 |  5000 | success                  |
| owner B partial enrollment | begin + create stage                       | `5KZwDrwr…5jEr3Uvz` | 1715 |   311 |         52781 |  5000 | success                  |
| owner B partial enrollment | upload key 1/2                             | `iLSaz9x3…ap8nayxU` | 1748 |  1216 |          3941 |  5000 | success                  |
| owner B partial enrollment | upload key 2/2 (seal)                      | `2SKWeLZx…cQ3KftZE` | 1781 |  1216 |          5101 |  5000 | success                  |

## Simulated refusals (nothing landed)

| Step                     | Transaction                             | Program result   |
| ------------------------ | --------------------------------------- | ---------------- |
| D5 replay                | replayed increment (simulation)         | NONCE_MISMATCH   |
| D5 classical-only revoke | classical-only revocation (simulation)  | STAGE_INCOMPLETE |
| D6 post-revocation       | increment after revocation (simulation) | INVALID_STATE    |
