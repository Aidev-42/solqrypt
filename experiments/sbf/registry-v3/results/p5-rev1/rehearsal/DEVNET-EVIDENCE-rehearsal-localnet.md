# SolQrypt M5.6 — Devnet evidence (rehearsal-localnet)

> **Rehearsal on a local validator — not Devnet evidence.** The localnet build ran with localnet-domain messages.

- Evidence assessment: complete; topology two-program-rehearsal
- Authorization network: localnet
- Program: `4cJgNtFXvoqQ5vDfHfEQSVZAE6FcRisfoVj5NaKhQw6D`
- Program ELF SHA-256 (deployed = local build): `66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc`
- Genesis hash: `FArQtzeagnhjheP6EMhShVtK8rk63bWh7mLfcqGv6Pte`
- ML-DSA-65 backend: native; commitment: finalized
- Disposable accounts: owner-a `CVzKuqQBme4xqVe5QNnrA4LkRqHciLKZwnAMgCa234A4`, relayer `H47bSpL2w1zadn8usVZ59BjvTa9qyrmsd7dtaFUPkhk6`, owner-b `EA3S8YcrtzouTZWXERiPoGiPY7PCw2UMa6zHxY5y4wua`
- Deployment record: `oLgAcm7XR3woEFY4oBrv3qXNKbXtKqdngChDQEyRCtL`; deployed SHA-256 `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324` (expected `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324`); upgrade authority `DxQ4CSJAcLPSc9tiafTeLViNmE2A3WFErRPk5RM84g9w`; last deploy slot 210
- Two-program rehearsal: the Devnet build was deployed to exercise the deployment mechanics; the scenario ran against a separate localnet-build program.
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
| deploy: deployment         | create buffer                              | `rpKHBFxE…gzs1Fuiz` |  139 |   392 |          2520 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `aJkLNEEX…MpCQgarU` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2Q4jcVnj…7m5gwtxA` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5Xc3mbmi…gmVsGSTf` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `221x78KY…kigUbSFr` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2kgJi9YC…EYq82RDW` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `54rTaw7S…vkeWTf31` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4xqcVXcb…kdcBLBWW` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `47yVK9yK…aMEqcqQ1` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3CJPL2MU…WGAE7LyE` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4Xg4JiHr…qJfHf9gd` |  174 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5wb15sjL…PX4Z6tSB` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5L44PSUT…7MseqczZ` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4WhyT3PP…m1fWdFyn` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3qtkQG2E…TQ8zNz5k` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4UUdts9H…poEjU4tS` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4S7PkMzH…TDm8Pjfa` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5TnXQryg…85xnZpMw` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3bHxaReA…icgxuLAe` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2TH9zf5F…xy3iy7AM` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4163X8Fd…Pyec2iHn` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3maTPXnb…PHob2cTs` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3VbsbDC5…jw4f6KEC` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `59A1EPFa…ZxWgBoav` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3CU617gq…A7uWQToL` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2gQjPLt7…EzjDkgEf` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `85zVfqF2…NhxkBPyU` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `tdAHYKHT…6W5cu87f` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4FoRn5A8…JHB922ea` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2aYkRHsm…obpAiEL9` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3k8cMsq8…5sgm1CDi` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4rPfopJg…s6BiJ9Ab` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5R5WGQyh…BuPqJaux` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `yTUYUriM…aFKYz3xr` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5VMAAj7p…oqxiWCm8` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `538nvcZi…wrajuYcQ` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3Rcc9qsj…kQ9Lyqr2` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3xm8wvU9…2WEkgqxp` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2waRrcCC…JZhbcaZC` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5LjKyMj8…MZYb5C2g` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4pVSKgTa…CF2waWSg` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `58CnDhVr…jqMrbFPm` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2SLC59xM…rMMkYBEh` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `bKqCT12t…UrUqBnGe` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2ZzfUaUr…pMZ5qLAH` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `28gGNGaU…Vo4FfnxK` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4eKeprbq…uhQ2PzPp` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3zeSGkzU…HNNTYm9k` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4XufNsVB…sE5QtzuU` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5PQZ9PGS…FSx9RKGy` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `WUpPTh4g…TZ2VYZZF` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `wcwNr1RY…FmakTHFv` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `YeiJRBE3…cmUmKWXr` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `Ha9n8BLg…YZrDKd2D` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4EVxDGnu…tirwLvSx` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `61sqcnpM…qaYmkfRb` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `YKCy2DG4…1j8teCGy` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2K188AWC…6E5BQE8j` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `21S1zBg8…brnEF4FE` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4ZGcWqXp…tFREVCQU` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `54UzR2Lm…7y7w7rqx` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `wonr4XUd…6LuqfouR` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5Gppa63N…KRdK32JS` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5qkdNF8R…Lk4YBPZF` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `hs9cos3G…h3c6Tf9V` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4XGdr5oo…9eUoaDAY` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2PotxroV…jbCcgjeS` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3P3mixu4…uHX8wcLh` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `QjSWQ2uq…EJFnStCi` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4RzUpGZC…khFhUGqH` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5rDoytGs…c99UJFrc` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5PB8MUsR…WxEr2BPA` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3hLJWCUY…VoCYYSV5` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `FWKtG4xC…F2vhXaXG` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2Rf46unq…AY5zoLNQ` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `65poTphx…8AqXGMFN` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `HeX2A94y…FWc623AZ` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `43ZePHvk…UiXqWAtj` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2irSgas7…N97vma9j` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5tuerdDp…Ntx4GMY7` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `57bHKEK4…7gg8Mvuc` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4DuBFh7D…TYuFqYcQ` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4zDatnfq…N3Gx6jaF` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2HAYrTXF…QkiAg3rd` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5oru725f…j62nEkhm` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `452ze7Y5…i8Q7vYVB` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5J4HcqLp…p4kC8gxn` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5QNyGthq…Fosoxhd4` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2Dr1AkZA…zNxwexTU` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2LixEfK4…YbCCbpRM` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4GqhvEHc…bCqmdSBc` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2vp69tXD…13JyrJZM` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5zz91UYo…aDnCuJmy` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `5UqE4gZh…AsvmQ4Pm` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2bhP71Vi…veRDRpn1` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2NKXRJ6M…DpuzgF1p` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `JhmPMTRS…QSPTxkFM` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2nBD9SwY…16e251TS` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2mGLAieG…9PxtYUwW` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `4WK41k2S…YaBUd1D8` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `3jyZ9Kge…4FeGc1ed` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `QiwkYQgn…zK8Rw6mJ` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2TuJsPUA…st5tEu21` |  175 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `UWRtMEvm…nxtx4PNb` |  176 |   331 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2oCSEMaG…XkuWyJNH` |  176 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | buffer write                               | `2Ujc1SCq…1kFDs6dT` |  176 |  1232 |          2370 | 10000 | success                  |
| deploy: deployment         | deploy (loader-v3 DeployWithMaxDataLen)    | `3GNpq4n1…t2xonYWP` |  210 |   598 |          2670 | 15000 | success                  |
| D3 enrollment              | begin + create stage                       | `2SddQa7j…HNTFCM1c` | 4126 |   311 |         49781 |  5000 | success                  |
| D3 enrollment              | upload key 1/2                             | `354u8vg4…rTTjsRXs` | 4158 |  1216 |          3941 |  5000 | success                  |
| D3 enrollment              | upload key 2/2 (seal)                      | `2SqaSLSC…Sf8EQecZ` | 4191 |  1216 |          5101 |  5000 | success                  |
| D3 enrollment              | precompute init grow x3 derive 0-6         | `3mWPmUuN…cNqB5G55` | 4224 |   380 |        445887 |  5000 | success                  |
| D3 enrollment              | precompute derive 7-21                     | `3oQmw2ny…NtKRQG2P` | 4257 |   314 |       1019521 |  5000 | success                  |
| D3 enrollment              | precompute derive 22-36 finalize           | `3qTwgzF8…Ys5nXLFi` | 4290 |   322 |       1046363 |  5000 | success                  |
| D3 enrollment              | stage fragment 1/4                         | `29MuhTZG…8Nb54ijE` | 4324 |  1199 |          4112 |  5000 | success                  |
| D3 enrollment              | stage fragment 2/4                         | `LnDtsSoC…kH1cTyia` | 4357 |  1199 |          4084 |  5000 | success                  |
| D3 enrollment              | stage fragment 3/4                         | `3nj1eUmd…jxJWaWW9` | 4390 |  1199 |          4084 |  5000 | success                  |
| D3 enrollment              | stage fragment 4/4                         | `3p5ngvjR…G6stGQYz` | 4423 |   736 |          4082 |  5000 | success                  |
| D3 enrollment              | activate (proof of possession)             | `5ffx75Yj…YParkikc` | 4456 |   343 |        908786 |  5000 | success                  |
| D4 counter                 | create counter                             | `2qvRXEhq…K6LySL9B` | 4489 |   270 |          8577 |  5000 | success                  |
| D4 increments              | create stage                               | `4FWy5VVs…5EtgQ42z` | 4522 |   270 |         27267 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `2L9kQdKT…6Rc12jME` | 4556 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `4hwaFfJA…5sXqA5fw` | 4589 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `2Xgoo7mS…46VgixF6` | 4622 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `5xiv5rKt…Gq6aWNkc` | 4655 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `2QRAHpcA…xFojy7Tq` | 4688 |   376 |        910361 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `2kBUMWDj…TbVkKuUQ` | 4722 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `4GupXkEo…om4YLatG` | 4755 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `HjX2gEsp…DLkwTutK` | 4788 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `3SRLg92U…dX8PWiC1` | 4821 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `vwwtqPNq…yvqJyK32` | 4854 |   376 |        910677 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `4v8nSguy…v6LRjmvj` | 4887 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `ou2nZQs3…C1bEeta4` | 4921 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `3LHhyZEA…crhdHUSJ` | 4954 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `3ptuCStg…KyPAjjKk` | 4987 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `3EqeBkYK…J915DG2R` | 5021 |   376 |        910537 |  5000 | success                  |
| D5 replay staging          | replay fragment 1/4 (old nonce)            | `io9JouRx…wXPomv84` | 5054 |  1199 |          4112 |  5000 | success                  |
| D5 replay staging          | replay fragment 2/4 (old nonce)            | `ceozmxB8…Tusc49EB` | 5086 |  1199 |          4084 |  5000 | success                  |
| D5 replay staging          | replay fragment 3/4 (old nonce)            | `3ydLNotA…cxKL792L` | 5118 |  1199 |          4084 |  5000 | success                  |
| D5 replay staging          | replay fragment 4/4 (old nonce)            | `8DY7gb21…879MfUgq` | 5150 |   736 |          4082 |  5000 | success                  |
| D5 landed failures         | replayed increment (landed failure)        | `55ksT3hm…32BkMFWt` | 5182 |   376 |          7760 |  5000 | failed: NONCE_MISMATCH   |
| D5 landed failures         | classical-only revocation (landed failure) | `3EktNYfK…9qh9B2NK` | 5214 |   343 |          6030 |  5000 | failed: STAGE_INCOMPLETE |
| D6 revocation              | stage fragment 1/4                         | `3kER55sk…MWHP5kCz` | 5246 |  1199 |          4112 |  5000 | success                  |
| D6 revocation              | stage fragment 2/4                         | `33BKKtXb…8cgMD86m` | 5279 |  1199 |          4084 |  5000 | success                  |
| D6 revocation              | stage fragment 3/4                         | `DN9eBVo2…TiSbQ3Pm` | 5312 |  1199 |          4084 |  5000 | success                  |
| D6 revocation              | stage fragment 4/4                         | `5DcALtcz…qRsKzXxP` | 5345 |   736 |          4082 |  5000 | success                  |
| D6 revocation              | revoke                                     | `3bM6DptM…6skfgY6m` | 5378 |   343 |        908630 |  5000 | success                  |
| D6 rent recovery           | close revoked key material                 | `2hEkK8mJ…qnSJYR9C` | 5412 |   270 |          7554 |  5000 | success                  |
| D6 rent recovery           | close stage                                | `37wq5d1r…xNPgHAwJ` | 5445 |   204 |          1942 |  5000 | success                  |
| D6 rent recovery           | close stage                                | `3oasET8X…yuuZ3ok9` | 5478 |   204 |          1942 |  5000 | success                  |
| owner B cancellation       | cancel enrollment                          | `4LsPEVwQ…duPUGXmE` | 5611 |   237 |          4187 |  5000 | success                  |
| owner B cancellation       | close stage                                | `3nD1KkHJ…z8jxVBB7` | 5644 |   204 |          1942 |  5000 | success                  |
| owner B partial enrollment | begin + create stage                       | `2KsZCQTf…RG2y85sq` | 5511 |   311 |         54281 |  5000 | success                  |
| owner B partial enrollment | upload key 1/2                             | `3prmAf7H…RSDC6Wjx` | 5544 |  1216 |          3941 |  5000 | success                  |
| owner B partial enrollment | upload key 2/2 (seal)                      | `5n7vsQv6…9VieYa87` | 5577 |  1216 |          5101 |  5000 | success                  |

## Simulated refusals (nothing landed)

| Step                     | Transaction                             | Program result   |
| ------------------------ | --------------------------------------- | ---------------- |
| D5 replay                | replayed increment (simulation)         | NONCE_MISMATCH   |
| D5 classical-only revoke | classical-only revocation (simulation)  | STAGE_INCOMPLETE |
| D6 post-revocation       | increment after revocation (simulation) | INVALID_STATE    |
