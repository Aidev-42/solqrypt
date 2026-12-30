# SolQrypt M5.6 — Devnet evidence (rehearsal-devnet-elf)

> **Rehearsal on a local validator — not Devnet evidence.** The actual Devnet build ran with Devnet-domain messages; deployment and scenario used the same program.

- Evidence assessment: complete; topology single-program
- Authorization network: devnet
- Program: `oLgAcm7XR3woEFY4oBrv3qXNKbXtKqdngChDQEyRCtL`
- Program ELF SHA-256 (deployed = local build): `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324`
- Genesis hash: `FArQtzeagnhjheP6EMhShVtK8rk63bWh7mLfcqGv6Pte`
- ML-DSA-65 backend: native; commitment: finalized
- Disposable accounts: owner-a `GNJ5kTyyypZGftbWwCFHScbYFQCKa6B5go7EgUbVS6nw`, relayer `EJQV1Kry1wzjwB61SyiJjQtCB7sRajwfQRokSZvHNuMg`, owner-b `CwW9eMx6P6TfQEcBr9qzAAgRV2HLvLoyupagUdJn8X8p`
- Deployment record: `oLgAcm7XR3woEFY4oBrv3qXNKbXtKqdngChDQEyRCtL`; deployed SHA-256 `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324` (expected `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324`); upgrade authority `DxQ4CSJAcLPSc9tiafTeLViNmE2A3WFErRPk5RM84g9w`; last deploy slot 210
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
| D3 enrollment              | begin + create stage                       | `Jb8kcsTV…4GNrBWXh` |  244 |   311 |         49781 |  5000 | success                  |
| D3 enrollment              | upload key 1/2                             | `5K3W6Hsq…k5tYgzGw` |  277 |  1216 |          3941 |  5000 | success                  |
| D3 enrollment              | upload key 2/2 (seal)                      | `sdboL4eP…qDvs45Ws` |  310 |  1216 |          5101 |  5000 | success                  |
| D3 enrollment              | precompute init grow x3 derive 0-6         | `4U2EHSKS…6wnwj1JS` |  343 |   380 |        441387 |  5000 | success                  |
| D3 enrollment              | precompute derive 7-21                     | `vzAZhacC…hh6a33wC` |  376 |   314 |       1019505 |  5000 | success                  |
| D3 enrollment              | precompute derive 22-36 finalize           | `3acrwW6A…Y2AELwdR` |  409 |   322 |       1046331 |  5000 | success                  |
| D3 enrollment              | stage fragment 1/4                         | `4uMedwQS…c2VvtDbZ` |  442 |  1199 |          4112 |  5000 | success                  |
| D3 enrollment              | stage fragment 2/4                         | `5Lar17h5…4FBVb8fV` |  475 |  1199 |          4084 |  5000 | success                  |
| D3 enrollment              | stage fragment 3/4                         | `3E4tEvWj…5xXGupba` |  508 |  1199 |          4084 |  5000 | success                  |
| D3 enrollment              | stage fragment 4/4                         | `4qoYqqHE…2xY1ChvB` |  541 |   736 |          4082 |  5000 | success                  |
| D3 enrollment              | activate (proof of possession)             | `4gffbCdQ…8aY4X8mF` |  575 |   343 |        908781 |  5000 | success                  |
| D4 counter                 | create counter                             | `2hvoXDsZ…AtcRqTQH` |  607 |   270 |          5577 |  5000 | success                  |
| D4 increments              | create stage                               | `4Bfyi3q9…9M2Jy2R8` |  641 |   270 |         30267 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `zD2JM8h7…UpyhXEDD` |  674 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `33z9Gjff…rUJZfKy3` |  707 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `3at9EbQu…yr3hGcfj` |  740 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `2Zu1zDEi…zPR7M8jD` |  773 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `2MjtRUWn…KaZypSBk` |  806 |   376 |        910250 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `2Z8zdfij…HTE1wJMF` |  838 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `3JmWbW4h…z8HaFTka` |  871 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `46MUpaqv…F4ATNGWK` |  904 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `YHnZZxSb…fMaMQpDy` |  937 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `22Ugdmro…mQSsCj4x` |  970 |   376 |        910493 |  5000 | success                  |
| D4 increments              | stage fragment 1/4                         | `3HFCP8km…ucA4PdzD` | 1003 |  1199 |          4112 |  5000 | success                  |
| D4 increments              | stage fragment 2/4                         | `5hSk5VE4…EEV5PUwB` | 1036 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 3/4                         | `3LhMVXax…4EV7iL6j` | 1069 |  1199 |          4084 |  5000 | success                  |
| D4 increments              | stage fragment 4/4                         | `4LEDRq12…g5WSQFQF` | 1102 |   736 |          4082 |  5000 | success                  |
| D4 increments              | increment                                  | `2kycX9AC…suJhqbai` | 1135 |   376 |        910340 |  5000 | success                  |
| D5 replay staging          | replay fragment 1/4 (old nonce)            | `3qCQ1ahB…dZt8ZLmJ` | 1168 |  1199 |          4112 |  5000 | success                  |
| D5 replay staging          | replay fragment 2/4 (old nonce)            | `27bQTaNa…1stf6p4u` | 1200 |  1199 |          4084 |  5000 | success                  |
| D5 replay staging          | replay fragment 3/4 (old nonce)            | `K8S5xeae…jMoWtozc` | 1232 |  1199 |          4084 |  5000 | success                  |
| D5 replay staging          | replay fragment 4/4 (old nonce)            | `23KhE2Bc…KQP1XimW` | 1264 |   736 |          4082 |  5000 | success                  |
| D5 landed failures         | replayed increment (landed failure)        | `3v71GtcN…bxggZGZP` | 1296 |   376 |          7760 |  5000 | failed: NONCE_MISMATCH   |
| D5 landed failures         | classical-only revocation (landed failure) | `4aRNebFT…bRWujBCn` | 1328 |   343 |          6030 |  5000 | failed: STAGE_INCOMPLETE |
| D6 revocation              | stage fragment 1/4                         | `2exfhZVa…d6q7kh1A` | 1360 |  1199 |          4112 |  5000 | success                  |
| D6 revocation              | stage fragment 2/4                         | `2QUnCFNe…N4KMXunS` | 1392 |  1199 |          4084 |  5000 | success                  |
| D6 revocation              | stage fragment 3/4                         | `5SrciA7w…aZ9Z2nv6` | 1425 |  1199 |          4084 |  5000 | success                  |
| D6 revocation              | stage fragment 4/4                         | `39f8UC9T…cX9y6avR` | 1458 |   736 |          4082 |  5000 | success                  |
| D6 revocation              | revoke                                     | `2NS6gfTf…HPFu5zuQ` | 1491 |   343 |        908613 |  5000 | success                  |
| D6 rent recovery           | close revoked key material                 | `2rU4qrgy…MuPbZ9mM` | 1524 |   270 |          7554 |  5000 | success                  |
| D6 rent recovery           | close stage                                | `5AtQHE3B…2K6SMW1Z` | 1557 |   204 |          1942 |  5000 | success                  |
| D6 rent recovery           | close stage                                | `5ETP8NBQ…Njh1LSVz` | 1590 |   204 |          1942 |  5000 | success                  |
| owner B cancellation       | cancel enrollment                          | `49qiHZi2…iACiRSRY` | 1721 |   237 |          4187 |  5000 | success                  |
| owner B cancellation       | close stage                                | `41vMWAUk…g92F4CzN` | 1754 |   204 |          1942 |  5000 | success                  |
| owner B partial enrollment | begin + create stage                       | `3NbTniyM…UxK6K3U3` | 1623 |   311 |         52781 |  5000 | success                  |
| owner B partial enrollment | upload key 1/2                             | `5Upykatf…47sfpotD` | 1655 |  1216 |          3941 |  5000 | success                  |
| owner B partial enrollment | upload key 2/2 (seal)                      | `2SYyja3V…9RfEjGyZ` | 1688 |  1216 |          5101 |  5000 | success                  |

## Simulated refusals (nothing landed)

| Step                     | Transaction                             | Program result   |
| ------------------------ | --------------------------------------- | ---------------- |
| D5 replay                | replayed increment (simulation)         | NONCE_MISMATCH   |
| D5 classical-only revoke | classical-only revocation (simulation)  | STAGE_INCOMPLETE |
| D6 post-revocation       | increment after revocation (simulation) | INVALID_STATE    |
