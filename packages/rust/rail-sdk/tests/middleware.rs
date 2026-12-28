// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! SPEC-009 Rust downstream middleware tests over shared Go vectors.

use rail_sdk::clearing::parse_clearing_receipt_header;
use rail_sdk::middleware::{ClearingVerifier, ClearingVerifierConfig, verify_trust_bundle};

const ED_PUB: &str = "174553b456dddfc6908ecab1c101fe6ab21e2baa0617795b7d43a63482993fd5";
const MLDSA_PUB: &str = "f545997bd626ed85ed0eae8479d3b6c744a4d31a2ae934234a205f03d8b8ecc042e7b36a86b37530854f9870bbfd68d09a6bac46128fe22e2665f8792e1516a8e2dc233b77cbc6a9177097b95764424648b3e6edfcc53e60c8417931183a27731193820e6e7943509666d12bcc32745e2be7f51b6666ff22e538052c954469fe039f1a3ded4145b8293ca95da0e976f2fbe3f4596465c165823a1e6239555f7ac5fb548da8521264dcd03c48b55ae0a94a7ad40e0545b2a188c12abf4101ed5d46b3438d067854cf820a4711e8bdbc3b7fb5a7ddb171f253fee9901fcd916425601e4545c97f9d44858e2f3212ba62ad3d6be74a3143d508622eedb18d37760c2ae700bfc90055b96f371977cb726f911825e991a45c331bf7bf85013ee198b9ad1d20837e45aa9a4f7a5a5e6dff249c8a8eebd6d7ecafc79beb59ea6fa5acc014827baa4ee1593165c0f0ad80e86626599574887a128f6f62df9f64d9278c3065fff0396140ff8b227368a1f116bcaa36ea183dcffc7687bf9f9b1aad0b13491f650ca829e9b6e9998c5809f1d73036184d865101de0c42a91b1e7a5c542a72b45932db8541899d87758364f2857b8f8f4fe0cfbfc4dcb7ff1f0317ead60016e32d8b65d4473eef8507f37dcf148bbebf1caa840eb19c72b9a517270e46fdd29f0c3c9e99f5f646178eca9cc622da7730844e60965c4da4385e296b13b8c6eef00ec1971f4c8f10438e78d475d83dad7fdfbca3e6d1c8ad6d8137a2a1c23ccfc636a905c174d005c965872aec70bcb3dd4142af7e2923da053e58d8fab8c00465b68ac8eea31d3f54e6aa9c7d20c6a0d4ae8eb935d9cb9a7c955b220a188314b11836c4ccd29e0d794c8719e13065943b3ed0f9ccdc1500138f31f1dee0860c4c1d1d769bfa6d27b0e380d1c9daa74efbe1554fbc97d590e0073dee41237019ddd16829b6d9a7477f36413be822826aa86d01583275e2d95ea3efabfb65a74187d88790752760613a1cede060e9f683af6428d389e932e72e23aa6c9efc5b04d76721bba01a53917c60ada03936eae87064b4bc079165ea222f68522642c9320510d397f0a87f80aad1544d12d70b228b82f750208b10908d4f54f92b35187b7e5c57e3a5375ca03fea6016097879faa9febafabceb06b70dafadbcca6443cf7365f7eb271d23cf69eae6130065e3efb1da8a3625a2eb75861bad722e8af87a0f671eea2696023c435a386599a428f6a02cdbffd35c11394263d0780ac21574e7b7ea807c138fad1bda0a5ab0dd37a26ef31a0eeac69e0f9d75c2bb5fa1f18526407f187f4d7dd44da0afc08db5c061f1b337ea4c10dab32af3c1adf0b0147f7d9016ed06849fbb169d57b93fcf9f1f2ad9c1d17e7057f3ae067847e095f362d156ca1bdb163f9997c639328a77e01512fb0aa77269cbf3d3016dede5423bbfad22656db6ba920cdce203ddecd61dd7ff261b3ba267ad85e85fc21321dc6ebf5a0ebc81522382708d8b6c353bc91341361afb4512c57f620b845c43f647ee6bdcf4dc1b09b11e7184e71ae1c9eeab00bd594634b37aba969b02a4deb936f61deef8c2ca2110dd09d14fc0aa2b9a4221413b2be271a4ffe16d8b23414edce84ec3bc577029c82c99b134c9a0ed8e64b944288d6dafc6f262d390169bde806598586eafd513873671f61a50ca15e629ad26c1a1d44bf9f7d299187cb59ada6e1812061da32c6a47f97f1ccfe806b343f81ee73eb4bb5e0d68c7122fcd22892ff3a265e9fd72c969b1b7498c42127f01c59276229ea5a5dee4ed74efb9c690e7a72ed3800f08e18c52428aa3159b066fe10f5c4c7bad8598e11599c424771aaab910cfa5bda705766dd978f1638e620ef144d4dc9fd13d5867b6b6a899b2413690d916a4e2f1f4048330218528148fe0bbfbd533bc3f968473688ba0a495d3fdff445d9b305883f0b481f6e7381936210fb28db3314adcb6c00290d23d74462056d6a9ab1eec698b5f3a62c7a65a33d85a29b3d4fbcce35af08f1df709ca66beae3d8074f2bcae3b4003673f44c5b112cbd537bcc6cc67c355a31ab0b7eb8b402c57ce7f0f7d01eb5ef419e9d150edf24a8b7c306afa3da7f1e5c524ed0d63ee04df9c78cc1b698878d2a4fcaa5de5227b0ea04be256768d81abfa79dfb47f8176de065121b648446b9a807a34ac0f2e89d7a4b4fee88e9d0a09f2b376c9aa4db31ec04e3ca3b0beb4d502b9c445f2c817f67db910be0a73efcb7f0c1bdaada24b022479dcc1bfbec9031c6ad04c5e2b09763a069b9eedb6534ac0b299970ffa758f7475e1c6b1f9b3d33de1552e4077d76f1ce904c6a9d0620667874929468dc8991eab207c2008b4598d8c17bb93f5a2a80857eac14ae1bd60d9428ca729437ed18778cdbf5c363df834e55ff0742549fc56f0a16a470bff351a08a1dff11eaa14cc32c31e2039950ab5bcedef8c7627391785ff1ddeb4d9bea2feddf61a07c67d19e962714127b419e7d278749b15ba45097f1036a141e10b299558f9e8cfbb1f5559c3aa0167f8af809e2fe7652807b1b6f1b6f850fb505cfa5ec7accba7ed5adb47d76d8eb37db9b6272bb43a1f53b61ea4d02bc30f18404b309966d634ba681dbeaff88baecbbb942089e3fd7c0313b768355781db35811257054a5daa3e3e587cb413aa778d0b6c85ee0e095836d77aeb0252abb2f630d454ae78a4a4d43e84ca5324523819a28d7c8cebd0c07e4a6f9232365e240b4f8f8a34025f942e";
const ED_RECEIPT_HEADER: &str = "0oRDoQEyoFkBoZgaAhgqAgFwYXBpLmV4YW1wbGUudGVzdBkBu2wvdjEvZWNobz94PTFYICVtUsfQBG5jKgpn9XHe6SW9Eizqc6Y4pYX5wqAw4JnuWCCva1uxDpZFmmf6T-oV7PrN7bzBQ---fhQn0YYU3ru7rg5YIKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqWCBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVB3d3d3d3d3d3d3d3d3d3d3UIiIiIiIiIiIiIiIiIiIiIgBAQEAWCBmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZlggu7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7ttYXV0aG9yaXphdGlvblggAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABYIMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMWCAbN09jlG3AkbHdTOkB3yJzG5vCMq1xLVYDD_lYxoj6axsAAAGbdtqoABsAAAGbdt874FhA-AstifOE_f1VobdFQlD0L_VLyqA-QmayXdLE4Hdjsjs21nq7q-4z2dg7dvI-OjGTKBylIqLRVSQgY4OiT55wBQ";
const HYBRID_RECEIPT_HEADER: &str = "2QGPglkB7dKEQ6EBMqBZAaGYGgIYKgIBcGFwaS5leGFtcGxlLnRlc3QZAbtsL3YxL2VjaG8_eD0xWCAlbVLH0ARuYyoKZ_Vx3uklvRIs6nOmOKWF-cKgMOCZ7lggr2tbsQ6WRZpn-k_qFez6ze28wUPvvn4UJ9GGFN67u64OWCCqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqlggVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVQd3d3d3d3d3d3d3d3d3d3d1CIiIiIiIiIiIiIiIiIiIiIAQEBAFggZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZYILu7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7bWF1dGhvcml6YXRpb25YIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWCDMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzFggGzdPY5RtwJGx3UzpAd8icxubwjKtcS1WAw_5WMaI-msbAAABm3baqAAbAAABm3bfO-BYQPgLLYnzhP39VaG3RUJQ9C_1S8qgPkJmsl3SxOB3Y7I7NtZ6u6vuM9nYO3byPjoxkygcpSKi0VUkIGODok-ecAVZDpzShEShATgwoFkBoZgaAhgqAgFwYXBpLmV4YW1wbGUudGVzdBkBu2wvdjEvZWNobz94PTFYICVtUsfQBG5jKgpn9XHe6SW9Eizqc6Y4pYX5wqAw4JnuWCCva1uxDpZFmmf6T-oV7PrN7bzBQ---fhQn0YYU3ru7rg5YIKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqWCBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVB3d3d3d3d3d3d3d3d3d3d3UIiIiIiIiIiIiIiIiIiIiIgBAQEAWCBmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZlggu7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7ttYXV0aG9yaXphdGlvblggAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABYIMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMWCAbN09jlG3AkbHdTOkB3yJzG5vCMq1xLVYDD_lYxoj6axsAAAGbdtqoABsAAAGbdt874FkM7cqFvuxkcweS2-wdmStCdv-PlXCGnIzd7cmIsLm_SR9gGNKzUsbN2tY_XPLQiQY2nyeuxPAq4QQeb-pkcNKUnRnnxD-mFZS4p-IkQ9u8dYvxgVcMogvrpzSmce7La_1F1VMV0JKsmidRddaifr_Eq2hsXd_WMc70BNm86p53YGoJsqlZehbTA4pEi3RLweB_8BnjrReC2T8BZQvwcMVc35qoU3wKyjihfB4FxDP8-u8cdDcIlHWFMglQBS9iY_4mJJoXMRBatDqlcUCGoOUU7Sexdnb3mCmjn5yl2cFusCos-miN5gydK94N4u_oYxh-qyCY72eWpRZFe5oAXvjkMiD4Py0xtHn0ttjjNfBn6j3TffEq8a7d6IztNGAKIzrH2-YNc_qu5wnJ1ZsODLPR9BRd3mMVioMfWu22zd9zrP7NiRe9Y24yyfJ_yHKCi2gy2Xo5fc2Oo54r9FM-AeevEByE5vZQRmRYiqr8GU1SfbAbz6BQXVGjbV76o05GMsLdxXjfNznxv5D_GQnupu4-aiP05TDqeSy26AiOk7yz1SCDgNU2UPCMTiNQojbhqUPOLIxpNhUJcAcyhAFSrSUrK3TeRvNGNi6IHPJ2BYHjfeQma0YugeLbdzYEox-18mTrf0tfysAj-oLXu57G1WEp0a3ufXutZZXEvmYRfls2GXiVCBsuDR3NNBb8L-61KUGvc3y_6yjCyMpHaGvANCAVCgewLqIbXLTby9G77hsAn1vGp-CCFlsrTeEOrqzFero_fU7j1nksQLBlypHPOJ1-hZI5dOoPasY0dTEYFzwhvFdIbCL0nYGuJb_56DegSm63kU42DO87YtM4yRYRS2RrZ-20t7AxklOEdMKhoNLl95zYQ1j70sxY1356kckbebmBckhMA2DYomyMqggFUgUQkqrJec1ol8hvm2YotlWZ62OSTNKZKfbEsOsbMbb6cKgrc9YQTHS44JwC5JKmnyUIdMJvgJZFgYjCMhWHhkOIJ-IKfkRzQhuVvtFvywl7QyotycRRO0E0Zhsym6huhHfnB5BC1V7wpoNm8JyrPYHb6LxJ3c69KTdtsxPOjsy8Pp7YMquyOeKkqGn1wxn_Qjr0uZnNW1HltzeCf5hYa12Y_KhZZq4xtG5iKcSqLS986oxkSWQxYhdkV1pJYhE5D7l5br_GljfO0Ie_2Q6JdmFFx-QFc4Hc_1swyGUkHALgFG6lWtDlX9nMK_9nwp3YOfyDA3QcPZIxTbdTHU9t2391SGhF5BoSpWZ4aC91Y3hLEJyxemK-mNl9pxOgA2z_BaE-s9gInld2xb9lW3VGcAiQwDaoniBDiDFOQ569yezq6gqerxp9Ljye8w89XgtmEUhg8JCVS1hngBUUO1bUvdngm_aRZxLyPqffQi4G5b-wpX3d9y9w_caPGjZI0FEH9DoymMzPNLJ8yS6tJXMyveOSksVDdCHBI2xwBb4OoUEKnuRDTRaKu3mGcYdYXwDJLu7BjCIXcPRUCxY7m6AmN3Cxolu6-DRE86Qm6MBtnUHV0YJZU76B6TV_dUUT2flRKoUpDGEMgEvZC0f0_cjOJ4Q8aSLtD595iyazkksH2cSYgLqB30TMEyamiJ2tmo_DcKqGvwckPOSZhU_tHoCqPZQS52XqDnytvlA-41qEmS6Eu2C7C5AFNxGJCrQ2IVkJPNfnVYFLFhWp8bHDBg4LFNF6osDiRyzdOhMwjrxeyN3w17FsIy3ergPHQMAEsJ-Pf5yBw73CZHuSoplQsz3XpUOtLWWGhTx570DA16u1kQtOePk9hZj_qJVfQ6AfzJhc_ARC-WSDiUKfPeTg_3IBNFzgWzgMmRAQNUqsYXilT-kle1H0-Gd782ecMd-k6b1vX1LwYydO2xPw_Oh9cTiTwNCzsp516Ysag81u1dh7f3FNTPUl2NWqtjc6CJnPLY5GF70UOZitIP0jCJz-Ksz8RbbEQrZco_5D5kFHk9-rEaMyfxq5htvBwUOUD946ig3EkKGq779rcep6XHA2MCBYk2YnDub7kbLxinVK8YSW720x4yHO9RCeO7d5_jBfk60DfHgZtvgLH5FOs2hxXFh2skgHqYwIAky6VIrHU2fq7lMmPqvO5mdNBWroynzdtdvW-JdViFUOHRv93gAt2mNheai0a_kI9TE0yjLUtYtONYrvu2hiBPpDEnBa7oD0ZUSQ2sMiE4r05rKRs0ohIxDVjoVZSoHmybm3hvdX4-gAV25U9iNX2v79TPgyRfR8g1XEnvg93lats_IT2E5Xko5BfZbKpf0TeaAQjqgaR6W0lw0YlvqqinLgYNIiOxaXZLiuV9KN7hzv-cGVQVjxPx3unkwcnLgt7bgRYXiCAf-zYGFpH3xnjUCUAvXGTCATC_sBh4aJpVmG6sHrO9hdfWYLEh1eK6M4NlX9rPgXrf38U45YGer6yMA-dMu8VSVc1rEVdaWZJilZHZ5psGeh6W4OEMwT4WoljdZwj_h0OsKNVeMck6d-GXXIA1P5Zijc3r3laerM5u8-owyREHvGdltMBwqeJsKD0G0oJkFc0076e4M-RyfcH_POU31rThscOAUZIJVhc3q2EgmlJTHZrhkqRIhF5CP81qeFx7R9M6jYl_HmMIIJSQm5CK034XJg4lZxy2aIDvN8aSMmzR_nsGY5sfdkCuvisWbW4q4AgQS73aEF-oDfGEI-zldbPIDfYMgpIiglPJatT4lhWgWXcULHTjbyzgdVuTEVeZWk4kP828bdOPTpGwYI6kJYq9liSGlJjHWGbFAshYQWfw5PQUIKxvGyFHbRu9DnHQCE9hL7PdIJd2O7XeviMHsrFxGVPvvsPdYeE0ecixwSCNZPet6b_7oMb4Hc9lO9Y5hVHWkBRWOndk3K_IxifOZhmVZaDOGfeGoNf8Xpyn0EPuvXk1InE_Z4XwIlNQpdX1oZCL6bteqEkZ9sTR2OxIQZuBg5NfRcqf-ywTHVAKRXYxJRM4CTjks7ilx3eckZXI-SEXoIE9kpyfmi9WkR_Okf7tL3RvMG6nyrdNNSoRyPkCbCMR6LXk4U-nrW8ZTUISvjEh9p9aWkfF2OgKD1JnMOHHzLTFHxhAwepZl54rGoUILbo5U4S4ud3PdM6G__DF-hbmFC-YM_LgUevTvb1O7b20hO0D60A3lD6cbhWAOr9DgYXgkaBEoodKsZB200mft-vqWcx93wrnG1LIxFTetPIqbFI_KAjNy6M51mSRy-jmwn-jHpJeRLsf-qm1OeZrxhoSZCMIqhoEtKiX3vEAyyF51zfPL-Nu3D93Zr_bioQgX0o7NhlGYRWBejtYZZhdlA6aGKml-KkLD2GqBxCSx9zFsjENijZ6hUcHmFf-Cg0-Zqetb7pPqZISD3N5qheNYRtOLIPTNrotdHkA95UklD7UesAZoOhQ9PIQUlWcvprLBWHOJZZZOPAlqckqJF0xrLGKJFMs4oGn5ioRIya6JUZWua5ecnyZjdW3kvFgQzhGFO3LhzcWNXYh6hrYvcpyIXrJpAQ-JLj1lBwsqhHD04pA-63Z1FHXwmIp5DGqN9KwwrXUqOGGw1fKNUTu30gMLyLi6r3JnO3MT6Ko8cg338FaHj1awDWY1Tbh9dVs12j5iUsLxsr9MEJWuDaSlLgw9RdlmfFXJ9UELtsZTR3Y52T3ogQNAQ__FnDvcAt6bppZZCethI9mAPI756BDvxq3ME3FB9QoTh3UfIVMp47J8_YmnN4o1dH2RnOcTo9RBHyGwVgJUErpbPXgaMlh5PCGyYSaZMQ1y0StyLL2oGXGJ_yKYfLUzr3ffqP3p3m8-7t5xDYvFQr-yq491QkFkLmkjmSqVZOLSenflxR-dGFY9pTVDjFIJ59WqDQ7UPEi0aM7o8NsDl8ZCz7BEEFUkRYmmjJznUkyblmZcd_CIbAK6uRTNYKbF2h61DUWvjh5-GgRocvclxIkNYHwrVzyvAhG0UGs4ITUMKBFiJlnPY2HdHXlF_b956LeUMKLswc-CK4YBLqqkXaQ2q4fk2MTAUiphuRcndIj56lbfxdpP6VArZMkGdofOFrjjL81VVfd97r8OlCHfeknGP77GckZURjdxdwGqhSooTBfWJdFqxn-eJu3FJpNoOOYIShscamv4aDMk-5ce_K37bfVVJgylwN4bs3u7xr_4-Qlx0tBzw8Wt6O_0CHMHITxDFVbSAS4Bo9GbnzS6K9cghS2zMFKGiidI8XJRIs6yr6fWBya1BM7jwp5K4FMkPVaIlvpZAN-7W8hTS-L4Rp0x9lGZ3kp4T5vDErFfhsgQjLXc7o6q620svTYawo_rwETyrnLoCHRhoXB9TEjFVsEt9t0MmHCJASFNYW1xpfbzY90ppoaTJIihRVVxhZYSz6TVHcH-IiY6P3O76C2eF8PFbkJO4AAAAAAAAAA0SHCcsMA";
const CONTENT_DIGEST_HEADER: &str = "sha-256=:r2tbsQ6WRZpn+k/qFez6ze28wUPvvn4UJ9GGFN67u64=:";
const TRUST_BUNDLE: &str = r##"{
  "version": 1,
  "issuer": "rail-vector",
  "log_public_key": "174553b456dddfc6908ecab1c101fe6ab21e2baa0617795b7d43a63482993fd5",
  "mldsa65_public_key": "f545997bd626ed85ed0eae8479d3b6c744a4d31a2ae934234a205f03d8b8ecc042e7b36a86b37530854f9870bbfd68d09a6bac46128fe22e2665f8792e1516a8e2dc233b77cbc6a9177097b95764424648b3e6edfcc53e60c8417931183a27731193820e6e7943509666d12bcc32745e2be7f51b6666ff22e538052c954469fe039f1a3ded4145b8293ca95da0e976f2fbe3f4596465c165823a1e6239555f7ac5fb548da8521264dcd03c48b55ae0a94a7ad40e0545b2a188c12abf4101ed5d46b3438d067854cf820a4711e8bdbc3b7fb5a7ddb171f253fee9901fcd916425601e4545c97f9d44858e2f3212ba62ad3d6be74a3143d508622eedb18d37760c2ae700bfc90055b96f371977cb726f911825e991a45c331bf7bf85013ee198b9ad1d20837e45aa9a4f7a5a5e6dff249c8a8eebd6d7ecafc79beb59ea6fa5acc014827baa4ee1593165c0f0ad80e86626599574887a128f6f62df9f64d9278c3065fff0396140ff8b227368a1f116bcaa36ea183dcffc7687bf9f9b1aad0b13491f650ca829e9b6e9998c5809f1d73036184d865101de0c42a91b1e7a5c542a72b45932db8541899d87758364f2857b8f8f4fe0cfbfc4dcb7ff1f0317ead60016e32d8b65d4473eef8507f37dcf148bbebf1caa840eb19c72b9a517270e46fdd29f0c3c9e99f5f646178eca9cc622da7730844e60965c4da4385e296b13b8c6eef00ec1971f4c8f10438e78d475d83dad7fdfbca3e6d1c8ad6d8137a2a1c23ccfc636a905c174d005c965872aec70bcb3dd4142af7e2923da053e58d8fab8c00465b68ac8eea31d3f54e6aa9c7d20c6a0d4ae8eb935d9cb9a7c955b220a188314b11836c4ccd29e0d794c8719e13065943b3ed0f9ccdc1500138f31f1dee0860c4c1d1d769bfa6d27b0e380d1c9daa74efbe1554fbc97d590e0073dee41237019ddd16829b6d9a7477f36413be822826aa86d01583275e2d95ea3efabfb65a74187d88790752760613a1cede060e9f683af6428d389e932e72e23aa6c9efc5b04d76721bba01a53917c60ada03936eae87064b4bc079165ea222f68522642c9320510d397f0a87f80aad1544d12d70b228b82f750208b10908d4f54f92b35187b7e5c57e3a5375ca03fea6016097879faa9febafabceb06b70dafadbcca6443cf7365f7eb271d23cf69eae6130065e3efb1da8a3625a2eb75861bad722e8af87a0f671eea2696023c435a386599a428f6a02cdbffd35c11394263d0780ac21574e7b7ea807c138fad1bda0a5ab0dd37a26ef31a0eeac69e0f9d75c2bb5fa1f18526407f187f4d7dd44da0afc08db5c061f1b337ea4c10dab32af3c1adf0b0147f7d9016ed06849fbb169d57b93fcf9f1f2ad9c1d17e7057f3ae067847e095f362d156ca1bdb163f9997c639328a77e01512fb0aa77269cbf3d3016dede5423bbfad22656db6ba920cdce203ddecd61dd7ff261b3ba267ad85e85fc21321dc6ebf5a0ebc81522382708d8b6c353bc91341361afb4512c57f620b845c43f647ee6bdcf4dc1b09b11e7184e71ae1c9eeab00bd594634b37aba969b02a4deb936f61deef8c2ca2110dd09d14fc0aa2b9a4221413b2be271a4ffe16d8b23414edce84ec3bc577029c82c99b134c9a0ed8e64b944288d6dafc6f262d390169bde806598586eafd513873671f61a50ca15e629ad26c1a1d44bf9f7d299187cb59ada6e1812061da32c6a47f97f1ccfe806b343f81ee73eb4bb5e0d68c7122fcd22892ff3a265e9fd72c969b1b7498c42127f01c59276229ea5a5dee4ed74efb9c690e7a72ed3800f08e18c52428aa3159b066fe10f5c4c7bad8598e11599c424771aaab910cfa5bda705766dd978f1638e620ef144d4dc9fd13d5867b6b6a899b2413690d916a4e2f1f4048330218528148fe0bbfbd533bc3f968473688ba0a495d3fdff445d9b305883f0b481f6e7381936210fb28db3314adcb6c00290d23d74462056d6a9ab1eec698b5f3a62c7a65a33d85a29b3d4fbcce35af08f1df709ca66beae3d8074f2bcae3b4003673f44c5b112cbd537bcc6cc67c355a31ab0b7eb8b402c57ce7f0f7d01eb5ef419e9d150edf24a8b7c306afa3da7f1e5c524ed0d63ee04df9c78cc1b698878d2a4fcaa5de5227b0ea04be256768d81abfa79dfb47f8176de065121b648446b9a807a34ac0f2e89d7a4b4fee88e9d0a09f2b376c9aa4db31ec04e3ca3b0beb4d502b9c445f2c817f67db910be0a73efcb7f0c1bdaada24b022479dcc1bfbec9031c6ad04c5e2b09763a069b9eedb6534ac0b299970ffa758f7475e1c6b1f9b3d33de1552e4077d76f1ce904c6a9d0620667874929468dc8991eab207c2008b4598d8c17bb93f5a2a80857eac14ae1bd60d9428ca729437ed18778cdbf5c363df834e55ff0742549fc56f0a16a470bff351a08a1dff11eaa14cc32c31e2039950ab5bcedef8c7627391785ff1ddeb4d9bea2feddf61a07c67d19e962714127b419e7d278749b15ba45097f1036a141e10b299558f9e8cfbb1f5559c3aa0167f8af809e2fe7652807b1b6f1b6f850fb505cfa5ec7accba7ed5adb47d76d8eb37db9b6272bb43a1f53b61ea4d02bc30f18404b309966d634ba681dbeaff88baecbbb942089e3fd7c0313b768355781db35811257054a5daa3e3e587cb413aa778d0b6c85ee0e095836d77aeb0252abb2f630d454ae78a4a4d43e84ca5324523819a28d7c8cebd0c07e4a6f9232365e240b4f8f8a34025f942e",
  "policy_hash": "5555555555555555555555555555555555555555555555555555555555555555",
  "credential_header": "authorization",
  "witness_epochs": [
    {
      "epoch": 1,
      "quorum": 2,
      "config_hash": "2a473936404b845a05f088bfdda8b9ece8040d33c86013fe0a7904362c933ef4",
      "start_sequence": 1,
      "witness_public_keys": [
        "1ce56a48c82ff99162a14bc544612674e5d61fb9317e65d4055780fdbcb4dc35",
        "020bd427446b723424d80d2cad352ba3df3649d0ef8faae0ca7eb25443941b29",
        "4e06db3f081f890778c173cbaf076f6c2bfea27efbd09d8f93a2084a92c085a2"
      ]
    }
  ],
  "attestation": {
    "levels": [
      "software"
    ],
    "measurements": [
      "6666666666666666666666666666666666666666666666666666666666666666"
    ],
    "providers": []
  },
  "escrow": {
    "required": false,
    "approvers": [
      "ce92398c8247149756f2c7f7483a8be4820f44c49ed0c3644eb71a6490fb04a8"
    ]
  },
  "updated_tick": 1000,
  "next_update_tick": 61000,
  "signature": "0ebe8a3e00be5007a7581c36c2a67327b02073017a319536a0b48d26b89bb9e70e9bb11652d9e1a0487ff10d9cf47987fce2ca8907755b785e755ffc3c82630b",
  "mldsa65_signature": "082acb41177746e0f9d124b856ff14608e710362b8aa69bdb59e6028fdef1734dff35eb88cb36647f248432861d607c70a8ee8377040ec39353f4de946c7952144c9d4c092f317c37c168040ba8b68e3f78aa5e69b97ffbbcd3b70f3c74bacbd125cb7c0d9dcd33289d2464e3d624758cda2cb5917f5a752ea87b16921637e99eda3fff6ca8f089d5c3e8eb0119a28b2bfccfb073eb3a99221d1657a3f423f66b39169d4a4d0d2576d3447ffc105e3a12b2c32d1e360561aa42fd44982c7c15b5ac0ff2ec022a32e58303c2bf2b5998e7b59f0070ff181b5d45566bff30d5bb9fcacd0cfeb6c112ed2648441701facc6e9fd8f08a7803c88097c2d91a14eeed503af29e2efc49a216c12a90810d2d3d3cf4d66ceb51789d28b434841ef0eedd4509f88092fa78538775a06b495276e36259e95f4363bda517036d3881ba45b08dd99c940f32636d926a9fe4e107fbf7db878a583f42e22c269723639ce3552161155dac759b99140e298304dbff43d6b5395f1ce87b4dc9c47f0a7391156a8965acb00263ffd9ebf125932244241108550f8743d13be3b328a3c6ad3a4f06f7636299782f9ff5be3ed4e9b293bfa4d78048b5d9a1012ad9e2c0fac3a1d4dac4641f695f751633cac34ce4953be06782f052606d42de3a766122e0976ee842bdd1908eed9c6469d36c7a390ee14ce5778214230395d0274d000f5e5294040ed177ae2e0719bc58b71f1914bd2733fefb81aba7be52eb9aa49cf546ecc843b9490c746032f4a652944179c5c72af3a84c436403092c6cc20f16bdebd80a348a3fc83cb79a4dc189298863131e9717e0e7bf71de3b5c3f6c238a19e7e7fd84498ad5ba8d75c19185785e5f0f9f037c92a7d8ad5851e7e3f630fd93645998f675ba30c97573eb1db671dd0772f43dbccc61fc87af90965182f5ff59e28d3955409684cc23130534d8df40ce7d7b171642b1dc4318a48cfff849046fa7081facb5a79a6e6f9ae58ed52f0692fd1c3bd85dc3d26fa83fa4def861a0f29720bf55fc9be6eece6a7e3dd08259a3e8798dc5b9bbf477ad2f1bdbc1ee440e0161a4f8b92f9343878463b7c74c7459361a4e6cb724265eaf3a91329070b47a5a968fe9301b659c00c4d216515505dccc2f10825a9341267b39c2e463969598d930151d8b13f133138c9881ed009d94b1b7eb5e465837ff9e8e0a15c7a6fca033993c390c0c375f857956da594d78c0cef74fccba01d3ed429c1c1f9f2a6e19c7e721044b10851744c6c05d6a4f81c33ace2d7d86fe9b2cc0539c558de950a25b948cd5d2a67cac4a1e5b6008a33965c93112d5d0b37efa185451f802ced910fac42cd22700e2e9e280bc2e13810aca359953a288ffa183026e0022184c80b1401d013567ec517985c69917b4b25f9f8e38cc1641bcdef655a4512a987ddf76df210a339c24909b1385ff1d36680b1711a485a6e4fac498084b9c652a4a3fd34eeb13a346821c419ad67b33c4986c943534036654616fd5773950b83e7f4217640c8bc38ccfff77318ea0b41e190eeaa197237f636ee5616ec6d2281d3058bd5c69e0c7bd9680969d9b09d1867a2726af38bd95ffecab92d39b2247a22b96e00c70f73b3882983e63bf5af49c3e7c9531c6031df8c0321e1ccf7652939d65e5cab8cb47c17303524f8cfd359ef4d310ffc86780525f09d697b4b09a94b53590edda6d27ea54a63b6ac56984dde1571a23213b83021aabe0c29f8a94f2630580020a1bc6fbcdbc0073be8b5de3f4a7efb27d806148c5b78436dc1c279804253b606d70142c21968c96fa8f45b925567842ae519a5e2bdfe4f43b15bd554766773e048351f62198601a9ceee946f89fbbfb8c358a450a6460758e045628299cbfc3a8d4237810d00da7e61955babf856403ac6016e3a7120eeaef2c1fc9181aad29ceb297cf3cdab5cc55c07968fb194c7dc3e733a81de854cc463113a4b00f23ad2387ddf982ad735d2d0db65643c210e270c631363783e3173a9d535c3ea86b821c6004948121eef5440dc12186743780794ffbd4b5789ec6cf83c77280b1ca6ec08b0529f22c095434d6d2d88cf2f0d1be5f296bcad150d2d137d68683e5091e4ca324e3183689f99fff85cc14e9f180027f65eda7d8785a22a638163df7bdffab39a24a5c4f15b1529d0bf2b0f0036e6bda7a8b3e3b777c2804def7ac9d05ee810fe598d4c0308a235b2e2fe8e6b111ece1e9492bc58fca7af058fb4f5bb6726d3e1059af48e7651ab4bb6b4a4f583b1b820bacf450c5a472142c23e4804ba8d02a99f42f072b2fbaeaee6dfa0765ce686f94f2dc158154617be6b8fb8abdc491844cfafa82f091d99fe434e833b4e02fa81cdda6b4f70381bd3814afd9e88263ce5ddf24e3e8da4cb46a6d905611b10bb4900042f46e1bf722b03c0f01681582bfa6cad2e990e2bbefaba9e42b8db2993c9bbcfb77139c997ae2d8751b62dccf884d2c7cbdd485db394a5442ebc860c63264c7ea4d3937afe29849c084172d0c1e6cbfe7f7a613722bc0ad7e89eeaf6a3f1a8a97a516804f63d935bb5f88b5bbdb7ee9f271aa17a82cc7c78adc2927c386ca6a17c4f178a7855a3a14852cdcd8c489f97d093ef1adfeb401f70eab0af2fe61c499283ac7e3a38624bf34bff1f39dea7802c55859df464bd49ef90ebd7ccd7b3c7f739f2f1d6bd606ac13849b73240cc26f51558f5dd72b902e649aeef1425b38a2581298fd585fd1b2ff10c6f78b54855661838fd8b0270a81398de3a679d25acf8c5facf962837cc04ba7d7d5b8c442bc37cd3ddfb76526937d0bb6100e26328834f32e50e9d645c37d3d65a500299c6f45da66f707c8cfd2e228d0a3c5bc1f09ab704aa21124123d88a57b7d4453e9e4cf253ff6429b1c8fac2c200982adfd9c6182439e4cfbac200186a289ca52c9dd06a099f29c1c5c08ca738f4fb64a92cf5d3bca9f18f0a8683d3b2265b121f38af401b552844697bdc219c937017582579ca56c2910569040cab2ea40a34ebe1b3710ab2fb6c60300bf41da236b5d5c3293993c32bb240f0c9abfddf9ce1168742ec544d709b3212b41ac5339aeb99a0341c82bb374e265a074f306bc060b98a390182cd65afab5530cb38b5563aa6855aa654ac917377f8f4cfe7f7748d60fd51b2daa43d54e51acee79931857bbfd7101433aefc1b8598ece83ac2f80199f38743e7edd3b1a93f01037235ab44ffc81a05c4d28bb2b2ea41f97a1ca7fa7aa1aa5f404c2bfc3800c2990b3354a2562fee637103a940581a8cd43b67fee2131481b43b9996825908ed3285b170387f0f89c15d2f516c1b522c7c318abd802de4ee25a4411a3ae8cf918c1102177abfbe66a827141395e1a7d003eda74091244915e92967f1af8fdf801e5c381f53bd1f03551ad1bd8e111abaf4bafaf77fc72450501df2b05b2fea04ba4e384b6075db0ca3a92f5cd601a9e271305480cc935601e62f46f3e62c7ad365de6b1b0d5fadaab24c676165155a9968877618c1399a76b45a91522782d9eef8fe097550a991374fa923ba032e55c0b4d7d6f913a3f922b47daab709201f4b9959042b930b0c996e08e2bad5bc311c9d816a904919bf7d1ebd20edbfb6fa72c8afa476137ddbe55a4748a1d1d5b9b99859292a5e633142a4baac8e15552af28dc7cad5e43289c671130bcf4e2c84884e587ef02c40ef0bc69818b96cdf483e270181fa3fb9381b1bde7fced1c9c5d5d708c0a2405e26f211c1050aa8d43f95f04de08aa2f065ae84d9f007cc46e1b7212e55207c22ed2b1b39799c5cb70bbb0c099cbdb4bab7dc07504fab1c7beb828b9a1e1a7fbcfe728b6cec6e4302be1dd7c45b4117f8ea5a6a858255cf881539b39a121d259c5895f0f0d34feea0a3845e16d89746e9a7c45c212d4bdbdde5820a88f78600c1a34243a6274407dc81c3af8ca30df437ec42853c36edd5b77c06cf785bfa26e63ce962e9e18e800994ec5f8fcdb6a765fd96fe4b618229a277bee75f9447e24fcfdf88eea4f640febc942495dc19cd6c99f1930144f3f741d506f16dce2186a48831e606be5ebefb2cd8dc052af129f6b64b0f22f97c88e4daf4f18b8468e89b1c30a5c075872bd98efc5e9b65aaca880ecd8a41f91b0faa9ba2c56431da50efe926a879536c0de52ca28f1553cb79da970c3e6064420eb129bf7ea94b85c5ca17ab1e4b9774013cb871b4cb3cc45d1b7fc0416fe78d3752e473484a11268c70569fdc8ffef3712543f3b3442dbe838a7a4f3baefb5a42ad2c74a3151836f95947357d46e619471807cb8e47575bc0a745928320b89fd4fd932ab20e13f94f26384368a36e6000b594fddb59125d4e18f026310eb5048f31fa62df893ee026b9374ca77a5bf125597272f40f85378e5fb373015dbf35f9691a6cb5c43d39a117f5dcd0de56d149ee236bfb0927f534df15f223c503ad7ed5c65a87d28128bd6444a1b7b58692b179cc358d5834a8bf9ddacb69879efbafc3cbab317d7a1b9022b0e7670e33227ff5a719b88988c6f85d882004df5ba692042b8f74b9235dec5327e76711651e24aa6b3163e55ade0d485b0b21576bb0c6d5d7ec01065f7ca2245e6669a3b9f00edce4e9f50b565fe8528ca0e1f1000000000000000000000000000000000000000000080d14191d22"
}
"##;
const BODY: &[u8] = b"hello clearing";

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).unwrap() as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn fixed32(s: &str) -> [u8; 32] {
    let v = unhex(s);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

fn headers(receipt: &str) -> Vec<(String, String)> {
    vec![
        ("Host".to_string(), "api.example.test".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
        ("X-Test".to_string(), "abc".to_string()),
        ("Authorization".to_string(), "Bearer secret".to_string()),
        ("Rail-Clearing-Receipt".to_string(), receipt.to_string()),
        (
            "Content-Digest".to_string(),
            CONTENT_DIGEST_HEADER.to_string(),
        ),
    ]
}

fn trust() -> rail_sdk::middleware::ClearingTrust {
    verify_trust_bundle(
        TRUST_BUNDLE.as_bytes(),
        Some(&fixed32(ED_PUB)),
        Some(&unhex(MLDSA_PUB)),
    )
    .expect("trust bundle")
}

fn verifier(
    allow_downgrade: bool,
    require_hardware: bool,
    require_escrow: bool,
) -> ClearingVerifier {
    ClearingVerifier::new(ClearingVerifierConfig {
        trust: trust(),
        require_hybrid: false,
        allow_classical_downgrade: allow_downgrade,
        require_hardware,
        require_escrow,
        replay_window_ms: None,
        allowed_receipt_origins: Vec::new(),
    })
    .expect("verifier")
}

#[test]
fn trust_bundle_verifies_and_pins() {
    let t = trust();
    assert_eq!(t.log_public_key, fixed32(ED_PUB));
    assert_eq!(
        t.mldsa65_public_key.as_deref(),
        Some(unhex(MLDSA_PUB).as_slice())
    );
    assert_eq!(t.policy_hash, [0x55; 32]);
    assert_eq!(t.credential_header, "authorization");
    assert_eq!(t.epochs.get(&1).unwrap().quorum, 2);
    assert!(!t.escrow_required);
    assert_eq!(t.escrow_approvers.len(), 1);
    assert!(t.attestation_levels.contains(&0));
    assert_eq!(t.measurements[0], [0x66; 32]);
    let tampered = TRUST_BUNDLE.replace("rail-vector", "rail-evil");
    assert_eq!(
        verify_trust_bundle(tampered.as_bytes(), Some(&fixed32(ED_PUB)), None)
            .unwrap_err()
            .code,
        "RECEIPT_SIGNATURE_INVALID"
    );
    let mut other = fixed32(ED_PUB);
    other[0] ^= 1;
    assert_eq!(
        verify_trust_bundle(TRUST_BUNDLE.as_bytes(), Some(&other), None)
            .unwrap_err()
            .code,
        "RECEIPT_SIGNATURE_INVALID"
    );
}

#[test]
fn verifier_accepts_hybrid_and_rejects_tamper_and_downgrade() {
    let v = verifier(false, false, false);
    let ok = v
        .verify_parts(
            "POST",
            "api.example.test:443",
            "/v1/echo?x=1",
            &headers(HYBRID_RECEIPT_HEADER),
            BODY,
            1767225601000,
        )
        .expect("hybrid request");
    assert!(ok.hybrid);
    assert_eq!(ok.statement.resource_id, 42);
    // Classical downgrade refused when trust carries ML-DSA.
    assert_eq!(
        v.verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &headers(ED_RECEIPT_HEADER),
            BODY,
            1767225601000
        )
        .unwrap_err()
        .code,
        "HYBRID_REQUIRED"
    );
    // Explicit downgrade allows the classical receipt.
    let d = verifier(true, false, false);
    let ok_ed = d
        .verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &headers(ED_RECEIPT_HEADER),
            BODY,
            1767225601000,
        )
        .expect("classical request");
    assert!(!ok_ed.hybrid);
    // Tampered body, header, method, host, path all fail.
    let fresh = || verifier(false, false, false);
    assert_eq!(
        fresh()
            .verify_parts(
                "POST",
                "api.example.test",
                "/v1/echo?x=1",
                &headers(HYBRID_RECEIPT_HEADER),
                b"hello clearinG",
                1767225601000
            )
            .unwrap_err()
            .code,
        "CONTENT_DIGEST_INVALID"
    );
    let mut bad = headers(HYBRID_RECEIPT_HEADER);
    bad[2].1 = "evil".to_string();
    assert_eq!(
        fresh()
            .verify_parts(
                "POST",
                "api.example.test",
                "/v1/echo?x=1",
                &bad,
                BODY,
                1767225601000
            )
            .unwrap_err()
            .code,
        "CLEARING_DENIED"
    );
    assert_eq!(
        fresh()
            .verify_parts(
                "PUT",
                "api.example.test",
                "/v1/echo?x=1",
                &headers(HYBRID_RECEIPT_HEADER),
                BODY,
                1767225601000
            )
            .unwrap_err()
            .code,
        "CLEARING_DENIED"
    );
    assert_eq!(
        fresh()
            .verify_parts(
                "POST",
                "evil.example.test",
                "/v1/echo?x=1",
                &headers(HYBRID_RECEIPT_HEADER),
                BODY,
                1767225601000
            )
            .unwrap_err()
            .code,
        "CLEARING_DENIED"
    );
    assert_eq!(
        fresh()
            .verify_parts(
                "POST",
                "api.example.test",
                "/v1/other",
                &headers(HYBRID_RECEIPT_HEADER),
                BODY,
                1767225601000
            )
            .unwrap_err()
            .code,
        "CLEARING_DENIED"
    );
    let missing: Vec<(String, String)> = headers(HYBRID_RECEIPT_HEADER)
        .into_iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("rail-clearing-receipt"))
        .collect();
    assert_eq!(
        fresh()
            .verify_parts(
                "POST",
                "api.example.test",
                "/v1/echo?x=1",
                &missing,
                BODY,
                1767225601000
            )
            .unwrap_err()
            .code,
        "RECEIPT_UNAVAILABLE"
    );
    assert_eq!(
        verifier(false, true, false)
            .verify_parts(
                "POST",
                "api.example.test",
                "/v1/echo?x=1",
                &headers(HYBRID_RECEIPT_HEADER),
                BODY,
                1767225601000
            )
            .unwrap_err()
            .code,
        "ATTESTATION_REQUIRED"
    );
    assert_eq!(
        verifier(false, false, true)
            .verify_parts(
                "POST",
                "api.example.test",
                "/v1/echo?x=1",
                &headers(HYBRID_RECEIPT_HEADER),
                BODY,
                1767225601000
            )
            .unwrap_err()
            .code,
        "ESCROW_REQUIRED"
    );
}

#[test]
fn verifier_replay_window_rejects_duplicates() {
    let v = verifier(false, false, false);
    let h = headers(HYBRID_RECEIPT_HEADER);
    v.verify_parts(
        "POST",
        "api.example.test",
        "/v1/echo?x=1",
        &h,
        BODY,
        1767225601000,
    )
    .expect("first");
    assert_eq!(
        v.verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &h,
            BODY,
            1767225601001
        )
        .unwrap_err()
        .code,
        "REPLAY_DETECTED"
    );
    // A zero replay window disables caching.
    let disabled = ClearingVerifier::new(ClearingVerifierConfig {
        trust: trust(),
        require_hybrid: false,
        allow_classical_downgrade: false,
        require_hardware: false,
        require_escrow: false,
        replay_window_ms: Some(0),
        allowed_receipt_origins: Vec::new(),
    })
    .unwrap();
    disabled
        .verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &h,
            BODY,
            1767225601000,
        )
        .expect("first disabled");
    disabled
        .verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &h,
            BODY,
            1767225601000,
        )
        .expect("second disabled");
}

#[test]
fn verifier_rejects_receipts_after_replay_window_eviction_and_future_skew() {
    const ISSUED: u64 = 1_767_225_600_000;
    let v = ClearingVerifier::new(ClearingVerifierConfig {
        trust: trust(),
        require_hybrid: false,
        allow_classical_downgrade: false,
        require_hardware: false,
        require_escrow: false,
        replay_window_ms: Some(100),
        allowed_receipt_origins: Vec::new(),
    })
    .unwrap();
    let h = headers(HYBRID_RECEIPT_HEADER);
    v.verify_parts(
        "POST",
        "api.example.test",
        "/v1/echo?x=1",
        &h,
        BODY,
        ISSUED + 10,
    )
    .expect("fresh receipt");
    // Past replay_window_ms the cache entry is evicted; the same receipt must
    // be rejected as RECEIPT_EXPIRED instead of being accepted a second time.
    assert_eq!(
        v.verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &h,
            BODY,
            ISSUED + 200,
        )
        .unwrap_err()
        .code,
        "RECEIPT_EXPIRED"
    );
    // Future issuance beyond the 5s skew bound fails closed.
    let future = ClearingVerifier::new(ClearingVerifierConfig {
        trust: trust(),
        require_hybrid: false,
        allow_classical_downgrade: false,
        require_hardware: false,
        require_escrow: false,
        replay_window_ms: None,
        allowed_receipt_origins: Vec::new(),
    })
    .unwrap();
    assert_eq!(
        future
            .verify_parts(
                "POST",
                "api.example.test",
                "/v1/echo?x=1",
                &h,
                BODY,
                ISSUED - 5_001,
            )
            .unwrap_err()
            .code,
        "RECEIPT_EXPIRED"
    );
}

// Phase 2 golden vectors shared with Go and Node (specs/vectors/phase2.json).
fn phase2_vectors() -> rail_sdk::json::JsonValue {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vectors/phase2.json");
    let text = std::fs::read_to_string(&path).expect("phase2 vectors");
    rail_sdk::json::parse_json(&text).expect("phase2 json")
}

fn jget<'a>(v: &'a rail_sdk::json::JsonValue, key: &str) -> &'a rail_sdk::json::JsonValue {
    match v {
        rail_sdk::json::JsonValue::Object(items) => items
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, val)| val)
            .expect("vector key"),
        _ => panic!("vector object"),
    }
}

fn jstr<'a>(v: &'a rail_sdk::json::JsonValue, key: &str) -> &'a str {
    match jget(v, key) {
        rail_sdk::json::JsonValue::Str(s) => s.as_str(),
        _ => panic!("vector string"),
    }
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = if i + 1 < data.len() {
            data[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < data.len() {
            data[i + 2] as u32
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if i + 1 < data.len() {
            out.push(T[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(T[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn hex_encode(data: &[u8]) -> String {
    let mut s = String::new();
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[test]
fn phase2_vectors_rotation_revocation_equivocation_and_pointer() {
    let vec = phase2_vectors();
    let new_pub = fixed32(jstr(&vec, "current_log_public_key"));
    let rotation = jstr(&vec, "trust_bundle_rotation").as_bytes();
    let rotated = verify_trust_bundle(rotation, Some(&new_pub), None).expect("rotated bundle");
    assert_eq!(rotated.previous_keys.len(), 1);
    assert!(rotated.revoked_key_ids.is_empty());
    let make_verifier = |trust: rail_sdk::middleware::ClearingTrust, origins: Vec<String>| {
        ClearingVerifier::new(ClearingVerifierConfig {
            trust,
            require_hybrid: false,
            allow_classical_downgrade: false,
            require_hardware: false,
            require_escrow: false,
            replay_window_ms: None,
            allowed_receipt_origins: origins,
        })
        .expect("verifier")
    };
    let v = make_verifier(rotated.clone(), vec!["https://origin.example".to_string()]);
    let ok = v
        .verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &headers(ED_RECEIPT_HEADER),
            BODY,
            1767225601000,
        )
        .expect("previous-key receipt inside grace window");
    assert_eq!(ok.statement.resource_id, 42);

    let expired_trust = verify_trust_bundle(
        jstr(&vec, "trust_bundle_expired").as_bytes(),
        Some(&new_pub),
        None,
    )
    .expect("expired bundle");
    let ve = make_verifier(expired_trust, Vec::new());
    assert_eq!(
        ve.verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &headers(ED_RECEIPT_HEADER),
            BODY,
            1767225601000
        )
        .unwrap_err()
        .code,
        "KEY_GRACE_EXPIRED"
    );
    let revoked_trust = verify_trust_bundle(
        jstr(&vec, "trust_bundle_revoked").as_bytes(),
        Some(&new_pub),
        None,
    )
    .expect("revoked bundle");
    let vr = make_verifier(revoked_trust, Vec::new());
    assert_eq!(
        vr.verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &headers(ED_RECEIPT_HEADER),
            BODY,
            1767225601000
        )
        .unwrap_err()
        .code,
        "KEY_REVOKED"
    );

    // Pointer mode: allowlist required, resolved receipt digest/id bound.
    let receipt = parse_clearing_receipt_header(ED_RECEIPT_HEADER).expect("receipt bytes");
    let mut id_buf = b"RAIL-CLEARING-ID-V1".to_vec();
    id_buf.extend_from_slice(&receipt);
    let ref_header = format!(
        "{}; sha-256=:{}:",
        hex_encode(&rail_sdk::sha256::sha256(&id_buf)),
        base64_encode(&rail_sdk::sha256::sha256(&receipt))
    );
    let mut ref_headers: Vec<(String, String)> = headers(ED_RECEIPT_HEADER)
        .into_iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("rail-clearing-receipt"))
        .collect();
    ref_headers.push(("Rail-Receipt-Ref".to_string(), ref_header.clone()));
    let vp = make_verifier(rotated.clone(), vec!["https://origin.example".to_string()]);
    assert_eq!(
        vp.verify_parts(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &ref_headers,
            BODY,
            1767225601000
        )
        .unwrap_err()
        .code,
        "RECEIPT_ORIGIN_DENIED"
    );
    let resolved = vp
        .verify_parts_with_resolved_receipt(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &ref_headers,
            BODY,
            1767225601000,
            &receipt,
        )
        .expect("resolved pointer receipt");
    assert_eq!(resolved.statement.resource_id, 42);
    assert_eq!(
        vp.verify_parts_with_resolved_receipt(
            "POST",
            "api.example.test",
            "/v1/echo?x=1",
            &ref_headers,
            BODY,
            1767225601000,
            b"tampered"
        )
        .unwrap_err()
        .code,
        "RECEIPT_DIGEST_MISMATCH"
    );
    let v_no_origin = make_verifier(rotated, Vec::new());
    assert_eq!(
        v_no_origin
            .verify_parts_with_resolved_receipt(
                "POST",
                "api.example.test",
                "/v1/echo?x=1",
                &ref_headers,
                BODY,
                1767225601000,
                &receipt
            )
            .unwrap_err()
            .code,
        "RECEIPT_ORIGIN_DENIED"
    );

    // Witness equivocation vectors.
    let eq = jget(&vec, "equivocation");
    let log_pub = fixed32(jstr(eq, "log_public_key"));
    let witness_keys: Vec<[u8; 32]> = match jget(eq, "witness_public_keys") {
        rail_sdk::json::JsonValue::Array(items) => items
            .iter()
            .map(|item| match item {
                rail_sdk::json::JsonValue::Str(s) => fixed32(s),
                _ => panic!("witness key"),
            })
            .collect(),
        _ => panic!("witness keys"),
    };
    let body_a = unhex(jstr(eq, "body_a"));
    let bundle_a = unhex(jstr(eq, "bundle_a"));
    let body_b = unhex(jstr(eq, "body_b"));
    let bundle_b = unhex(jstr(eq, "bundle_b"));
    let body_c = unhex(jstr(eq, "body_c"));
    let bundle_c = unhex(jstr(eq, "bundle_c"));
    let policy = rail_sdk::receipt::SuitePolicy::default();
    rail_sdk::receipt::verify_checkpoint_set(
        &[(&body_a, &bundle_a), (&body_c, &bundle_c)],
        &log_pub,
        &witness_keys,
        policy,
    )
    .expect("consistent set");
    assert_eq!(
        rail_sdk::receipt::verify_checkpoint_set(
            &[(&body_a, &bundle_a), (&body_b, &bundle_b)],
            &log_pub,
            &witness_keys,
            policy,
        )
        .unwrap_err()
        .code,
        "WITNESS_EQUIVOCATION"
    );
}
