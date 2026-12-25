// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! SPEC-009 Rust downstream middleware tests over shared Go vectors.

use rail_sdk::middleware::{ClearingVerifier, ClearingVerifierConfig, verify_trust_bundle};

const ED_PUB: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
const MLDSA_PUB: &str = "10d9590958e058a8f015bcfc4e6c6d5b990f5f16048719976354156e9b46e02efa84332b74ad696a600b9b48e716a8a6df36f9cbf21428ef03cd366043ba03cc8aac6e13b3ebe16a7e22f2b0c8de0c6b2c4448f3fbc33aebc0cd9baec0751c66bb5323ec3274208f256d0becb682d1fcf2fe9d4963aa1f0cb2c6b21a544c7161b11455a44f7a1832b082919f6b3007447c1baf2b57a60662282192da2aacb0f39e0daeb28f7f6ba26aba42729b090b1c0c3259756bda2755d96749b766978b86e0867e793c6908b2d804efe9a2c36670554ebd8166505afe21b925c9646c4fc64272e5346e6748555886996725090b59732075a09d773d4dcbd8d6f17f26612f77bd21eb331c01fba8fc92a60a0e7782f042e0312846755cc0c59ac3985a95cbc7aa8922758401a1750b7a733cbae2b7530c35a573e237c0cb6bc0a28f793fae1a94aa6acb172ee6be59d6b6bc018cb5efd728f5535123ba40bb230213038cc1ca7377ca8ac30fc76a1fe6bc650ef873814433e2d0dc822686639c87f9f79dc8c2b54b1609dbc3799ab95bda41d249287ff1630627514dec17c48b4d32b47ec07b20685cc9a8c79bd73a5ab51965cccc35f675f73be324e1790dc9a2ce87c7f2ea6a75d96607fb521ff8df34cc0e0016bb2a1323b32c3b48b381c9b9cd0a8c3d84b5855174ef6598fdc0ec8fb2ca903468c56c9c3b1a888d32679d15cb6b2935f9435dcfd6306c5c1d3ee9cd3c58b4ee8ba2870b322d9cd3e6e16d22bb132ee28938ee118462a1611999ecb44b862442a492c80dad2b986433598b7529abac216abb5856074ea942356646a7c61e8d1d01cd28b02f9081347289e4c46c43a1e2fb56e816dfb70f6a7dff79e6dfe731761b2bc2c86e2b78efd7977b62b607d2b5e6d23a79eb964f0071aa10045e13674afd0ed27dcf5a0aeec42dde8e53251c77c18e8464a3bab95aabdb7efb25856063a54553a1688ef3138cf969490c0f39a4bbfcf4c99471f671b6f4d15b421c86fe74464f8b19ac40663d28dc4182606febdce23597b37aff2e032d28633b42172d964a2abbc82b7628ebec853b9c720706fd6dfa86962420f7dc6587f8e4f6df835ab70c95eb9f2fd76a4ea781345737d0d2812663d1ff9a5b273c253604587c46d0d3784b60c97d7db9d09ba2fd0a4fccc3b0d1276ca263a1e34dba2d637f9536d8b48c36fd1dc5695d39eaa8d2ef984fe68c422baf3e7ec9c6d4c8c16e58768bcb2d74fc02bae842bb4cfdf01c14fb1d52a4eb459435a32b8c673329634e793efeb5116b9081ddc827cb1a067d43d049f88cedf32bd4cd565eb53b32833212da6bbec5b23b183244294b416e69255b081a38ee81bec46a4fb8ce4b36cef91f0743d0d4e2934811cd8ce3d2a37e132e4aaaaf68aa2663642f5ef1f17c175f0b481bbded7ea1624189294f95b60951c174720029a7176d164a4500b3722c201a4cf85e9d155d7a95ef6d0d9a333cd0288b05bdf2326f4afa4c02f5ec193bd2f75fd7363d6f9c78b875b25a7dbe82065c73c43a523fd124f2c9043244cee68f93be7586dd1399c484c1c41ec5f2c2335920d31a4a037e7de74fcfbcb96a38e0186b57533124407840dff45923abc86810d50e8899bcbb7e5d99b45ea8ce9e5a2e3321d6114d5a1135f40a379079c645be51ab19f69df784020c9149ef3714cb474fccf10a0b28c52f74efc8bec3d7be070b414ddefa8738ecb146c40820c94985ff481c32c2d856eb2be8c9d5bcf74f678137170e4849a8027e15f79cdd989ffb034bfe6ced349a9a4e653e3b656f5e240352342046e18da159df09d90ec4500c931aeeb2ce6f7de57d5f5c2e8412b3365e4dfa60b7412c73b5c9f7fa5418c416960c4c8a95a9fdfbea0980589e04604be9b59ad1e0830fb0c6c6559ad5d38cff66ee9ac1785308ddd61b540914fa674708da31dffd24ce510844bc680836f89f3b39e8a48ec53ac42682704b0c81f1bb9d95b8cded6a74b6b60c94566082e66187820ffc7b9c56760aa8152ee9c78884971bac3d3f2de476276f479c4a660489fce2dd95ac5e018482ca995e861ff53b9e2956735ffdb8886bbfe8a80f2149016c8ca908c7b096aabe88be3113d073f0ecfd757a4571cd022e2b7bc857ff186899ee0fadd9a4a6b070cf2cfee332ed2f9b36b2d27c4706aac9764476f2ba58535e7e3a99a82c18e35297978e0f8c1de2ea076960246d57d6159f22f03da208398b2a2b4438a0dfac5aa6ea5c7578c0763fb637d5a8479437323d239a45d0d6bad59cbce142263f6e827f4636e949386928fe7636ccc1ac448d19a0e3c4379a16228eee49aede288c1902583a4d7371e39daea5870f4f1b0c850e993417455a93dd75746566889ded857bac18a810b1f4b783ed085ee4eabcba7f8b79e17cb2d4988e39f8fc0de78a0ce0f98c0724854195a337c7522f2b8683a1a884fb74f3053c5e86170d1e3298766219d2f1ade4287903f4238d95224fdc53b9e7979e2e32b0355deca43c0a56d1044958794524c48555adb9ca9fd5034ab609a5fac11a55579dfa4946c5a3824e45083b5110fbeeb8eacb17e15e2cb137f333b001e52840388acdff3ad2b772a000906ed42fd2dfd16101d13a6ed66cb347715a7b06d02eaff2807c8582e3d34fe40c25fa5be893ecfddccddeb458f769ec740b20b5cf65a27c94a7374b9be579c1237e53e4bb39df071b8f368714df669a9bf427f989e90bcc7489040d7a074f98f81bdeaeb12ab2";
const ED_RECEIPT_HEADER: &str = "0oRDoQEyoFkBj5gYARgqAgFwYXBpLmV4YW1wbGUudGVzdBkBu2wvdjEvZWNobz94PTFYICVtUsfQBG5jKgpn9XHe6SW9Eizqc6Y4pYX5wqAw4JnuWCCva1uxDpZFmmf6T-oV7PrN7bzBQ---fhQn0YYU3ru7rg5YIKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqWCBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVB3d3d3d3d3d3d3d3d3d3d3UIiIiIiIiIiIiIiIiIiIiIgHAQEAWCBmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZlggu7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7ttYXV0aG9yaXphdGlvblggAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABYIMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMWCAbN09jlG3AkbHdTOkB3yJzG5vCMq1xLVYDD_lYxoj6a1hAKvrpELhHqQ-jW1YNmKyDXVBffvz6biJf-wnKeBI-CUuZ6ly9Sf5UpE6D8C8_JENMzZnP4KCxh-yUXB12WrrsCw";
const HYBRID_RECEIPT_HEADER: &str = "2QGPglkB29KEQ6EBMqBZAY-YGAEYKgIBcGFwaS5leGFtcGxlLnRlc3QZAbtsL3YxL2VjaG8_eD0xWCAlbVLH0ARuYyoKZ_Vx3uklvRIs6nOmOKWF-cKgMOCZ7lggr2tbsQ6WRZpn-k_qFez6ze28wUPvvn4UJ9GGFN67u64OWCCqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqlggVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVQd3d3d3d3d3d3d3d3d3d3d1CIiIiIiIiIiIiIiIiIiIiIBwEBAFggZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZYILu7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7bWF1dGhvcml6YXRpb25YIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWCDMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzFggGzdPY5RtwJGx3UzpAd8icxubwjKtcS1WAw_5WMaI-mtYQCr66RC4R6kPo1tWDZisg11QX378-m4iX_sJyngSPglLmepcvUn-VKROg_AvPyRDTM2Zz-CgsYfslFwddlq67AtZDorShEShATgwoFkBj5gYARgqAgFwYXBpLmV4YW1wbGUudGVzdBkBu2wvdjEvZWNobz94PTFYICVtUsfQBG5jKgpn9XHe6SW9Eizqc6Y4pYX5wqAw4JnuWCCva1uxDpZFmmf6T-oV7PrN7bzBQ---fhQn0YYU3ru7rg5YIKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqWCBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVB3d3d3d3d3d3d3d3d3d3d3UIiIiIiIiIiIiIiIiIiIiIgHAQEAWCBmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZlggu7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7ttYXV0aG9yaXphdGlvblggAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABYIMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMWCAbN09jlG3AkbHdTOkB3yJzG5vCMq1xLVYDD_lYxoj6a1kM7XZaQMVb4-xvhlTsPdjBKmMdLdpEa7XhZjX-IiaOiOKq-GM04Wn9--filECdQPJFsz6swNWvWWCsz7a-yD4i-wGD1w4wpv6nCbmfl5kMmsaziwsg-Svi17TRnJT6c8hC2ZPF7fR1_kmm6UG4Z7ZyB8s1HDblaR3SInfPTjzYKnqMYjhiP0c1PhBmKAuJwGeiMENSHbxlqAz42Hzmtok8Tc2d4YBbBC5bRe7JA_xHE9VE_IpGhPSqJB8JTfdM9F8VlFkFSvk8WBJX0kvpllN2cmK_pnxd5aEKQTcmWQFiGo5y_8i--4dEQ8geBUcrbzpwGbeHfPOxA8oboNrt6vmQ8kP6c-CEaLy7spF3XC1m0RmVAl_OB8HpJg2ptCSfDJ3mfzg45fllWR5FQbL6koGSKkw4uBoUSiOLO5te8fktTEgMS5dhY7I5ULofAWzD2fO6WAesMWcFrPXCy24sWTNZCLK2Q6LK8Q7qXCyUR3X-RMe__iKh-PHWHWt3h09NvH-4Y5IoNjDR5Y3mMrD9IJjkj2-CyFA2Y-1dbJZe3Zclj2VF2wJBhH0RRj7UQ5QX-KIcKlfFPw5mu7tnVyESAbd9ERRWXf7kQPySTpueHwCCyLpmJp0j5VL7QJVF4n4l0n-_OYE64ZT7s1jTmDWCJ9NSjYBTaohG0zXmw0aiABe9uYzYv5VIv040a2GcPRXE3_tmkweC9l2wsjUo-vet5_DwKKp6mR75XuOB4BrpdJxpM6j0rY3o3EiRY9faVp2G8GgDAyingmqGS37B7fvNOZvwU4SFXNNtvIso2__ocwEpCwpboxDOCHE6BfcmffLlRiaf_iXebsR03xX5rm9NCedZmkfnm6uSlB0CN6EktNCI5jY3_nr7YcqC_yxTwdV5FqmJWo6JNf6hYYMzSTgpOXDHRmvlWT2SjH5P9iW0-xu8HApVubPQ9oXzKSaFPT7IRmulaPnaWqnzrM7Hft4AxDkFDCjeIdAP7w7Dic9RBGQXexaN00QxtRhD9pj-adCJfg95pDm3TCaxqJq2VdGzrp7GoQfEeISb5gAefdpwcfjgZG5RoXSCpqCBhxVhTnHOYH1_1dK7NyGf5ZO2ir6bsjEuHKkHzldlL3-KzpsI9msi9ZlefG00-a5v5hx9DuZvn0r_8o_r8DumyWGleyO6wD126OUUCjI1rLquw7REmr6HGU3-AXg9NbLtPvrw2g1QcDPYDoQ67-_eEzsVaBfErKxB00WZpc1n_urZn8UcvQJ9y9Zbe_7TxLX3u9nlgsw1pL8WQLvQux1s6Opxm-Yf4Y0FYjV-qwnWqI-vxIAUKHq9ayy5g0jAN5xUK5TUj-VUplT08zPUHtbmKRK1y5jPnmMhBIUtFpEjyA9X3PHwzhiS78Ke4YRzVXXytx4xg0aQwaeTkBX_eS0FObd6AHoi1jbXbKXeucUs7p8dJqIhMe2WFr-DXpZEE2qzvxShrtgR2aecIPZFX0FMvhBgatkT22YcZsGckOIQ1tNpnF5H_Sn_moVhWevTSLxEUQBLzgSrdefleaDU6N3daitmZfgnFgE0uYNpMaa7CenRilpdCt0Ie0j-chOqbIQ0jsGsD-LZuUCNbHYqIgxnaK_QW6v6B7fO7MBb7D-jJhyexyZLC31xfKbSST7zhCytrvCKJ0-Hgytj_p-dC47Kywn6CwGBJF4Qty14IscBmJ7tFmJe6E8mkCiYCLZa-ul_WMjEKlMDqc6UdGftRWXB7sR7hjE8Gj7SI4bQv3XGoNPjjgnc1_rl33mxGhsuyNA76qfealmVLXahOPtWEhRFNCBZcQQ8o1Yc1M2DpAPMCEjN0yx7HdZdfzGhodZ0fRRVKqq8Aozopw6nHP4u931-SJL5BtOYOUhsvERstdIAH0liN4wIUWGKW3RWndQBvzsugRQJnyblXVb7pD1W998VYGGUTjBC6bztFkiVJGpZQXWoVdYzyDx0JDHQguAFvOGvBn6GbqxJUxeB0bfvVjSJvRjWKIl2Jcs4fcMzuzOkx3vbMj542DAFJkBNbYdA-Qipvma2NmPtKVYyej5-MYyWWenx61elSHitnL_Fh6TWskJsQ3qC1usZcN3x9sIB1H2Ad9WPcB_gA9E7JdV4y8qo6EnLSRr3pmNGPzeR-WsSAitN1rYUAJZYzzpy3SW3pK5WiyMdaxE_J2oTfRt7b-qNlxjY9NnpjiOjawFWJdJjyvBE5t4Rrp2q-Gk8CG8BJTg2DAK0kun33EH77v2cb4yYcn-EgMoslpIO0WXxMDXXcrZ_6SCSnDKnt78buvTHFK7XCOStB0PAvoHmYRLlQqJWfUNNOqNDC07daIrxwMtthKou1T0y1KQFIOYsbdUokHC0wG7ZB_P0JC7Y-PhEVP5fG7cE4jIiA-0Ww4FZFBkpiQmMZMEjuo6OBBi0BH2aJDlmPIl8_BsfvWDxQ5OSXcnQeqwPViAeHTquP1Kkt6kAUOaQ1muGStNYHRcaAIOdJ0bo05IsaUPzHezgs5AgfG7OMHa12-VKCunFBkr-12MiP_eEzOpF8RLNJ8RCWfGUkd66HeBYNIW12X5XdCRHcOwtmZvdJAtDUzhWORku10X9JHOpv8LAAjSBTg-4A6PM5D1k9ivH-GxOeMB1c6vERmvIOazlAPd8VQfblW3jhJCReJ67rX3dsikFqdHKkVOmnoAEc2_S_bMexyNX9E0bEzzSNkCR2YnmAr26LPv3us_fGIyPEsPcYj9KFae0bkbyxktRYq7jgMLRVYAm-AKh9FHm75pV-s_DfNbcda9JLsl7RJkJtMpmlzUSvSHOgjCk2WTR333Y_GEJQyAfmoI8X5CkBCwVigvH-7kVfE7MVdg1A7enYK0uYKS0R5jiGrJW8A5DmZz5ReR01ZXcvSkUIsy1V2LX-XN33zXDAdX5BknilhEALG8r_ycGHqrvt8gtPkaPEZln8Go1wgXPQD6Wp-LccpJG_MFptIrVOt4f8R3Yzhu9F-FxVj7EuUHGbOJxcgFY-0TRzjqof7ortj74PzcsOk8OH8qacPc-XnisIxJb6nMzaPXEs1aUQs6JDfx5cJHdF4mRzLrCWedrqrUi1WucFSctHL6nl-DaDqvt5WlVwVAvSmAF8gzWrNJPYDpT29TzxriL6lqHA3Bv-kaSxbmWKU1I5GEVd8wpVlPL1I_dFIkscR_mdclgxyCINV6DQFP613TH6gTxdxORrz8fIXtoQ0DxSoSUdB35nl5L0FvHYFk5qhjN4x36vKq7Y4xLwaVaqX60fATwjBftKx9MLE1A4kXIkAK7bFeN7287-8rSPRTS9F4ToVoJmCQNECMoVY5ARNOFm1n1woCNfaVxMvEQj10ccj7ALbppwdX8Zlx1XmvaqdYFneM-qvVrcoFkicAAXDCWnDo1fmr-N0fuDB_A8A7KPDBJhp1x-ZY8XkHHudz8qHFpk0Xw7RH2llVcsROkyWSjEyodYyDBXXPziZ8FdS_emw1wkWgMWby2xoPzFLVobC4lTzM2giA6iFneZBLxfXW6aT7kk82pJ5-oyBybsEepaZyjoyanKa4K4Dnx8EwC825aLPBzoDLzrrzNiSTq9WT1ZbX5qWD6JD6yjCYzhgflwSSORp-sY-wGtEWdkn-Y4PUxDZ484ySdZ64sZ0kjtPCwvFnczoKQ_zc7u0txf0p8Wa8IImdOyaX3u6pPn0xEKnbvGrm44C8vAE0mw9i611RzYeZZn31_uxbJyvRmXq6qJOpS-etd-S6JXVSRYsNMyKVT7w0pqoiYv8NRLDjam7MwrXrDPGWXz7lXVSQLdz3Udo0UG5L23HHmQxdJoTafEQw8CEqbwWVho6rYa-PQAcTqlV0PBAh-4GW6muBFoQMURoye6HON3D76ynMrIDkXymmuC5gbT-AjTO8B-a4V-IpFltwgMXYTIsVdKxPxIMZrBCpTJzL5ihbbYtWGHZS_fmM2jj0vDH1EWkrEnYvbJ6KQM1iDOirCvtYt0AdQEHw0QmZPQ8tXIgRBqXmdphTQVdwpgQAn4kf4CUwIgAkzgeEcyZKPycBABUHq7DLAK-JWr98P0QrYrNCd-O1UdmnHgFjcspQqW-Y7YTAiZyT3Gf2VqCatmrk8oDgtGrBotdAI7E_XVrezRIdOl4Bbo6oZV8IUHjE5YIO_HFQtLwUeoDSyKwprL-mS2VMT4_Sz0zgBCLxfY33yUj4C20bwJ9nECpItps4ktiSOp3FUyea8i96TtETf8J1xrVpdA7aWObBn7FqdO3sE0gCqJVTzY2NU_Hzm-rfZ7iT2ZS2PtXPmHwn7c0vAJjVcZ8AsQH4_YaB_2j3nYrZ2e80cZDBY2yWzMZA1e0RwI_FtAQIcuP9haIqc0xZga6rS2x4oTIe31uQHMjtWxwVb1t4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAUKEBccIA";
const CONTENT_DIGEST_HEADER: &str = "sha-256=:r2tbsQ6WRZpn+k/qFez6ze28wUPvvn4UJ9GGFN67u64=:";
const TRUST_BUNDLE: &str = r##"{
  "version": 1,
  "issuer": "rail-vector",
  "log_public_key": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
  "mldsa65_public_key": "10d9590958e058a8f015bcfc4e6c6d5b990f5f16048719976354156e9b46e02efa84332b74ad696a600b9b48e716a8a6df36f9cbf21428ef03cd366043ba03cc8aac6e13b3ebe16a7e22f2b0c8de0c6b2c4448f3fbc33aebc0cd9baec0751c66bb5323ec3274208f256d0becb682d1fcf2fe9d4963aa1f0cb2c6b21a544c7161b11455a44f7a1832b082919f6b3007447c1baf2b57a60662282192da2aacb0f39e0daeb28f7f6ba26aba42729b090b1c0c3259756bda2755d96749b766978b86e0867e793c6908b2d804efe9a2c36670554ebd8166505afe21b925c9646c4fc64272e5346e6748555886996725090b59732075a09d773d4dcbd8d6f17f26612f77bd21eb331c01fba8fc92a60a0e7782f042e0312846755cc0c59ac3985a95cbc7aa8922758401a1750b7a733cbae2b7530c35a573e237c0cb6bc0a28f793fae1a94aa6acb172ee6be59d6b6bc018cb5efd728f5535123ba40bb230213038cc1ca7377ca8ac30fc76a1fe6bc650ef873814433e2d0dc822686639c87f9f79dc8c2b54b1609dbc3799ab95bda41d249287ff1630627514dec17c48b4d32b47ec07b20685cc9a8c79bd73a5ab51965cccc35f675f73be324e1790dc9a2ce87c7f2ea6a75d96607fb521ff8df34cc0e0016bb2a1323b32c3b48b381c9b9cd0a8c3d84b5855174ef6598fdc0ec8fb2ca903468c56c9c3b1a888d32679d15cb6b2935f9435dcfd6306c5c1d3ee9cd3c58b4ee8ba2870b322d9cd3e6e16d22bb132ee28938ee118462a1611999ecb44b862442a492c80dad2b986433598b7529abac216abb5856074ea942356646a7c61e8d1d01cd28b02f9081347289e4c46c43a1e2fb56e816dfb70f6a7dff79e6dfe731761b2bc2c86e2b78efd7977b62b607d2b5e6d23a79eb964f0071aa10045e13674afd0ed27dcf5a0aeec42dde8e53251c77c18e8464a3bab95aabdb7efb25856063a54553a1688ef3138cf969490c0f39a4bbfcf4c99471f671b6f4d15b421c86fe74464f8b19ac40663d28dc4182606febdce23597b37aff2e032d28633b42172d964a2abbc82b7628ebec853b9c720706fd6dfa86962420f7dc6587f8e4f6df835ab70c95eb9f2fd76a4ea781345737d0d2812663d1ff9a5b273c253604587c46d0d3784b60c97d7db9d09ba2fd0a4fccc3b0d1276ca263a1e34dba2d637f9536d8b48c36fd1dc5695d39eaa8d2ef984fe68c422baf3e7ec9c6d4c8c16e58768bcb2d74fc02bae842bb4cfdf01c14fb1d52a4eb459435a32b8c673329634e793efeb5116b9081ddc827cb1a067d43d049f88cedf32bd4cd565eb53b32833212da6bbec5b23b183244294b416e69255b081a38ee81bec46a4fb8ce4b36cef91f0743d0d4e2934811cd8ce3d2a37e132e4aaaaf68aa2663642f5ef1f17c175f0b481bbded7ea1624189294f95b60951c174720029a7176d164a4500b3722c201a4cf85e9d155d7a95ef6d0d9a333cd0288b05bdf2326f4afa4c02f5ec193bd2f75fd7363d6f9c78b875b25a7dbe82065c73c43a523fd124f2c9043244cee68f93be7586dd1399c484c1c41ec5f2c2335920d31a4a037e7de74fcfbcb96a38e0186b57533124407840dff45923abc86810d50e8899bcbb7e5d99b45ea8ce9e5a2e3321d6114d5a1135f40a379079c645be51ab19f69df784020c9149ef3714cb474fccf10a0b28c52f74efc8bec3d7be070b414ddefa8738ecb146c40820c94985ff481c32c2d856eb2be8c9d5bcf74f678137170e4849a8027e15f79cdd989ffb034bfe6ced349a9a4e653e3b656f5e240352342046e18da159df09d90ec4500c931aeeb2ce6f7de57d5f5c2e8412b3365e4dfa60b7412c73b5c9f7fa5418c416960c4c8a95a9fdfbea0980589e04604be9b59ad1e0830fb0c6c6559ad5d38cff66ee9ac1785308ddd61b540914fa674708da31dffd24ce510844bc680836f89f3b39e8a48ec53ac42682704b0c81f1bb9d95b8cded6a74b6b60c94566082e66187820ffc7b9c56760aa8152ee9c78884971bac3d3f2de476276f479c4a660489fce2dd95ac5e018482ca995e861ff53b9e2956735ffdb8886bbfe8a80f2149016c8ca908c7b096aabe88be3113d073f0ecfd757a4571cd022e2b7bc857ff186899ee0fadd9a4a6b070cf2cfee332ed2f9b36b2d27c4706aac9764476f2ba58535e7e3a99a82c18e35297978e0f8c1de2ea076960246d57d6159f22f03da208398b2a2b4438a0dfac5aa6ea5c7578c0763fb637d5a8479437323d239a45d0d6bad59cbce142263f6e827f4636e949386928fe7636ccc1ac448d19a0e3c4379a16228eee49aede288c1902583a4d7371e39daea5870f4f1b0c850e993417455a93dd75746566889ded857bac18a810b1f4b783ed085ee4eabcba7f8b79e17cb2d4988e39f8fc0de78a0ce0f98c0724854195a337c7522f2b8683a1a884fb74f3053c5e86170d1e3298766219d2f1ade4287903f4238d95224fdc53b9e7979e2e32b0355deca43c0a56d1044958794524c48555adb9ca9fd5034ab609a5fac11a55579dfa4946c5a3824e45083b5110fbeeb8eacb17e15e2cb137f333b001e52840388acdff3ad2b772a000906ed42fd2dfd16101d13a6ed66cb347715a7b06d02eaff2807c8582e3d34fe40c25fa5be893ecfddccddeb458f769ec740b20b5cf65a27c94a7374b9be579c1237e53e4bb39df071b8f368714df669a9bf427f989e90bcc7489040d7a074f98f81bdeaeb12ab2",
  "policy_hash": "5555555555555555555555555555555555555555555555555555555555555555",
  "credential_header": "authorization",
  "witness_epochs": [
    {
      "epoch": 1,
      "quorum": 2,
      "config_hash": "8c8157ef4d8d6dab56a9f23505da30f17a08fc24686d5f30cba5b082d3a3a39e",
      "start_sequence": 1,
      "witness_public_keys": [
        "48075a597e721a156e2e0799de5cc0c5324dc6e7eaf1cdd46250868ec53215dd",
        "5e212c0980e4b39fc09721134aa02109374edfd260c0d3d03cb501c8d65457a9",
        "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"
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
      "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48"
    ]
  },
  "updated_tick": 1000,
  "next_update_tick": 61000,
  "signature": "8279cf37d82934c6a3c0a73ff40f9dec049e002b730c98063c93d32f5881bd9b43faca85413ec39797d541dfd5dbfc83a9bd572b9c4e5c87bd563b3212a19d08",
  "mldsa65_signature": "466dd25369508a0e3c37d15e70d071b74537e972839e174914132a22584ff80361d198f4b9a8e3e50323a74e07dba23c1527be98195de4e5f8750bb4e96df780b1824e43e39354a3dfa0f23dae815483e60fcf50922cfc32b47aa85042f620463546b155f430a64e3177c81f1601d66424a9260029a386a49183105f7484969037ecf2a6b0dce3e0200c069feba57cb16f8a6e08c70c6b0f113018ef5d4346bdbfcb0529df5c48b986d08a750cf7c81b6ffca5ae0254df60b235e9baf2eb5349e9fb767c5de18ea3352770b7262fa3cc320e793f61f2d3d592b8c8be2f517df9b6357464e7ed8547ffa3ad8a3cbee321a1184de1d6f8ebf87ef300607cc09a6db2e106be840971ef6d07a3816d16b38139dad1a2f7ae5346c35e499d0c7a767f45f3d6986d041b6ef66bb4ed7b2290bee7b5b5473b7aa99ed36b2d7c72485685f6699cf188402d850854f3a8f75b9aeaf89b7bdd7dfdfd9c418a8eb0a02bb33a6f08c4fb44f3517afd7e57eba2d24ebe09f9f7ef1bfac4da977d088d5ff778e0e26357c199ead36d4ebfb10fd89e27968c37b541e886f156495f51e3a234cd5c9e678597a932082cd98b6f73b12b1fb3cea6739d9b99cc9e450e948614a9e07fa9336362047a734ba9f119094d3cf57ae1078548d07d6b082f9b31d756a4023c7c62e3bdcda66446bad2e15987e342fdcb76f63533b61397c9c16db0ec810fd8897f8b9665de3357b12806e85a1498b0be83a861c7a3c82789cd3e757f5585e93c570e0e9ad96250f14aeb09753430179a369c7679ed18960e2c42edb39c886654013cfa7ad8fc49d51b02cc09e3cf3d278f0d0a7fa6da5665dc2abfc242ddce5871abb1aae6da1592e035816553c217d42b4caec32b4954d0b4d733c054aa0f93f5b6e35df0f6fae915f10680702e7e08ed2401af1b5cfac260023dedf2fe120c0978d81de8a399976d8c8f8d29de5616cf59c8373b940ecb1432cb7326dbe3260705affdbaa4201f304e29e29e17221d716275f961fc7e5520a8c2ab586ace68a9ab728c1f48944363c7eb942f21c4f519726f4780710c30844719860fbd17f92dde5cc5c6eb004bbbd0f8dc29602dbcb13a946a9e816a0f01a3532ecef518d81cc5a350f16337ac29ced2a589cf3c372e5648de0362f89435a8476e016e5e8e936a8cb298e6c9ef65a98c2d916123cf346dfccda6b5fa852e00b6c452009b1a2aa4c5b1b1ebb2eafa07d3e0894c3f35ae90977c9bacd509a06dddfd181804c1e4e33eebee1052b7e0c29a782865a72db6b091081b5d2ece8bf3701bbf8cf04e1499bd340812db3868389c18ab68e201a93167d6a21cf163d04f9bc3114ac122347a17e382096a18e9f1f4178d1518a07fbd88e48542a9ef8ee4726107ec6b7b5ef4335931dc531278aee06a2a2638dd5aac283d3b8b0584a6bd712f7a93cea472631bbab4ae6c86391ebf709f38918a66ab769c95e37da5fcf753b230dca9a1e7c61b0f1356fa29aa87f917e335da5ffe125ba89c34df14ee18506c6261a6d2532aa59cd66713f2774790eea7279ee0d6f94db54e2ce3e87c420d3ea122a542a931f65ac54d8aba8b82057302a470e58de4e35fbad518468abf0adcf33a3575f053ac62028cec45574b0ee6123c44f681e3143305f043338c059fd0427dd0010ef84b51626fd8c7d0eb73cdf76e01323c6c53b53b7d8f7c2ce358625ec526903660a6e84f71de84075042c0586a35895b3614caee44d5cd1fe19a0c3ceb236626ba0223bab2b2bd5b62349cb60bccf01cb0e0b9f8c7baae9b03c769c7eb573cfb8341e07b0451f38675ac9cb4ca20ec4583a2e5598f98b176a32b6d6c2f3523c7bf10b8b2d2ea2b0b9c81a9171f216e9ebf12dbedfb00aa4005a396b3e03ea9468e94192af07444a728a5af60e28d1bc4b42942cac2c82e9c7a6e4e9935370074c8d50db1e2d7443f1b8c4f8542e2d8f6e1373cb8da1f4396f503dbe34092856a69cd44e568274780853cdb7ad71ad2f8f23cc60e4ef52f14fb60b740fe2dc6ae7f6401e637f8f1eaa40f3a9c8625b207b26e2fa4dc529d53fba2d5e7017f5d2a658330b67f32f2599310d0fde87b5b4cc916028077a6b778d6a87a920b9002fb8d625d443a67700d6cc6f150045708a79cbd0f8e9e659307d6ac086f28b9f43d23c684eabae11ee0f49c751039f3ff1bf3642e2f67784096ebc0b4ca80523a632bcbad2d1d4c29c9ba5862dc78e66bb57a1e53286d398023246b89872736f8af7dc25718137a3f019952ebb41e510c50c0bc53114819eb7a6ac702d7dabbc797d3230db09b4aa460bd559a35d25fae626399f8cf20908569e79857329ef28c10705ce71f89cc8963c99fb295191b0cad89a787fed0be5b7f67ed268fa4ef7925f66f4f86dce5d670321936475e5317aee9211c36fd57f1e08bb087988aa4b5bea93aaab1b896a929baa2fe76fda68740a560e2a0682b1ec34fb0b1f1cfd2684b8e75930c9cce4ffcfb5afde699b9db1c5e47dbf22882bd2d21cdbcdbe8e3034e4ff051c83b75df1d824b769ee2e13989f646510f8fab382b5e9d4047abeb32ae92f561504613dc727d4c29bb6e3f079017542acb1828cd403c77c7813a17e1af2fa9e9e026498d61d7cf1997b742b0f134938537453d8f3176256d10954afa2fab5018eab752e6a9747327ec26a7f33a50720159e5a0c07060fbe737db22a9110f524def5f16279779b178221c8d3f2d55f81b90f2a6bba4cb97dc27f1b3624a6f2fe64fa2e1502fa5e756ca5da9a20e60c20fa9498fc217ddd18041e4f90a44c1c24171b9b655490a0ebf74b5ca2f4e0466e28e81746104f33f96cd3e90fd8b72c60ee8f04709c934025f1f54a75ef29340fc22991ee36ed2e56937f7518925a117d76bb46be64d27a2e37cf7dd83da8e0a27f26ac5863e2d48289b0bc57f8b66ee5fadf96b1f4126fcaae35cc49affae89b6d025e4bdaf9ea348f2de4dca500f73904db97c09748d6ad22c00b46a4f79dce6281559c2b33fdcff38285eb624cec84c26fe7bf82ff087a7356749169305af0427dfd6163dcd57b69ada16ac090c8c98fe27bee73008e4cf45bff7ec373b64dc7eb9687606b0ad4784c02f2fa090528426b6a1c00933d76a8ad4e288a4f93d4d96d15f0638bb986a1bb0083c746d60e3cd8f8401a2aae18c9b7be539d0d23b9af6bd24d57c8c2e3554bb6dda9bbc35c4a7e3785986f1790d2dd7ad45a2a3a1697b2a27111c0cf2fd7337b990fd2d216eac11f15c54cf7fce35490fc5087a1bb8f6d6e3765dacdd4f7d3b3cc960f9ca4bb17a44d3182247cc44757be5f33cd890b8d0602325d54dc60ce55065b83e3d99aeb9c611946e15b20a4b31c3b9cbaf4b02c0da0bfc4c779e3c7d576356f5082ae71521fe6c4e129e8b85c62722e053178e66aef544dfde6f8e24f7b61c077a8fe0fbaccca913d4d052daed56e4ae45338e827aebec550d55ff14e4de47c7e3b7896b73dd7a569a848af0ba74dafb142bc5ff4e4e8c8c13b38c33453468ad65d85955035e8bc02d313ce789a928313f37c28f112100f787a2dc54bf6a17264b073039c9e7225a74337e04b434d2add9894af5e049168c4a038bbb0375711f5fca665feecd2dff1c69f96bc89e90bd9d26ecaf09a983dbbaab5dc4d287b581a9cac6dfa5df0e2a5719d1bbcc5ff6b8a53c813eb3ace40be063503a9519855842cf089b6ce13a33ebe1c8a9725942ae8ef879ddb7b2e5cfe1ef164431160a0b34faee0b17052e22614b169ee87b1806abcd23bb9593207103564b2bc03f1403ff6a4e94be4cfb405143c28b1f1edbc8c34c25c9049d634d4cc6ce153921b24d487632fa85c5e78612bb397a6e3a7838dc9b30727019ce1545061aa7851d6b7fca129deed3de6696a963f6bf5e67c90f6d9df61b86e4e707aa1421b9b086c3cf10e1369da499efd822ad16fee09d419a7d8463f8735c468f65739f37d84a725f2a34bc029b2822cc6ee1688321656077f6cd6b0af4338524ca139f22bea8e732ee7bc181ade69a29f6f3ff6081a1830ad80dbd86289ec295c3ec14a915b1d72ce30745935c8e42b3f47b765149c794112525512364e5642749a8ef64a75b71a4608ba2251a0e2b909fcef8251823c0e314fa3d4c07d516ec66b2adca5c9023aa6b8017f71a38735586c0cb50485dd1e7e298e44c15f18688052ef5a4a99ebfa503879d886c114dcf311db2f400766f3370cd1dcaed1c643e1ceacddffe14998cf5e6536c9a32fd274fb9c4df78ac5d802e7e31732474d3a0eca53b4b3f1177103771917532dac3c11bab568c44631a50e96755850bee0e52da7504a9d0f00b31c52bccab674e79346ec679968bb7518d9a19e3a69ef4f23886c8e36bc797693dbcfd2b5f4147f68428759861ff00abd3d174026eb582e5df43e14509595372b3f472587bb8b99c9dc49c39daec8c35f9ba698785d5f3390c37d739067ef6712c41571a8bbcec1125e5037f4f92e9f8355f486cc35db68b1d38a79ecad4a8159d269dee69337563266b3a41a1442ce4e75554f796d2bd18dfd71405edbcd789a36f4ecde60bc584cbadfb163fc509171a4e81abb2ed3065acb5dcf1f3a3db1161788ee71314d1d7f600000000000000000000000000000000000000000000000000000000080e0f11161b"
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
            1000,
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
            1000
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
            1000,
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
                1000
            )
            .unwrap_err()
            .code,
        "CONTENT_DIGEST_INVALID"
    );
    let mut bad = headers(HYBRID_RECEIPT_HEADER);
    bad[2].1 = "evil".to_string();
    assert_eq!(
        fresh()
            .verify_parts("POST", "api.example.test", "/v1/echo?x=1", &bad, BODY, 1000)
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
                1000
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
                1000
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
                1000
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
                1000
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
                1000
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
                1000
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
    v.verify_parts("POST", "api.example.test", "/v1/echo?x=1", &h, BODY, 1000)
        .expect("first");
    assert_eq!(
        v.verify_parts("POST", "api.example.test", "/v1/echo?x=1", &h, BODY, 1001)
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
    })
    .unwrap();
    disabled
        .verify_parts("POST", "api.example.test", "/v1/echo?x=1", &h, BODY, 1000)
        .expect("first disabled");
    disabled
        .verify_parts("POST", "api.example.test", "/v1/echo?x=1", &h, BODY, 1000)
        .expect("second disabled");
}
