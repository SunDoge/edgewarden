# Changelog

## [0.13.0](https://github.com/SunDoge/edgewarden/compare/v0.12.0...v0.13.0) (2027-01-02)


### Features

* **web:** show and filter saved passkeys in the vault ([188349e](https://github.com/SunDoge/edgewarden/commit/188349e1f8b66e4f7e08b5a17e13f0a2866798b3))
* **web:** support multiple vault accounts and independent tabs ([3621200](https://github.com/SunDoge/edgewarden/commit/36212009b2792192ecc0bcb9bf837e1393fffd56))
* **web:** support multiple vault accounts and independent tabs ([35f1dd0](https://github.com/SunDoge/edgewarden/commit/35f1dd08fffb4929ca9cd334d598884f2db7cd69))


### Bug Fixes

* **ci:** bring synchronized D1 update tests into PR 129 ([5ba3b75](https://github.com/SunDoge/edgewarden/commit/5ba3b759eedc8e8a280d5062f6bc36ef80e04cc0))
* **ci:** synchronize competing updates before writing to D1 ([1096473](https://github.com/SunDoge/edgewarden/commit/10964733831126daea3e789740e381ee3c7ffe55))
* **deps:** use the patched selector parser for Tailwind typography ([d0fa721](https://github.com/SunDoge/edgewarden/commit/d0fa72180e8731b7492ce253573874cced2173b1))

## [0.12.0](https://github.com/SunDoge/edgewarden/compare/v0.11.0...v0.12.0) (2026-12-14)


### Features

* **vault:** unlock the web vault with device approval ([c65305b](https://github.com/SunDoge/edgewarden/commit/c65305b0a260ce8779cc7a9fb2c5ef705f00a871))
* **vault:** unlock the web vault with device approval ([e1fd040](https://github.com/SunDoge/edgewarden/commit/e1fd040221c60c834a7e11771e0d3c13d7b2da77))


### Bug Fixes

* **security:** harden backup transport and password verifiers ([0d7182a](https://github.com/SunDoge/edgewarden/commit/0d7182a377f30025baeda170704007a21fefec6f))
* **test:** use Wrangler for local API bindings ([1ec09ea](https://github.com/SunDoge/edgewarden/commit/1ec09ea03620350c79a994e8603c76f5c04c163d))

## [0.11.0](https://github.com/SunDoge/edgewarden/compare/v0.10.1...v0.11.0) (2026-12-07)


### Features

* **admin:** test saved email settings before removing Worker overrides ([918fc2b](https://github.com/SunDoge/edgewarden/commit/918fc2bace1594cbba930536a003a00a9a95ba63))
* align Bitwarden vault and organization workflows ([b28c982](https://github.com/SunDoge/edgewarden/commit/b28c98282b94fdee24f6c70b4d83a98815a973dc))
* align Bitwarden vault and organization workflows ([81db1a8](https://github.com/SunDoge/edgewarden/commit/81db1a829d0deba2eceba8d09c977e190656ed16))
* **compat:** add Bitwarden and Vaultwarden liveness endpoints ([c9ea1a0](https://github.com/SunDoge/edgewarden/commit/c9ea1a0e0597e00d4027762263e70ecb1427503a))
* **vault:** upgrade legacy attachments during Web sharing ([b16ea08](https://github.com/SunDoge/edgewarden/commit/b16ea0887be51f14fd0cbedd17cdbe479140d172))
* **web:** upgrade legacy vault attachments ([dddf936](https://github.com/SunDoge/edgewarden/commit/dddf93698243166615bad8a8e6994131f306e037))


### Bug Fixes

* **attachments:** acknowledge authenticated upload retries ([83fb58d](https://github.com/SunDoge/edgewarden/commit/83fb58d46b5308b8202f2009c95dbabd009040ea))
* **attachments:** recheck access before issuing or streaming downloads ([bbe041d](https://github.com/SunDoge/edgewarden/commit/bbe041db8a5fe392595aa6b53de337889c4d83a6))
* **auth:** accept email verification for device trust rotation ([5189b7e](https://github.com/SunDoge/edgewarden/commit/5189b7e260a4be42de5f81e08d4bba4b5dabca4e))
* **auth:** accept email verification when signing out all sessions ([52eacb7](https://github.com/SunDoge/edgewarden/commit/52eacb740bbf07f9215259e7f7fca8971da286f9))
* **auth:** align password hint handling with Bitwarden ([02c87aa](https://github.com/SunDoge/edgewarden/commit/02c87aa5e585d94580f1bed3057b71d5d59c26ac))
* **auth:** clean up push registrations when deleting accounts or devices ([0f4cbfe](https://github.com/SunDoge/edgewarden/commit/0f4cbfeb58ff313b35d2491c1c4c351823d87cc3))
* **auth:** commit emergency access transitions and revisions together ([895bb0f](https://github.com/SunDoge/edgewarden/commit/895bb0f25ac34912b28ebc004eadc55eb613ed45))
* **auth:** distinguish OAuth refresh tokens from vault cookies ([078e20d](https://github.com/SunDoge/edgewarden/commit/078e20db63b6dcbda5d296a8cafacdfba646376f))
* **auth:** enforce active sessions during account email changes ([f85661f](https://github.com/SunDoge/edgewarden/commit/f85661f03e241044d4e2e27616c342f753e9daef))
* **auth:** enforce device revocation during account passkey changes ([a49c0ae](https://github.com/SunDoge/edgewarden/commit/a49c0ae45566e0b069b6c01eb314f68210c97e4a))
* **auth:** guard profile changes and advance revisions only on success ([af27c63](https://github.com/SunDoge/edgewarden/commit/af27c632ecd687b2b84e30ba2f8ab41c12bb2674))
* **auth:** guard two-factor provider changes and revoke stale sessions ([d04e332](https://github.com/SunDoge/edgewarden/commit/d04e33243f2ae4422de42cfe1242cc3a295fe510))
* **auth:** include pending login approvals in device list ([4b7fcd6](https://github.com/SunDoge/edgewarden/commit/4b7fcd6e1e6acc67f27f53d38385e4fa2ad0861b))
* **auth:** invalidate outstanding device approvals on credential changes ([970689e](https://github.com/SunDoge/edgewarden/commit/970689e4fac60f9ee2c8c2b5adaa2c8184ead600))
* **auth:** notify all devices after a KDF change ([02ced04](https://github.com/SunDoge/edgewarden/commit/02ced04fab30e328c75936b844f7e7233acfa2b8))
* **auth:** preserve the account recovery code across authenticator changes ([36bf28f](https://github.com/SunDoge/edgewarden/commit/36bf28f2af3dd6210bd08a2009bb6ba9dea3657e))
* **auth:** prevent older login requests from resurfacing ([634099e](https://github.com/SunDoge/edgewarden/commit/634099ec83720cd5694ff015ae2dbd785e127bc0))
* **auth:** read emergency access from one snapshot ([0569c60](https://github.com/SunDoge/edgewarden/commit/0569c60fc85f99444993237fd102d97ba8cc0682))
* **auth:** recheck device sessions before writing account keys ([2524147](https://github.com/SunDoge/edgewarden/commit/2524147237e352817bae918e316442bbcd86cd21))
* **auth:** recheck device sessions when deciding login requests ([64cbec2](https://github.com/SunDoge/edgewarden/commit/64cbec2c177bb08f5143ae997ba29b5084026f0a))
* **auth:** remove emergency access when accounts are deleted ([0964b6c](https://github.com/SunDoge/edgewarden/commit/0964b6c41740207879b62b974c19d40e72e3ddef))
* **auth:** support editing pending emergency access ([af68634](https://github.com/SunDoge/edgewarden/commit/af6863407da6052f4ae5494e3af4429ce1a55e1e))
* **ci:** allow time for the maximum-size vault import test ([453b018](https://github.com/SunDoge/edgewarden/commit/453b018bd0922c7ec64ab0f797228a54efdd8d11))
* **ci:** await the lazy Send component in the landing test ([7e9d67f](https://github.com/SunDoge/edgewarden/commit/7e9d67ff19cac5ee20da2578cd1ea66f96080ba2))
* **ci:** await the lazy Send component in the landing test ([871c88e](https://github.com/SunDoge/edgewarden/commit/871c88e156f482e3417d091c8b1937581a02710d))
* **ci:** provision test secrets for the Worker suite ([0141ffb](https://github.com/SunDoge/edgewarden/commit/0141ffbab66535e23fdd5acab8f0a4ae97e2f00f))
* **org:** allow owners to remove co-owner memberships ([3dff309](https://github.com/SunDoge/edgewarden/commit/3dff309891919aadf9250ffb4c8d01f8beb6c924))
* **org:** batch collection assignments and permission checks ([9b5c8ae](https://github.com/SunDoge/edgewarden/commit/9b5c8aede5b9429a8e226130bc05afba34356594))
* **org:** enforce device revocation during organization writes ([4d6772b](https://github.com/SunDoge/edgewarden/commit/4d6772b8c84ddbd8e03438e2532d80a5f94a1222))
* **org:** honor email verification for organization deletion ([da680aa](https://github.com/SunDoge/edgewarden/commit/da680aab83370d87a1fc1a8f2f0bf630164c813a))
* **org:** keep collection permissions consistent during concurrent edits ([5003677](https://github.com/SunDoge/edgewarden/commit/50036776f5dd9764fd46fc72b74a97786591f4ec))
* **org:** read members and collection grants from one snapshot ([12c3a97](https://github.com/SunDoge/edgewarden/commit/12c3a97f5a12c0966562d7cb8c51eb020f9841cf))
* **org:** recheck device session before committing imports ([636e9cb](https://github.com/SunDoge/edgewarden/commit/636e9cb4c85666323be8f1b7a4c1df28a2869f48))
* **org:** recheck device sessions for membership writes ([a4bafb5](https://github.com/SunDoge/edgewarden/commit/a4bafb59569f46194e0b859de12ef0d4da0efc4a))
* **org:** report effective collection access to clients ([76476f2](https://github.com/SunDoge/edgewarden/commit/76476f2178a7b05c0d53a81df13425b56052b9fc))
* **org:** report member account security status ([b30ffd8](https://github.com/SunDoge/edgewarden/commit/b30ffd8c1639c861cb75643984b6c948bd7584c0))
* **org:** restore every selected organization item in bulk ([99c573b](https://github.com/SunDoge/edgewarden/commit/99c573b242fdef5ca27268829687c927fc460288))
* **push:** discard relay registrations completed after device removal ([2a4c89d](https://github.com/SunDoge/edgewarden/commit/2a4c89dbc9742e04050f574a9dd0f8fe79a34b8d))
* **push:** honor saved region when migrating Relay credentials ([0a842fd](https://github.com/SunDoge/edgewarden/commit/0a842fd5b6c01fa61cadf657b81fce97104ff88f))
* **push:** reconcile organization scopes during device registration ([dcf16f8](https://github.com/SunDoge/edgewarden/commit/dcf16f8a961ff1c44040629820f5d857bbb013af))
* **push:** reconcile out-of-order device token registrations ([7d4e6cb](https://github.com/SunDoge/edgewarden/commit/7d4e6cb1accd8aac8340938343f9fe8a96cdfe96))
* **push:** refresh Relay tokens after rotation or rejection ([78e9c15](https://github.com/SunDoge/edgewarden/commit/78e9c15366ebe49715d76ecf5ff01eca78327fcb))
* **push:** update registered devices on organization changes ([91e8b2d](https://github.com/SunDoge/edgewarden/commit/91e8b2ddcb7c398baab06d3b4cba0f74acdeddad))
* **send:** align expiration and deletion date rules ([bfc7cc8](https://github.com/SunDoge/edgewarden/commit/bfc7cc81480bb3749307e8d6e65c2e050fc24da2))
* **send:** allow editing and clearing access limits ([08bf689](https://github.com/SunDoge/edgewarden/commit/08bf689a6817fff3b665a5eb1d9eef0b4faa268c))
* **send:** prevent revoked credentials from becoming valid again ([c3f29a2](https://github.com/SunDoge/edgewarden/commit/c3f29a28a74a1f4d33b58ceec65a392aa1b6e0fc))
* **send:** recheck file download authorization after opening storage ([03bb78c](https://github.com/SunDoge/edgewarden/commit/03bb78c3490e4f0de2e3e227976d1b435b4fcce7))
* **send:** require an active session when creating sends ([9e8fac0](https://github.com/SunDoge/edgewarden/commit/9e8fac09a6ddacbb5f7a6ecd6ef527c649fd93f4))
* **send:** verify active sessions before editing or deleting ([382a0f8](https://github.com/SunDoge/edgewarden/commit/382a0f852e67db823c1847e99344df9cc153e356))
* **sync:** advance vault revisions when Sends reach their deletion date ([c553f60](https://github.com/SunDoge/edgewarden/commit/c553f60e4db6f2f96e0d33b1b49bad6c0d6a8bc5))
* **sync:** advance vault revisions when trash expires ([33b931c](https://github.com/SunDoge/edgewarden/commit/33b931c34afe8bc361b8c85a9fce4e0d2224566e))
* **sync:** keep global domains out of editable custom rules ([5763627](https://github.com/SunDoge/edgewarden/commit/5763627d70cb46de09b5fa4bc26d05b27e1dac70))
* **sync:** preserve changes within the same account revision second ([f580a5e](https://github.com/SunDoge/edgewarden/commit/f580a5e9fd1f2edb2d3c14fbf325ea1950678134))
* **sync:** preserve concurrent domain settings updates ([1f22474](https://github.com/SunDoge/edgewarden/commit/1f224741a25fb75150e928e316b40a7cb57a7c4e))
* **sync:** preserve disabled domain rules on official client saves ([1c8433c](https://github.com/SunDoge/edgewarden/commit/1c8433c1a3291b3848378721b8bd47e978f73f90))
* **test:** resolve native date schema in protocol checks ([ee9dd01](https://github.com/SunDoge/edgewarden/commit/ee9dd01adb8dc0186d97bf6942be71fe47b5280e))
* **vault:** align archive transitions with Bitwarden ([52368a8](https://github.com/SunDoge/edgewarden/commit/52368a895b8a9e01ba021b0d4ab7fb3a3ffdeed1))
* **vault:** align bulk folder moves with Bitwarden ([84ec378](https://github.com/SunDoge/edgewarden/commit/84ec378709332de5c3c7ecce7521d6c84270ddd5))
* **vault:** clear personal folders when purging the vault ([4288455](https://github.com/SunDoge/edgewarden/commit/42884550714f943383f6f785f3b959e5155db3aa))
* **vault:** make item restore retries safe and check device sessions ([bd8964b](https://github.com/SunDoge/edgewarden/commit/bd8964b0090a16d06ab67bebb409ed49c1442e8d))
* **vault:** persist archive dates on native cipher writes ([f7632cd](https://github.com/SunDoge/edgewarden/commit/f7632cd534feb2d62948d4874c61176056ec5fb7))
* **vault:** preserve attachments when sharing older items ([93060dd](https://github.com/SunDoge/edgewarden/commit/93060dd8c50213ce2528e16f88ac08d56c9e3e93))
* **vault:** prevent stale edits after attachment changes ([4e6fe49](https://github.com/SunDoge/edgewarden/commit/4e6fe491760279b2a21c07d17f84202ec70a6417))
* **vault:** recheck device sessions on attachment deletion ([4da7377](https://github.com/SunDoge/edgewarden/commit/4da7377f396fedec5f745cc6b87f50b31163ecb9))
* **vault:** recheck partial item access before committing ([cc5ec3a](https://github.com/SunDoge/edgewarden/commit/cc5ec3a221435cda6c61233149a7024f4f5eb1ea))
* **vault:** recheck session before committing personal imports ([84c5d29](https://github.com/SunDoge/edgewarden/commit/84c5d29eaeac020fb5b5c2f55b8b8f7f5a6a7879))
* **vault:** reject revoked device sessions during item writes ([28ed109](https://github.com/SunDoge/edgewarden/commit/28ed1093cf4af8f0ae2876cf538153cb0d6d96b7))
* **vault:** require active sessions for folder and view writes ([64c635c](https://github.com/SunDoge/edgewarden/commit/64c635cc919b02fb28725dab7cccdbb7b708a4ee))
* **vault:** return writable items when bulk restore is retried ([4bc8e58](https://github.com/SunDoge/edgewarden/commit/4bc8e58ac7e3622bf8cecc2f4d0a598ba7f6942a))
* **vault:** share large item batches atomically on D1 ([2b97c09](https://github.com/SunDoge/edgewarden/commit/2b97c09694cdc6677e2ab9bb8d2976b1b88c9d61))
* **web:** open vault items with legacy attachments ([1091735](https://github.com/SunDoge/edgewarden/commit/1091735d2bb47f3e13759f0d811c615a8141ecf6))
* **web:** preserve folder identity during vault imports ([85ff386](https://github.com/SunDoge/edgewarden/commit/85ff3863c59a4eedbc2b9ae90251efc7bc82c85b))
* **web:** preserve offline unlock and reject stale vault edits ([9059af9](https://github.com/SunDoge/edgewarden/commit/9059af92b3f997f8f9543a7540157d641c194c9b))
* **web:** preserve saved Send dates when editing ([b25ca28](https://github.com/SunDoge/edgewarden/commit/b25ca288464673ab287ddaf992ef3382c656ab0c))

## [0.10.1](https://github.com/SunDoge/edgewarden/compare/v0.10.0...v0.10.1) (2026-12-02)


### Bug Fixes

* **ci:** stabilize API tests and update dependency and domain checks ([9cd910a](https://github.com/SunDoge/edgewarden/commit/9cd910a08d0bf75bdaad5350807e5335a64df7ba))
* **ci:** stabilize API tests and update dependency and domain checks ([f815f92](https://github.com/SunDoge/edgewarden/commit/f815f92ebe5a99d4744a475e22c4928f0f83f84b))

## [0.10.0](https://github.com/SunDoge/edgewarden/compare/v0.9.0...v0.10.0) (2026-11-30)


### Features

* **vault:** add incremental sync, attachment ZIPs, and official Send links ([1d4426e](https://github.com/SunDoge/edgewarden/commit/1d4426ed3972a8a5306c2bb494086574c99f102c))
* **vault:** add incremental sync, attachment ZIPs, and official Send… ([c4dccbe](https://github.com/SunDoge/edgewarden/commit/c4dccbe6fbc0b537f6e91715ddc557a7eb0c865d))

## [0.9.0](https://github.com/SunDoge/edgewarden/compare/v0.8.0...v0.9.0) (2026-11-28)


### Features

* manage push relay settings in admin ([6c1faf6](https://github.com/SunDoge/edgewarden/commit/6c1faf6f3248be154f4f2ddedf3206297549bb19))
* manage push relay settings in admin ([86ea10c](https://github.com/SunDoge/edgewarden/commit/86ea10c53abe0d18c3b760efa16e6b347d47a0aa))


### Bug Fixes

* **auth:** make refresh sessions resilient ([7a943c2](https://github.com/SunDoge/edgewarden/commit/7a943c22b29566bb3b9701db5254d57363f48308))
* **auth:** make refresh sessions resilient ([8adab47](https://github.com/SunDoge/edgewarden/commit/8adab471e2e0a7e75eb9a0febd19ec39aa8bfc56))
* **compat:** align vault APIs with official server ([7baebf0](https://github.com/SunDoge/edgewarden/commit/7baebf09d3fa96fe43a7efb6cfd48752e3623811))
* **compat:** align vault APIs with official server ([7c2f2b3](https://github.com/SunDoge/edgewarden/commit/7c2f2b37cff5f2cf47cfabbc4f92ae769068942b))
* **web:** align Vitest with jest-dom 8 ([f174de0](https://github.com/SunDoge/edgewarden/commit/f174de076237f86b570b42a14342e620fb67f814))

## [0.8.0](https://github.com/SunDoge/edgewarden/compare/v0.7.1...v0.8.0) (2026-11-18)


### Features

* add emergency access and managed email ([a0fa3b6](https://github.com/SunDoge/edgewarden/commit/a0fa3b64e6a0aaca6de05f491edc002768babfef))
* add emergency access and managed email ([9a07609](https://github.com/SunDoge/edgewarden/commit/9a076090f6d7c75fd743a8e5bc97ce399667dc8c))


### Bug Fixes

* **ci:** remove duplicate translation keys ([0288480](https://github.com/SunDoge/edgewarden/commit/0288480ef346a0287b30f84299b3c20f04742368))
* **security:** document temporary picomatch audit exception ([dafb605](https://github.com/SunDoge/edgewarden/commit/dafb605390c6f3548d2cbd4a486f2bd715a7e891))
* **security:** document temporary picomatch audit exception ([3ecea8b](https://github.com/SunDoge/edgewarden/commit/3ecea8bf5d3617c76facef2d2bb989e67530089a))

## [0.7.1](https://github.com/SunDoge/edgewarden/compare/v0.7.0...v0.7.1) (2026-11-16)


### Performance Improvements

* batch vault sync queries and trim public assets ([b35e17e](https://github.com/SunDoge/edgewarden/commit/b35e17ec8a991fbbde4fe51c17c02a7f8cf5fc18))

## [0.7.0](https://github.com/SunDoge/edgewarden/compare/v0.6.4...v0.7.0) (2026-11-11)


### Features

* **api:** add structured sync telemetry ([801b049](https://github.com/SunDoge/edgewarden/commit/801b04924ab79fe9aea020ca289e97f7a8a5e78a))
* **api:** add structured sync telemetry ([85e2160](https://github.com/SunDoge/edgewarden/commit/85e2160a9652aa8b02be5e6081b8bde2c17bd7a3))


### Bug Fixes

* **deps:** align jsdom parser versions ([2a45046](https://github.com/SunDoge/edgewarden/commit/2a450466344abf3fc68293fcd40d039b11fd8b32))
* **vault:** preserve passkey timestamp precision ([59bd8eb](https://github.com/SunDoge/edgewarden/commit/59bd8eb13899427c1ad91b4341dd8a2e4621a273))
* **vault:** preserve passkey timestamp precision ([a170880](https://github.com/SunDoge/edgewarden/commit/a170880d98e6129bf4e75d99bce87a6ca7783a4a))
* **web:** keep crypto helpers Node-compatible ([5c84d7f](https://github.com/SunDoge/edgewarden/commit/5c84d7f0be8808abc46e83e7e5082b7a6154a519))

## [0.6.4](https://github.com/SunDoge/edgewarden/compare/v0.6.3...v0.6.4) (2026-11-07)


### Bug Fixes

* **accounts:** release deleted user emails and make deletion idempotent ([aca8bf8](https://github.com/SunDoge/edgewarden/commit/aca8bf8382148353041638713ce3d2e54b4cd8d9))
* **accounts:** release deleted user emails and make deletion idempotent ([a7bf1a8](https://github.com/SunDoge/edgewarden/commit/a7bf1a884e19e6946671c25c461607c4269144ae))

## [0.6.3](https://github.com/SunDoge/edgewarden/compare/v0.6.2...v0.6.3) (2026-11-02)


### Performance Improvements

* **web:** prerender public forms and prioritize route loading ([12742cc](https://github.com/SunDoge/edgewarden/commit/12742cc3c0c541cd89f26c2d69b62ffc2bfca294))

## [0.6.2](https://github.com/SunDoge/edgewarden/compare/v0.6.1...v0.6.2) (2026-11-02)


### Bug Fixes

* deliver device approval notifications ([9005c0f](https://github.com/SunDoge/edgewarden/commit/9005c0f3e7692872947163c40d144f3bac1c730a))
* deliver device approval notifications ([7626ca0](https://github.com/SunDoge/edgewarden/commit/7626ca02af8f712cc044ba34d7b1431281e4a3a0))

## [0.6.1](https://github.com/SunDoge/edgewarden/compare/v0.6.0...v0.6.1) (2026-10-26)


### Performance Improvements

* **api:** reduce D1 round trips on public routes ([dddf857](https://github.com/SunDoge/edgewarden/commit/dddf857d31d64e37ad5f6e00e0041f49732ab36c))
* **api:** reduce D1 round trips on public routes ([2860d2a](https://github.com/SunDoge/edgewarden/commit/2860d2aa0401a42427a2b3b75302adf8b3909ddb))

## [0.6.0](https://github.com/SunDoge/edgewarden/compare/v0.5.0...v0.6.0) (2026-10-24)


### Features

* expose scheduled maintenance through private RPC ([70bd1fe](https://github.com/SunDoge/edgewarden/commit/70bd1fef777e13a9a057986c515542f33d41a722))
* expose scheduled maintenance through private RPC ([aafc41d](https://github.com/SunDoge/edgewarden/commit/aafc41d0cb2039bb45fdb5a6a70d88018c43b751))


### Bug Fixes

* **compat:** emit unique SDK response fields ([85f85fe](https://github.com/SunDoge/edgewarden/commit/85f85fe3ef73b79b80fdee0e51c3af5e511ad8a1))
* **compat:** emit unique SDK response fields and verify Plico login locally ([359f715](https://github.com/SunDoge/edgewarden/commit/359f71542b74967eb1104303e9111db402491f06))
* **deps:** patch zod and undici advisories ([376eb8d](https://github.com/SunDoge/edgewarden/commit/376eb8df40c974c3789554d47d9dd47fd0ac1c5e))

## [0.5.0](https://github.com/SunDoge/edgewarden/compare/v0.4.0...v0.5.0) (2026-10-19)


### Features

* complete web vault localization and English demo samples ([128b134](https://github.com/SunDoge/edgewarden/commit/128b134f904737655582fc290ebcf7e3bb4baf36))
* complete web vault localization and English demo samples ([0aa0a76](https://github.com/SunDoge/edgewarden/commit/0aa0a76a20da3ffa42882c3e5a7f56efe07bf0cd))


### Bug Fixes

* **auth:** avoid duplicate decryption options field ([394450b](https://github.com/SunDoge/edgewarden/commit/394450b8a720ca2725de7d020cf23ad493dbbaa0))
* **auth:** avoid duplicate decryption options field ([fda1ba6](https://github.com/SunDoge/edgewarden/commit/fda1ba64a7676ef1f5c754ba0d5faaa94acffd09))
* route web collection edits to the collections endpoint ([6d6c293](https://github.com/SunDoge/edgewarden/commit/6d6c293739cfff278b038df53fa33e69a2ca181b))

## [0.4.0](https://github.com/SunDoge/edgewarden/compare/v0.3.1...v0.4.0) (2026-10-16)


### Features

* **web:** add configurable demo landing page ([a8bedab](https://github.com/SunDoge/edgewarden/commit/a8bedab50cbb0914a3b1f0e5ea6b0626c03e928e))


### Bug Fixes

* enforce organization permissions and preserve shared attachments ([68fc6af](https://github.com/SunDoge/edgewarden/commit/68fc6af6c587beb85f8d6644a27d1a8f594fa0fc))
* enforce organization permissions and preserve shared attachments ([6774e3e](https://github.com/SunDoge/edgewarden/commit/6774e3ee4ad4077078282fbb4af2b62c2d6733e1))

## [0.3.1](https://github.com/SunDoge/edgewarden/compare/v0.3.0...v0.3.1) (2026-10-12)


### Bug Fixes

* **api:** accept native personal cipher creation envelopes ([c3c1b06](https://github.com/SunDoge/edgewarden/commit/c3c1b06bfe4cc3ac2da0300a820d520c8c03dba0))
* **api:** accept native personal cipher creation envelopes ([319e0ce](https://github.com/SunDoge/edgewarden/commit/319e0ceb18df39ee6bb9ac8dd8c3ed5d0e78050b))

## [0.3.0](https://github.com/SunDoge/edgewarden/compare/v0.2.0...v0.3.0) (2026-10-12)


### Features

* add read-only demo and English-Chinese localization ([f6b2d47](https://github.com/SunDoge/edgewarden/commit/f6b2d473ab4cc1b71b18c758d36a66a70512bcf4))
* add read-only demo and English-Chinese localization ([f81e97a](https://github.com/SunDoge/edgewarden/commit/f81e97a8a29358016cf66561e77df61fb6541581))


### Bug Fixes

* **web:** prefill demo password when unlocking vault ([0467ded](https://github.com/SunDoge/edgewarden/commit/0467ded50c11cae036608b0f3f1d58e472f76b6a))

## [0.2.0](https://github.com/SunDoge/edgewarden/compare/v0.1.0...v0.2.0) (2026-10-09)


### Features

* **account:** add verified account deletion ([97a0451](https://github.com/SunDoge/edgewarden/commit/97a0451485809d29d486cc5078461b16db87e96d))
* **admin:** manage registration policy in D1 ([384ecb2](https://github.com/SunDoge/edgewarden/commit/384ecb2c9b0b2353a851565fbca5cdeed1ebc9c7))
* **api:** expand Bitwarden vault compatibility ([361e32d](https://github.com/SunDoge/edgewarden/commit/361e32d97b7ea6bbb93de122d32ce248a205cdb8))
* **api:** support user key id backfill ([216a642](https://github.com/SunDoge/edgewarden/commit/216a642d2d3fbb6dde437fc670f30f2de3f7c07b))
* **api:** support user key id backfill ([3228bfc](https://github.com/SunDoge/edgewarden/commit/3228bfc759a7bc89c0ff9f0b876da96112edb2cc))
* **auth:** add controlled account registration ([8317a14](https://github.com/SunDoge/edgewarden/commit/8317a14a305dcd2adee9724f16b72e8e5a3ed0a0))
* **auth:** add secure device session management ([5be01de](https://github.com/SunDoge/edgewarden/commit/5be01dee8fbff082bab4fa1503657f534d7fc118))
* **auth:** bind invites to email addresses ([a9b9e46](https://github.com/SunDoge/edgewarden/commit/a9b9e466a4db838bcdf48ac90f2c89ae2805cbec))
* **auth:** complete supported device trust flows ([81be4e8](https://github.com/SunDoge/edgewarden/commit/81be4e8fb7055c5c739690c2dcc3895cc3bdaaed))
* **auth:** protect password login with Turnstile ([07f24b3](https://github.com/SunDoge/edgewarden/commit/07f24b3a3a7254df65413484809da857354bf8c6))
* **auth:** protect registration with Turnstile ([218181b](https://github.com/SunDoge/edgewarden/commit/218181b66aced68034b1ab7990adfc08b8699567))
* **backup:** add native R2 destinations ([51380ef](https://github.com/SunDoge/edgewarden/commit/51380eff49c17a2764fc7574f5e25ab2429cf9a3))
* **backup:** verify backup blob checksums ([3e69157](https://github.com/SunDoge/edgewarden/commit/3e6915709bcea01ee365f6ebdb3372060539b541))
* **compat:** add mobile push relay ([e87ffdf](https://github.com/SunDoge/edgewarden/commit/e87ffdf3854ff45c0e48eaa33c6c1fdd37a0347b))
* **compat:** add SignalR vault notifications ([13ab2c2](https://github.com/SunDoge/edgewarden/commit/13ab2c2bc91670e7290078676e60bf6b9f37ef85))
* **deploy:** add KV-only deployment path ([0e96b0b](https://github.com/SunDoge/edgewarden/commit/0e96b0b21d29821bbb8ef9f7534507d95e9138d5))
* **deploy:** automate Cloudflare provisioning ([c79c72e](https://github.com/SunDoge/edgewarden/commit/c79c72e62718bdcc4656ff60dd2a6cb03c3178e6))
* **dev:** support safe automatic login ([1fa43dd](https://github.com/SunDoge/edgewarden/commit/1fa43dd49b61d5a1e4d181a07fadf6451e0e2a88))
* **import:** import password-protected Bitwarden JSON ([5ae3018](https://github.com/SunDoge/edgewarden/commit/5ae301878c953c377ea612e1b0576d514330f208))
* initialize Edgewarden ([231e259](https://github.com/SunDoge/edgewarden/commit/231e259c3c13bc09886352451a0dcd0da4ff4adf))
* **platform:** enable free Cloudflare safeguards ([e5fe6ba](https://github.com/SunDoge/edgewarden/commit/e5fe6ba82f91b86dde91b0df56bf524eaad90fc3))
* prefill invitation emails and enable smart placement ([2a3e476](https://github.com/SunDoge/edgewarden/commit/2a3e4766e06a91dd968bcb9c6bf88011e31fd4cb))
* **realtime:** add Durable Object vault notifications ([9a232d5](https://github.com/SunDoge/edgewarden/commit/9a232d577f3f8f11d0ab623f76e5a277d355a6de))
* **security:** harden authentication requests ([96108e7](https://github.com/SunDoge/edgewarden/commit/96108e79cd8cbfecd23b34a19a80baf07f5b5a48))
* **security:** separate data encryption secret ([8d87071](https://github.com/SunDoge/edgewarden/commit/8d870712ee81ddb29e6028fbd921c3d9b6780e90))
* **storage:** complete R2 attachment backups ([f606806](https://github.com/SunDoge/edgewarden/commit/f606806dfae16342c0208b8dd8562675c18558b2))
* **storage:** support KV and R2 attachment storage ([28c42fa](https://github.com/SunDoge/edgewarden/commit/28c42fa9ccb6250b29553b8af16739341c19b569))
* **totp:** import authenticator QR codes ([f88220e](https://github.com/SunDoge/edgewarden/commit/f88220e244eb6b928f1e9cc3376d92c61996a483))
* **tunnel:** add optimized VLESS WSS worker ([457e252](https://github.com/SunDoge/edgewarden/commit/457e252fd5b7d4663e397aa82a8882436a24d4de))
* **vault:** add dedicated folder column ([b936d09](https://github.com/SunDoge/edgewarden/commit/b936d093d0616902801da1415477284228ef8eff))
* **vault:** add secure bulk folder deletion ([e11907e](https://github.com/SunDoge/edgewarden/commit/e11907e6486645693886ba86df48917f393af0d6))
* **vault:** support organization item sharing ([adbe50c](https://github.com/SunDoge/edgewarden/commit/adbe50c4cc4f0764368dc83ba539fa4b4722291c))
* **web:** add focused interface transitions ([35dafad](https://github.com/SunDoge/edgewarden/commit/35dafadb3d89780a2b17c0ae5445fad300b69dd0))
* **web:** add fuzzy admin user search ([e086589](https://github.com/SunDoge/edgewarden/commit/e086589031884157cdef0b7f229b80f4ce4ab045))
* **web:** add persistent theme toggle ([b27c803](https://github.com/SunDoge/edgewarden/commit/b27c8038fef7fed814afc383bbfdfb4e8a0dd92d))
* **web:** detect duplicate vault imports ([2d59ea2](https://github.com/SunDoge/edgewarden/commit/2d59ea27731f25bd27a398065c94c56165c6cea6))
* **web:** group admin sidebar links ([20b0e36](https://github.com/SunDoge/edgewarden/commit/20b0e367a13770a1327eae7307293398064fcb04))
* **web:** prepare Paraglide localization ([b3d72ae](https://github.com/SunDoge/edgewarden/commit/b3d72aea149a2c6e034cf2abb66c1c106108522c))
* **web:** show deployed version information ([ab12c82](https://github.com/SunDoge/edgewarden/commit/ab12c8225a7da132c9be00fad1465d2f7a91e34e))
* **web:** sync vault changes over WebSocket ([64bcc61](https://github.com/SunDoge/edgewarden/commit/64bcc61ea6e14749b75a87c7ce6476f5a20a2206))


### Bug Fixes

* **account:** fence account security mutations ([20d210e](https://github.com/SunDoge/edgewarden/commit/20d210e576a4f2d7b09bd8980f8c5d1c21f0a66d))
* **account:** fence deletion side effects ([6b8b9bc](https://github.com/SunDoge/edgewarden/commit/6b8b9bc099c8a11f57f47c8347f7c73c6e2ff8f3))
* **admin:** revoke banned user sessions immediately ([bf4799c](https://github.com/SunDoge/edgewarden/commit/bf4799c350c46e2d9521377150de849b5a20b7e3))
* **api:** accept native cipher share payloads ([0c46dcf](https://github.com/SunDoge/edgewarden/commit/0c46dcf0ce8c5b7f84fb9594a1d24b9eb2d516b9))
* **api:** align auth requests and devices with Bitwarden ([793b7e8](https://github.com/SunDoge/edgewarden/commit/793b7e85021731b2cd5bf46fc36a845f12d6509f))
* **api:** align cipher routes with Vaultwarden semantics ([0b398a2](https://github.com/SunDoge/edgewarden/commit/0b398a272b0bfac11d051585274f08148e8e80e4))
* **api:** align native client response contracts ([9dd4f1f](https://github.com/SunDoge/edgewarden/commit/9dd4f1ff7c77a422d0fd02871cce5175497c6d3f))
* **api:** expose cipher permissions to clients ([89a1154](https://github.com/SunDoge/edgewarden/commit/89a1154266042aa4c64f4e43a5b1ead034d5d4dc))
* **api:** harden native client contracts ([63488ff](https://github.com/SunDoge/edgewarden/commit/63488ff23db1717ced3a7242559c419ab5fda144))
* **api:** isolate attachment restore objects ([954da63](https://github.com/SunDoge/edgewarden/commit/954da63e2d2fa3eb49397fbf4610c558a83c607d))
* **api:** make cipher updates atomic ([8bb43ed](https://github.com/SunDoge/edgewarden/commit/8bb43eddb85e1363ccaa014283720c3272938a15))
* **api:** match organization sync contract ([f27dcba](https://github.com/SunDoge/edgewarden/commit/f27dcba675860ca27be21dd062b8855970bd8ae5))
* **api:** prefer supported native two-factor methods ([1683c45](https://github.com/SunDoge/edgewarden/commit/1683c45d23fcc9a745c772cd0e687bdb479a6c61))
* **api:** preserve organization collections when editing ciphers ([92e2568](https://github.com/SunDoge/edgewarden/commit/92e2568007da0f883812470ac6993dcfeca5af1a))
* **api:** preserve sync cipher response contract ([7f65214](https://github.com/SunDoge/edgewarden/commit/7f652141a5c5b8c0084c3cdf71d25a5306444336))
* **api:** provide organization permission objects ([8e34b66](https://github.com/SunDoge/edgewarden/commit/8e34b6671193167e0db170f31ad0f2db02495e00))
* **api:** publish attachments after upload ([429f4bf](https://github.com/SunDoge/edgewarden/commit/429f4bfe643c24fb1a9913f33e3558ba885438a6))
* **api:** restore mobile vault synchronization ([eb05641](https://github.com/SunDoge/edgewarden/commit/eb05641b6d6bbf0144856650a0579db992c6098a))
* **api:** return authorized collections to clients ([3aa916e](https://github.com/SunDoge/edgewarden/commit/3aa916e4e63fde46449af8feb199f6e141b7dd00))
* **api:** scale vault sync relation queries ([f81fc2b](https://github.com/SunDoge/edgewarden/commit/f81fc2bbe89364a749c951eb06b7340338203397))
* **api:** serialize D1 sync queries ([cdbe539](https://github.com/SunDoge/edgewarden/commit/cdbe5398a1ce53887ba11f0944cc73fbc5624dc2))
* **audit:** bound untrusted metadata ([546d016](https://github.com/SunDoge/edgewarden/commit/546d016a6bd815453a8784382cf6353fe53357b5))
* **audit:** commit configuration changes atomically ([03d20d4](https://github.com/SunDoge/edgewarden/commit/03d20d4ed796ec1ce9792ad92fba09486d6afbc6))
* **audit:** commit deletion tombstones atomically ([275d764](https://github.com/SunDoge/edgewarden/commit/275d764bade6ae4aba69f3f081c22d0d5a6cce7b))
* **audit:** commit security changes atomically ([63ca358](https://github.com/SunDoge/edgewarden/commit/63ca358b5a0b6657ca2a9d5d30654062e9916920))
* **audit:** make audit tombstones immutable ([5165671](https://github.com/SunDoge/edgewarden/commit/51656711db31330e5c0bd3d16f3c5a604d7d32b4))
* **audit:** preserve all deletion evidence ([46d5f7a](https://github.com/SunDoge/edgewarden/commit/46d5f7ad23c34ea196759f37b787d31242ca00c9))
* **audit:** record permanent data purges atomically ([015e11d](https://github.com/SunDoge/edgewarden/commit/015e11dc7739be3876e69118d464a40ea3838b19))
* **audit:** retain logs permanently by default ([eed1373](https://github.com/SunDoge/edgewarden/commit/eed1373320051e030631e930657855012fd1c155))
* **auth:** adapt transport types for SimpleWebAuthn 14 ([36fa53e](https://github.com/SunDoge/edgewarden/commit/36fa53eade890ad99880567877fa4ffe62b31a17))
* **auth:** align native TOTP challenge response ([c5224bd](https://github.com/SunDoge/edgewarden/commit/c5224bd3a038d225c92540a634fa05f25f97f227))
* **auth:** claim passkey assertions atomically ([0a7d532](https://github.com/SunDoge/edgewarden/commit/0a7d532380605bb65e22c01ec725816ac3a82b2a))
* **auth:** clear failures after session commit ([376acb8](https://github.com/SunDoge/edgewarden/commit/376acb8fc3f3eb366f7edc588b3fdd2a5d9e1446))
* **auth:** consume auth requests atomically ([7c5f007](https://github.com/SunDoge/edgewarden/commit/7c5f00791758672fe55e97beff4d6b168108149e))
* **auth:** consume recovery codes atomically ([cc7e624](https://github.com/SunDoge/edgewarden/commit/cc7e624211ae43ec622814a64cf4b401e9e14dfc))
* **auth:** consume refresh tokens atomically ([0f9aa9e](https://github.com/SunDoge/edgewarden/commit/0f9aa9eaf047349db3b7351c557a2cb8f227796b))
* **auth:** consume WebAuthn challenges atomically ([a8400c4](https://github.com/SunDoge/edgewarden/commit/a8400c4cfd701fa79fc8f4ca5195ee69e29d56eb))
* **auth:** count login failures atomically ([bb36d99](https://github.com/SunDoge/edgewarden/commit/bb36d998d67ad77644039a58192d728156459109))
* **auth:** fence account credential updates ([b2022ef](https://github.com/SunDoge/edgewarden/commit/b2022ef56f9f6c338e75e5feae2b761fe86f2aa9))
* **auth:** fence all-device revocation ([1b052fe](https://github.com/SunDoge/edgewarden/commit/1b052fe44f28a7b0d6f4d0b86ff052b09671c944))
* **auth:** fence authenticator enrollment ([f28f578](https://github.com/SunDoge/edgewarden/commit/f28f5787b3d03fd4955eefc81ae7f107398be34e))
* **auth:** fence device mutations ([3263847](https://github.com/SunDoge/edgewarden/commit/32638477debe18b86adc7dc0c52f9772860a9155))
* **auth:** fence invite registration ([0a947fb](https://github.com/SunDoge/edgewarden/commit/0a947fbf12459bf07b5a633e09a26209a34a1b25))
* **auth:** fence login passkey enrollment ([1a99b36](https://github.com/SunDoge/edgewarden/commit/1a99b363513548eb13b516fb9fb8d349dae9f7dc))
* **auth:** fence passkey enrollment ([b2b1e10](https://github.com/SunDoge/edgewarden/commit/b2b1e10519d257e628def6defb01e24ded94ba38))
* **auth:** fence passkey key updates ([fd1781b](https://github.com/SunDoge/edgewarden/commit/fd1781b25268af1ec6d71265a994304f3f9f93d4))
* **auth:** fence passkey revisions ([2ef9fa9](https://github.com/SunDoge/edgewarden/commit/2ef9fa993bc939d49fe92965573f6752a9c61723))
* **auth:** fence WebAuthn signature counters ([ee345c0](https://github.com/SunDoge/edgewarden/commit/ee345c0c2cf169a93b0a870fc0d452a9381c3d01))
* **auth:** fence YubiKey enrollment ([aefcf08](https://github.com/SunDoge/edgewarden/commit/aefcf08a929495b029b84b0ce73032b017090c2a))
* **auth:** isolate API access token purpose ([bac3066](https://github.com/SunDoge/edgewarden/commit/bac3066b40d6b14e8bd8f0217203d8a9b882029e))
* **auth:** isolate endpoint rate limits ([db90b2b](https://github.com/SunDoge/edgewarden/commit/db90b2bc908e785100a3ea10d294fe3e344c0dc2))
* **auth:** make auth request decisions final ([478b54f](https://github.com/SunDoge/edgewarden/commit/478b54ff0931e282bc55447116ddd7d03f28179a))
* **auth:** make JWT revocation isolate-safe ([11538cf](https://github.com/SunDoge/edgewarden/commit/11538cf8ec22a64308653f01cf5562b495b5783c))
* **auth:** register login devices atomically ([1192c2d](https://github.com/SunDoge/edgewarden/commit/1192c2dcb4350862925b874b5737652966d1814c))
* **auth:** repair device approval and disable all 2fa ([78dab0f](https://github.com/SunDoge/edgewarden/commit/78dab0fb3a9e37345cab20eadb5548387ba27b16))
* **auth:** require saving two-factor recovery code ([3773a34](https://github.com/SunDoge/edgewarden/commit/3773a34360a80be8ff47a563129a5816a0f466f5))
* **auth:** revalidate refresh rotations ([63e4ac8](https://github.com/SunDoge/edgewarden/commit/63e4ac81dbcfb895613d6b08267198912a4ff4a3))
* **auth:** revalidate session issuance ([a99c031](https://github.com/SunDoge/edgewarden/commit/a99c031f72eeaccd8bbee8ec2c1fe988325957d5))
* **auth:** revoke all device credentials ([e38f01b](https://github.com/SunDoge/edgewarden/commit/e38f01b0a0b71c066a16717de6c124218f2793dc))
* **auth:** revoke sessions on login passkey removal ([ee20e13](https://github.com/SunDoge/edgewarden/commit/ee20e13d57a63a7731ed3aaa539633135ba8664a))
* **auth:** revoke sessions on passkey removal ([68450f2](https://github.com/SunDoge/edgewarden/commit/68450f2af8c32601feb6dccf46ded74310fd0f5b))
* **auth:** stabilize concurrent login sessions ([4c700ba](https://github.com/SunDoge/edgewarden/commit/4c700ba103d192b8212d7dca9d145fc915760076))
* **backup:** abort restore on remote blob failure ([b6b58ff](https://github.com/SunDoge/edgewarden/commit/b6b58ff5688829f72d8b9157455d8b765cfcf27e))
* **backup:** align schedules with hourly cron ([ab14be1](https://github.com/SunDoge/edgewarden/commit/ab14be1cae35cf4dca712fc0465e440fdc784430))
* **backup:** bound remote storage requests ([61d4a8c](https://github.com/SunDoge/edgewarden/commit/61d4a8c1c32c13e451a3a329cbbb0ffe203ca9df))
* **backup:** commit restore audit atomically ([8f4e567](https://github.com/SunDoge/edgewarden/commit/8f4e5673c8378011e3d32a5f923a2cbe9307e8d8))
* **backup:** invalidate transient auth state on restore ([f8efa08](https://github.com/SunDoge/edgewarden/commit/f8efa080f4fc3e02574a31d66b98b98978e90d00))
* **backup:** make restored blob cleanup retryable ([2e51825](https://github.com/SunDoge/edgewarden/commit/2e518255506fea4237fbd312d7229cf5dcc2f2b4))
* **backup:** preserve audit history safely ([4579e16](https://github.com/SunDoge/edgewarden/commit/4579e16b3af1154a32212141073b56043d740b68))
* **backup:** preserve audit tombstones on restore ([6275843](https://github.com/SunDoge/edgewarden/commit/6275843f866fd0aac4037857c6cf987396d9a08a))
* **backup:** preserve file sends across restore ([1f3c06c](https://github.com/SunDoge/edgewarden/commit/1f3c06c56be2f0db723a8b37124683334e87469c))
* **backup:** preserve organization vault data ([5b61c3c](https://github.com/SunDoge/edgewarden/commit/5b61c3c3b6ac58dbd9ebb23aa87ad97708913279))
* **backup:** preserve restored blobs after commit ([c7ed52d](https://github.com/SunDoge/edgewarden/commit/c7ed52d5676ec90d3b2117ac380bfa913ee3472d))
* **backup:** read database state atomically ([fbe6058](https://github.com/SunDoge/edgewarden/commit/fbe6058daf999f2c9b2bd1e21fc6c0e22bf065b9))
* **backup:** reject inconsistent backup blob metadata ([35bf3ef](https://github.com/SunDoge/edgewarden/commit/35bf3ef92147f4e507ff78320baa910f1ed8ad2a))
* **backup:** reject truncated database payloads ([025847d](https://github.com/SunDoge/edgewarden/commit/025847dc92e2973e2f24f395177874c67dd9ac3c))
* **backup:** retain restore lease through cutover ([c3d7b8b](https://github.com/SunDoge/edgewarden/commit/c3d7b8b08c13d8cdf9c0e11d8cbcac52397a7c1b))
* **backup:** serialize data maintenance operations ([a5692f8](https://github.com/SunDoge/edgewarden/commit/a5692f824debfabaaaebbdfd08c6ff8dc37c81ff))
* **backup:** serialize settings updates ([e48fead](https://github.com/SunDoge/edgewarden/commit/e48feadf421183fbebc920091e5147996742a1d1))
* **backup:** stop work after lease loss ([08e2a57](https://github.com/SunDoge/edgewarden/commit/08e2a576588ffed040b9ad48a6ad6dece6a191c5))
* **backup:** validate uploaded archives semantically ([b9ef94a](https://github.com/SunDoge/edgewarden/commit/b9ef94ae6d49a9027f10f5c73824793fcdcff4c7))
* **ci:** document trusted connector script evaluation ([a0d179c](https://github.com/SunDoge/edgewarden/commit/a0d179ca341c543c9542d59324c26d7edcb734a1))
* **ci:** generate i18n modules before checks ([02c1ba6](https://github.com/SunDoge/edgewarden/commit/02c1ba63624b0d6886247f1ca769da3e02b3ef2a))
* **ciphers:** fence lifecycle mutations ([75d3a1c](https://github.com/SunDoge/edgewarden/commit/75d3a1cd4fa952cd5aeba1eb4910da7888107dfb))
* **ciphers:** fence permanent deletion ([5e779c1](https://github.com/SunDoge/edgewarden/commit/5e779c13135e37a62face486716fb76a83234754))
* **cli:** support Bitwarden CLI prelogin ([7565bd6](https://github.com/SunDoge/edgewarden/commit/7565bd6738e44eac1c9aa796738791241b679a60))
* **compat:** advertise current Bitwarden protocol ([695b4d5](https://github.com/SunDoge/edgewarden/commit/695b4d5028de9798a78c11ea06dd1cffd530a315))
* **compat:** align sync models with Bitwarden server ([7508978](https://github.com/SunDoge/edgewarden/commit/75089781290552ad76e4b82be6474f7d6df66217))
* **compat:** complete Android sync contract ([201deae](https://github.com/SunDoge/edgewarden/commit/201deae79458e15498f0f029e978ee8b6e54d923))
* **compat:** disable unsupported cipher key encryption ([98ef6ff](https://github.com/SunDoge/edgewarden/commit/98ef6ff15e0998d2b7322a2dfc4433b0a6dde22f))
* **compat:** preserve Bitwarden cipher metadata ([e70fdff](https://github.com/SunDoge/edgewarden/commit/e70fdff13d90842e6af4c303e9ea2d0b24dae443))
* **compat:** support Bitwarden CLI attachments ([5d03636](https://github.com/SunDoge/edgewarden/commit/5d036362427d5370d0bd42699be6b50a864f29c9))
* **config:** type optional worker settings ([447ba04](https://github.com/SunDoge/edgewarden/commit/447ba04ccb7bc8fe17c0f52588ebd23f2414c8ea))
* **cron:** surface backup and maintenance failures ([fdbf935](https://github.com/SunDoge/edgewarden/commit/fdbf9353fbcdc344ddf2f166cea2e2c32361cb67))
* **database:** enforce local schema invariants ([b826524](https://github.com/SunDoge/edgewarden/commit/b826524697f6ccfefa772e5ec828aa3035f09c2f))
* **db:** preserve cipher field migration compatibility ([3b1083d](https://github.com/SunDoge/edgewarden/commit/3b1083d2fc5f252e7cad5cd2a389cecad2eec770))
* **deploy:** add upgrade readiness gates ([08af4dd](https://github.com/SunDoge/edgewarden/commit/08af4ddfe00572ca6c44ebcbd72394af632965d1))
* **deploy:** bootstrap D1 before first migration ([f00ae57](https://github.com/SunDoge/edgewarden/commit/f00ae57f0d885221b221a6e57beaa13691534fc9))
* **deploy:** expose D1 provisioning errors ([54934d1](https://github.com/SunDoge/edgewarden/commit/54934d1e7ffdbc7642aa2d8caa910953e28d08ce))
* **deploy:** initialize D1 schema at runtime ([1ed8f47](https://github.com/SunDoge/edgewarden/commit/1ed8f47c7db419fd6146a111471c246d5a6541af))
* **deploy:** install Wrangler at workspace root ([0fa4233](https://github.com/SunDoge/edgewarden/commit/0fa4233917145dd105c2d884f286ca9074a8d708))
* **deploy:** migrate D1 before publishing ([631321e](https://github.com/SunDoge/edgewarden/commit/631321e46fdc6f19ca47e335aa2eaf0889816dec))
* **deploy:** verify health after publishing ([ac8a423](https://github.com/SunDoge/edgewarden/commit/ac8a4239a645921792eb405937e1e1460f4331cb))
* **deps:** backport security fixes for Dependabot CI ([5d43915](https://github.com/SunDoge/edgewarden/commit/5d43915fe905d7ed70071f12ee65f73778aa4edf))
* **deps:** backport security fixes for Dependabot CI ([001b8c2](https://github.com/SunDoge/edgewarden/commit/001b8c21f20be842e16c682e43d92af145181158))
* **deps:** override vulnerable SvelteKit cookie dependency ([3059b4b](https://github.com/SunDoge/edgewarden/commit/3059b4b9cc2be08fa90d164b1e431098cad8ccd5))
* **deps:** patch Kysely injection vulnerabilities ([2291260](https://github.com/SunDoge/edgewarden/commit/2291260f16cd1bc575daeede276610ec6b214f49))
* **deps:** patch source-map-js and sharp vulnerabilities ([c988c55](https://github.com/SunDoge/edgewarden/commit/c988c557c61b33739eb7da0ffde945fd8797733f))
* **deps:** patch source-map-js and sharp vulnerabilities ([05c062a](https://github.com/SunDoge/edgewarden/commit/05c062aa4c27760d9372a16cedf51aa800e66a61))
* **deps:** update vulnerable dependencies ([47e6f61](https://github.com/SunDoge/edgewarden/commit/47e6f617fed9dedb360c584f0eb0695404b7edb5))
* **deps:** update vulnerable dependencies ([0a62ceb](https://github.com/SunDoge/edgewarden/commit/0a62ceb6272d16033fc43487a41e86e9ae509ae2))
* **dev:** avoid Wrangler port conflicts ([cd2f85b](https://github.com/SunDoge/edgewarden/commit/cd2f85bf4981ecc783ffbfe18762665401713b3c))
* **folders:** audit actual bulk deletions ([fb32539](https://github.com/SunDoge/edgewarden/commit/fb3253922cd5fd990b660ff65b73446dd9fa1e6c))
* **folders:** fence concurrent mutations ([c6316ca](https://github.com/SunDoge/edgewarden/commit/c6316ca1ad55ee6abaadd0fe742f4ff1485a824c))
* harden Bitwarden authentication and current API compatibility ([cb64e85](https://github.com/SunDoge/edgewarden/commit/cb64e850e8afc3d1e9e176c0a02d3e6d6b62dded))
* **icons:** allow public favicon embedding and advertise the icon route ([c399dfb](https://github.com/SunDoge/edgewarden/commit/c399dfbedf4ed44d8c8b34820d77da0fea388670))
* **maintenance:** preserve deletion audit tombstones ([ba908d4](https://github.com/SunDoge/edgewarden/commit/ba908d416e09d8e55f9147b12898bc880fbee87c))
* **maintenance:** renew leases at slow checkpoints ([b963c1a](https://github.com/SunDoge/edgewarden/commit/b963c1aeeccd3c9466d75874bbf32d6b804b8d51))
* **maintenance:** retain deleted vault data ([64a9da2](https://github.com/SunDoge/edgewarden/commit/64a9da24a4417cbfb093b21f206eb8bc1bc6d587))
* **org:** aggregate collection grants correctly ([44e268a](https://github.com/SunDoge/edgewarden/commit/44e268ac86c0b9d3d1a3822b2f60313b098fbfdc))
* **org:** fence collection mutations ([d4b150e](https://github.com/SunDoge/edgewarden/commit/d4b150eab4d7eac5625cef8d38369774e9041a08))
* **org:** fence deletion side effects ([885efeb](https://github.com/SunDoge/edgewarden/commit/885efebbf77ddc3084ccbb8856a210771668c27b))
* **org:** fence member permissions ([7fcaca4](https://github.com/SunDoge/edgewarden/commit/7fcaca48bb34d2fd3aec7cd7976c4b5daa9fb6eb))
* **org:** fence membership revisions ([fffe6c5](https://github.com/SunDoge/edgewarden/commit/fffe6c5785f11d189d36360e3f709b1fca39ff98))
* **org:** fence organization lifecycle ([e51fe33](https://github.com/SunDoge/edgewarden/commit/e51fe3308f9ef7f354c4191706d0f9926d8f8339))
* **org:** make member invitations atomic ([57f22e7](https://github.com/SunDoge/edgewarden/commit/57f22e7dd02a05ba41e4ba8c092160650852954c))
* **realtime:** isolate background publication ([8a2e442](https://github.com/SunDoge/edgewarden/commit/8a2e442672873badb193e3d07fe5f3b4b983f5d5))
* **security:** harden web session against XSS ([ad10fad](https://github.com/SunDoge/edgewarden/commit/ad10fad1cd383314cb89846906c8d46a6e1cb187))
* **security:** isolate bearer credentials by purpose ([1183186](https://github.com/SunDoge/edgewarden/commit/11831869372c88d0920748a422467b907f16c381))
* **security:** protect persisted authentication credentials ([77ce752](https://github.com/SunDoge/edgewarden/commit/77ce752ecf8e4a5f3ae50f6e152ef011c2e6dff1))
* **send:** fence concurrent file publication ([6069f87](https://github.com/SunDoge/edgewarden/commit/6069f87d7f617fdb060bf60c7025a12a765445c4))
* **sends:** avoid phantom deletion events ([18cd6b0](https://github.com/SunDoge/edgewarden/commit/18cd6b02a3aeaf53fab0319547dca910ec3057d3))
* **sends:** bind download tokens to file versions ([0052f72](https://github.com/SunDoge/edgewarden/commit/0052f72b5af78c68daf563f9b19755482feb2d3d))
* **sends:** clear all authentication methods ([56ed73c](https://github.com/SunDoge/edgewarden/commit/56ed73c77496ff6dcc47ca75c0826a6425e142fb))
* **sends:** enforce send access limits atomically ([324b261](https://github.com/SunDoge/edgewarden/commit/324b261a60fc2cee8c98519cad599d5630401a37))
* **storage:** attempt every configured blob deletion ([5a2d645](https://github.com/SunDoge/edgewarden/commit/5a2d645d2a133cf7fcec510dfa6b81fc04aa3634))
* **storage:** claim file sends before purge ([6a67139](https://github.com/SunDoge/edgewarden/commit/6a67139280a599096b79fb38046f981241f15d52))
* **storage:** defer account and organization deletion ([6e8de99](https://github.com/SunDoge/edgewarden/commit/6e8de993178167e6009ccf43c5d5376947fde90b))
* **storage:** fail closed when blob cleanup cannot enqueue ([81d83c4](https://github.com/SunDoge/edgewarden/commit/81d83c41f3b950da5cf87ba1059e270dd3ecea8f))
* **storage:** fence attachment deletion ([322729b](https://github.com/SunDoge/edgewarden/commit/322729bce268cc71d00932a67dce87cd26efe727))
* **storage:** fence attachment publication ([7790816](https://github.com/SunDoge/edgewarden/commit/7790816ae3c56579a044459be7b2cdf8206926d4))
* **storage:** garbage collect deleted vault data safely ([5c68ad6](https://github.com/SunDoge/edgewarden/commit/5c68ad6f54fd373969d927f1613e63eb0f55a35a))
* **storage:** preserve legacy Send file references ([3b6110a](https://github.com/SunDoge/edgewarden/commit/3b6110aff422c1923d14309519880de6753cac8e))
* **storage:** publish blob versions atomically ([ccff26f](https://github.com/SunDoge/edgewarden/commit/ccff26f43ee6b77001a91a167dfc3e677092ecc0))
* **storage:** run bounded scheduled maintenance ([cb25981](https://github.com/SunDoge/edgewarden/commit/cb25981e839d566a631b44c43147e5af85726d0a))
* **storage:** verify blob length and claim gc work ([4b0d681](https://github.com/SunDoge/edgewarden/commit/4b0d6815417ac1c86e55d292153ba2f3c936cb3d))
* **sync:** grant personal cipher permissions ([eb41c97](https://github.com/SunDoge/edgewarden/commit/eb41c97126b07ac5cdceb1d2bfbc5c98d4c7e96b))
* **sync:** reject stale cipher updates ([a5df61b](https://github.com/SunDoge/edgewarden/commit/a5df61befe10f7a26615233d8a389bfcf5783e66))
* **sync:** resolve organization revisions in transaction ([cd17d02](https://github.com/SunDoge/edgewarden/commit/cd17d022e0ac82617901bbc7473ed29285e8ace3))
* **sync:** retry reads across vault revisions ([5e5338d](https://github.com/SunDoge/edgewarden/commit/5e5338d7c59c0b8778d2f2858c5af8ecdaaf7283))
* **sync:** revise security and domain changes ([dd4b40f](https://github.com/SunDoge/edgewarden/commit/dd4b40f9f26463441d29c336c102ce87b1c67fed))
* **vault:** avoid phantom folder revisions ([3492606](https://github.com/SunDoge/edgewarden/commit/349260682f88a7987f2999d4dcf8c64e118296a3))
* **vault:** handle missing cipher readbacks ([5412063](https://github.com/SunDoge/edgewarden/commit/5412063ad2da20d7ca14ff6bbfcf286d288dba1c))
* **vault:** improve Bitwarden import compatibility ([9e23d0b](https://github.com/SunDoge/edgewarden/commit/9e23d0b744d3b1be415cd2579fb09aaca3877986))
* **vault:** isolate concurrent cipher updates ([a0a6490](https://github.com/SunDoge/edgewarden/commit/a0a649059fbc71b1011a5968a8957b1ece259db5))
* **vault:** merge duplicate import folders ([991b272](https://github.com/SunDoge/edgewarden/commit/991b2720a3c1537ddb74d7943c4caefb505fd600))
* **web:** accept empty registration response ([0c0bdba](https://github.com/SunDoge/edgewarden/commit/0c0bdba69996e30208935612efe04ebbf8d0ae9e))
* **web:** avoid false duplicate account matches ([e2cba05](https://github.com/SunDoge/edgewarden/commit/e2cba0511101b06ce61ef4b1ebcc8e9880822904))
* **web:** close mobile vault navigation ([788ad2d](https://github.com/SunDoge/edgewarden/commit/788ad2d946f19d10ad048a796685087b57b6426d))
* **web:** complete security and export compatibility flows ([305e8ca](https://github.com/SunDoge/edgewarden/commit/305e8cafa82f3b1176fd32a4f56cf9b1d4168c78))
* **web:** declare service worker virtual module types ([a7abf2a](https://github.com/SunDoge/edgewarden/commit/a7abf2af707d9fcf41761e4c49cd9719a2488ac9))
* **web:** distinguish save from refresh status ([562dec8](https://github.com/SunDoge/edgewarden/commit/562dec8d5220de59231a3d1831834b74079b4e70))
* **web:** finish mobile vault layouts ([67bd959](https://github.com/SunDoge/edgewarden/commit/67bd959652aa80b6ca405c2277fe86598cd87377))
* **web:** generate URI checksums for keyed login items ([eb6cd05](https://github.com/SunDoge/edgewarden/commit/eb6cd05cba3bcefea996dda5694ed0fe208bb060))
* **web:** generate URI checksums for keyed login items ([453259a](https://github.com/SunDoge/edgewarden/commit/453259ab82c93fd56cd3521d158cd5e82b29deb9))
* **web:** generate URI checksums for keyed login items ([d92b682](https://github.com/SunDoge/edgewarden/commit/d92b68282bd038165599ea82f9beb8a331271970))
* **web:** handle empty mutation responses ([9243062](https://github.com/SunDoge/edgewarden/commit/9243062a59098cb5838ecdc5361b4e62e3546d83))
* **web:** harden offline vault cache ([0bd9b70](https://github.com/SunDoge/edgewarden/commit/0bd9b70fc07b01f9ef6ec2148b37c99fc7341e34))
* **web:** improve mobile vault layouts ([3bbe2f7](https://github.com/SunDoge/edgewarden/commit/3bbe2f7b43d9b4e4a22242633e6d5a239b853425))
* **web:** improve vault error presentation ([ae87c33](https://github.com/SunDoge/edgewarden/commit/ae87c339b9d06269990155c3b930f57f6c81d0c7))
* **web:** make admin tables mobile safe ([2c7e7d2](https://github.com/SunDoge/edgewarden/commit/2c7e7d25f4c0a6a13ccd05c198617c1f28c1e464))
* **web:** make vault deduplication reliable ([e4b49a1](https://github.com/SunDoge/edgewarden/commit/e4b49a1b95cc856608922757197711fe4140c468))
* **web:** preserve security response types ([eae3b05](https://github.com/SunDoge/edgewarden/commit/eae3b05e72c7c317d7f436ce74265cdf5c009a40))
* **web:** proxy website icons in development ([c68f960](https://github.com/SunDoge/edgewarden/commit/c68f9603efd72accd9c5f5cedc79e16498ab20bc))
* **web:** use Edgewarden favicon ([77d3d4b](https://github.com/SunDoge/edgewarden/commit/77d3d4b486314f02d1f578349723677b86ee3a3b))


### Performance Improvements

* **api:** bind bulk identifiers as JSON ([df67ac3](https://github.com/SunDoge/edgewarden/commit/df67ac377d49001e69fc7402cc8db97c5548c8ac))
* **api:** eliminate vault cleanup N+1 queries ([9c34f19](https://github.com/SunDoge/edgewarden/commit/9c34f19598560d9f7acef2a117f4261bce638b02))
* **api:** index WebAuthn challenge cleanup ([b71c53a](https://github.com/SunDoge/edgewarden/commit/b71c53ad06ffae789703acf2e1aee538cfcc7469))
* **api:** optimize organization and cleanup queries ([5cad15d](https://github.com/SunDoge/edgewarden/commit/5cad15daba5a79813b073591afaf6dfb8767f61a))
* **api:** reduce vault sync round trips ([706e507](https://github.com/SunDoge/edgewarden/commit/706e507bf753b68dabad02fc329f2b734f62cd48))
* **api:** serialize D1 session queries ([0931658](https://github.com/SunDoge/edgewarden/commit/0931658d1ae4fbfdbda1082a74d9b3b9f6020747))
* **cache:** defer icon writes with waitUntil ([096ef44](https://github.com/SunDoge/edgewarden/commit/096ef442749116baf4569c4d9189b044b4a84420))
* **sync:** notify only after revision changes ([5a3c7be](https://github.com/SunDoge/edgewarden/commit/5a3c7be100fbdc71de59ac8cc86d685a1c0325c1))
* **web:** unblock vault navigation after login ([ec8d0df](https://github.com/SunDoge/edgewarden/commit/ec8d0df4e56521670853da2c0cf138843352ff72))
