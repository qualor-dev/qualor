# Corresponding source of the qualor/server image

Generated from `deploy/server/debian-sources.json` by `pnpm deploy:sources --index`; do not edit.

The complete corresponding source of the copyleft components of `qualor/server`.
Each release publishes these files, byte for byte, in the
companion image `qualor/server-sources:<same tag>` (under `/sources/`) and on its release
page. `sha256sum -c SHA256SUMS` checks them: every file must have exactly this SHA-256.

## Debian source packages of `qualor/server`

Every Debian binary package installed in `qualor/server` (base `gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd`), by source package at the installed version, in `debian/`. Each `.dsc` was checked against the SHA-256 of the Debian Sources index, and every other file against its `.dsc`.

| Source | Version | Binary packages | Files (SHA-256) |
| --- | --- | --- | --- |
| base-files | 13.8+deb13u8 | base-files | `base-files_13.8+deb13u8.dsc` `034d399f488ceb536a407fd1138eb6b564ec709be4c19f636ff9166bb7295472`<br>`base-files_13.8+deb13u8.tar.xz` `a86beb649384499dfa575d52dca5cc8418a51b60b4ea081dd00a68c1abd792c2` |
| ca-certificates | 20250419+deb13u1 | ca-certificates | `ca-certificates_20250419+deb13u1.dsc` `347487e99c0b9f09150c8d78ad03e3552545c3904d5e0d7f731ef2ef79d484d4`<br>`ca-certificates_20250419+deb13u1.tar.xz` `1b2e3d0b90cfc62ac8033d64e18ea4649fbb2a01c937c9ac9d36e762da6b9446` |
| gcc-14 | 14.2.0-19 | gcc-14-base, libgcc-s1, libgomp1, libstdc++6 | `gcc-14_14.2.0-19.dsc` `7db1e202cce66617e9134a662c877a3a773de5b612fd52179815877e0ecfb847`<br>`gcc-14_14.2.0.orig.tar.gz` `e162a5ef3f0077ecae598c6556908d2ab80841532df3398072a96a6df6e6aa29`<br>`gcc-14_14.2.0-19.debian.tar.xz` `31cbab4bafa48aa1c540497bd8098cbcf98e673778f927651ed944709f687781` |
| glibc | 2.41-12+deb13u6 | libc6 | `glibc_2.41-12+deb13u6.dsc` `9d517f8d3de5e02723cae4a72cecb6716c12124650a1a5b64512cea6b5193bb3`<br>`glibc_2.41.orig.tar.xz` `f24aa441021121a79266f0d75242706cab8843a47901fefe74527491807f1998`<br>`glibc_2.41-12+deb13u6.debian.tar.xz` `04dbed3792de0b90cef921e4c52720f62b1706703943dc3883d8249ecc2bf1e0` |
| libzstd | 1.5.7+dfsg-1+deb13u1 | libzstd1 | `libzstd_1.5.7+dfsg-1+deb13u1.dsc` `32f2d49685864a4f03f639ac59cfd19674b650e1f2b007705b01342cb0fd5cc3`<br>`libzstd_1.5.7+dfsg.orig.tar.xz` `0c092ef267edce57ba7f3f2645c861f72eaf5e76273c6c3632869423464b90a5`<br>`libzstd_1.5.7+dfsg-1+deb13u1.debian.tar.xz` `adc44c628b74a7a4eff4fbed4681e8fdc8ffe8e4bc31aa9ea6a41a07a2281d23` |
| media-types | 13.0.0 | media-types | `media-types_13.0.0.dsc` `a664c287e8d358da16bae998374c546cf0eaf3e0416f7059a56818eefe018546`<br>`media-types_13.0.0.tar.xz` `bcd40584a3e092fd33e45f324e10652a400fea3b0e206d286d1c2d6414d763e7` |
| netbase | 6.5 | netbase | `netbase_6.5.dsc` `e8691899f57c06fcc383b0f2214b662137df539227d9d7811dc8223f32ebe4c7`<br>`netbase_6.5.tar.xz` `9116047aebbaa1698934052d01c6e09b4c3aed643e93df63d2ddcbec243c26d1` |
| openssl | 3.5.10-1~deb13u1 | libssl3t64 | `openssl_3.5.10-1~deb13u1.dsc` `6f27da43277909bd1552ee6b8e3b004d42d49f3482366fb5a87338f354771b8f`<br>`openssl_3.5.10.orig.tar.gz` `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`<br>`openssl_3.5.10.orig.tar.gz.asc` `4e5d2a47208b18db1859b1c612bdb09b57a53c2941b643ace215081a0582798d`<br>`openssl_3.5.10-1~deb13u1.debian.tar.xz` `f7070b93df6b523fedf2c54e1e4e9d7081e01d9bc1d34f8a305ba82390648d50` |
| tzdata | 2026f-0+deb13u1 | tzdata, tzdata-legacy | `tzdata_2026f-0+deb13u1.dsc` `5b054ca653d94f5c26e8485f002915cff2e542bd5be473b224708ae301c2f9df`<br>`tzdata_2026f.orig.tar.gz` `01b4a91cec5167ed48c11e8ab78f2048cead78ce94b0cafcad0ae8c5a3044d3d`<br>`tzdata_2026f.orig.tar.gz.asc` `21d673c017910cf47e392e2e8e23a855ed22456da16a9a26ae714bd1e723255d`<br>`tzdata_2026f-0+deb13u1.debian.tar.xz` `1e591c778ef71dc461cdc3d16841edb48872c536cd04a27bf2ad86187126388c` |
| zlib | 1:1.3.dfsg+really1.3.1-1+deb13u1 | zlib1g | `zlib_1.3.dfsg+really1.3.1-1+deb13u1.dsc` `7954224611bd043d62c094abf81cefcf9d97276479fc495767fcbc92cc6552f2`<br>`zlib_1.3.dfsg+really1.3.1.orig.tar.gz` `60dd315c07f616887caa029408308a018ace66e3d142726a97db164b3b8f69fb`<br>`zlib_1.3.dfsg+really1.3.1-1+deb13u1.debian.tar.xz` `4e99de80447700cf16ecf8ed3e77fabb39f085a5fffc66713466ccf07397cc04` |
