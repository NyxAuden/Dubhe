use super::prf::profile_secret;
use super::*;

const PSK: &[u8] = b"0123456789ab";
const SALT: [u8; SALT_LEN] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

// 由独立的 Python 参考实现生成（非本 crate 代码运行所得）。
const RECORD_HELLO_HEX: &str = "3c8b996cf0c5c32e1e1ee4c51e6cccc5874799b18777c3c51e8766c6788d395c1ed1cce83c63cc3c3c8efb6c1e3672f0c33c3909e80ff0c13c6c931be1a3335ce1e233c61e78e1a3f0c8721ef06c3f74e83cc3877878e4a35647d73cf0749ce2f0d133b1788d278ec38b2ee13cd127d6e12e4c637878e47978d17a6c0fc666f0c38799f03cd81fb13c1d9c870f8d335ce33d971f2fe3c79eec9ef1f1bc37ec9be3a73b737c3e1fe3d99ec73797375ed31f7ab37c3ef1e5f49de9e5e3bcf11f6ec7e69db91f1fc7e9d97cc71fbce33b733e4f3b7cf2e31ff1673de31f7c73cb3d7cf8f1f8e31f7cd3ecb97cf8e51fecb93e3dec7cf2f88f3e9d7ac73e7c373bf1f17abcfadd022f70e359460dcc146effeeb058fc2962584e751078d3573ec7c7cd7c671679b5798fbcdc3e7e53d88f8fcbf4ece9f13ef19b7c738fdc9df1f27c1ff13b3d3ee3f18f9d9ec7e97ce3f8f88ff876c7f87c2f373b6e8f7a97cde3dce5a79d3d3ef8e51fece3f8b98f1fbcf8e3d3ce8ff8e3f28f2fe93ea7e56e8ff8f89ece8f8ff1bc7cce7cf83de5372f6ec7f46773c7e3cb6e8fd33e1f8f375ef8cbe6769be33ee3cde5733e8f3bf1e5e3c7f89d9ef23e3e3ef13d7cb9f1cd2fc75e1fd9f41ff12ff8d97a8ff4bcf1cb3ec77a674fe3f88fe3f1d3e39b7cc7973ebc7a677c8f7cf8e379f4e3cdce7c8f3e1f4fce4fe3f82f7cbca78fd376c7f1e37cc7d98f7c7c97733ef8f1e9ec8f979bf13eb39ef83e2fe32f6ef89e9d8f1fc71f6e3bf85e1f5e6e799b3e6ee33e8fe3f1f1769e3ef18fdc9d37f84f5e6e8f1ff1e39df47c8ff8f1f8e68fcdf8e65e3ee3d3ec6e97e379f1d9cdc737f1c797cdf1f4674f3e73e51f3b738f7ae37ce53e7c4f67a7c7e3e3f8ce8fe34f5e7cf17c799e3bd37c3e5ee6f18f1f73671f5ef13e9e9d1f8fe3c73e3bdcf89b1fe62fc73e7a671fcbf17c7c9d9ec737b33ecb3ee34f9d9b1fdccb8f767ac7d3f8c71f3ec7dcb3e3973ee5e3cef43e3db36e1f1f7cf176e38f8f3e6e769b1fdccb1f797cf8d3cef85e8f5eb93ef4f1b997c7bcc73ee9ce7a8f1f1ff1bc7af83dcef18f8f1f7cd9dc7c6e2fc7ec9e3e6e9d9b7c7c971f3bdcc7c71f7cece91ff4bc1f1f3e8fa7ecd3f27c7c7cece37c7c7ccd3ec7f2e9cee3e5c7e3cd9d7ae3d31f8fe5e61f3e678fc77cbc3ef8a7f16eb38fc78f1fd3679e1fc77c3ef1373ee6ece61ff81f7a9d8fe38f97cd979e1f73f8cd971f8f4f678fe53e3e7ce537c7cd1fe33ef8f19ece1fc71f1f3ee337e3e65ef8f11fc7f8b3e3f8c75ee376e93ea79d7c79f8f8f19d9ef8f8e337b39bc73dcbf1f2e33e7cb39e8f1f3e1fcb7a3ee99d7ce3e3f13dd9e9f1c7bc7cf1c73e9ee36e977cf8a767d33e7c7cb9d9dcf84f7ccd97f8e5d33bd37c8fe5e6f14fc76e9d9b2ff8c7e69df479f1f2f87c3e1f9e1f3e7cf83ea7d9e63e6ef19bcba7f8a7ec73f2e3f1d3ce3e1ff87c7379a71fa797f82ff8cb9e76f8f273e573ec8ff19bcbf83e8fc7f1ec3d3e8f1f8ff2f4e3e93bc7c7f18f3d67a78ff8f29b5ed3c7e99d8ff27cf1f13b3ee3e3f18fe3e6c7b9671fcb1ff88fce3de51f8ff879377c372ff8797c79f8d9d3973e8ff167e9f8e679f8c7f1f1f1677af8dce57cf87af1e9f237cbf87ca7d93df88fe5cdd9e6f13dd97cc7f1c7a79d9bc7cdf1c767f87c3ec737f8c7f17aecd3bc7c3ef88f6ec7e98f3e8ff8f1f4ce7a3ec7e5375ee3c7c79d37c77c5e9e9da7f1c7cb1fd9733ef41fc7cb7ccba7ecd38f7cbcf1bcb97cdc67c7bc3ecb4fb3f12f1f1fcd76dc3ec7d9f8c7c7f14fce9e7cf8cb3e5edcf8a73b3ec7f13e4f9d1ff8e3977cce4f1fa7676ee33e798fcef4bc3e5e8f8f3d1f9eb3f8791fe33eb3c7c71f7c1fcbd37c1fd91fe3f83e7ab31fc73ecbf1ce3ef8732f8f7c73e3d3d99e8f3e3e9b797ac7b95ef87c6ef17c9d3df8e38fc7c79be3e9676e3eb9f8e9674f3ee32fc7ce6e8f7af83ee53e97e9b39e97f88f8fb3f4c74f3e07bcfb56cf1f9b3f3d6b8f31e37b720e3d8f7c92";
const ZERO_CHUNK_HEX: &str = "3c8b996cf0c5c32e1e1ee4c51e6cccc5874799b18777c3c51e8766c6788d395c1ed1cce83c63cc3c3c8efb6c1e3672f0c33c3909e80ff0c13c6c931be1a3335ce1e233c61e78e1a3f0c8721ef06c3f74e83cc3877878e4a35647d73cf0749ce2f0d133b1788d278ec38b2ee13cd127d6e12e4c637878e47978d17a6c0fc666f0c38799f03cd81fb13c1d9c870f8d335ce33d971f2fe3c79eec9ef1f1bc37ec9be3a73b737c3e1fe3d99ec73797375ed31f7ab37c3ef1e5f49de9e5e3bcf11f6ec7e69db91f1fc7e9d97cc71fbce33b733e4f3b7cf2e31ff1673de31f7c73cb3d7cf8f1f8e31f7cd3ecb97cf8e51fecb93e3dec7cf2f88f3e9d7ac73e7c373bf1f17abcfadd022889e35c846b61fba057b09fedd4ab5f356de8c7f86ecee3e58fc7f4d93d976ebcc7f1b97c4fd97c5ef1e3a7b3f8798fc78f8f9e1fd397c7bce3f1c7d94ff11fc77c679e7c3d3bc7e3e3e33d679e797c8f1f5e9e3e4fd9c7bce38f4f9df4c7cdc7c7f81fc7e9b36e973ecb7ab39ecbf18fc7768f7c7c9d7ccb1fe34f3bd37c7cf23ed9d38f3de5e3f1f12fe63b37e31f5ef1c7b9f14fece37973c77cb3d31f8fbcf8ece67ce98f3ecb7c977a3b9ef8e3cbb95e3df16e7cf85ee33e9eec7cf8f15ef1ec73f8a73e7c1f7c8f8fb38f8ff88ff82fdcf83dcedc8f8ff8e93bf8e36ef2373e733ea7b31ff83ef8e93b737cf18ff1f19ec7dcf2f8e51f7c7c9d7cf1f1f2e38f9ef1f4f18f7cf1f8e9b34f8f1f3e8f1fe6e33e76f88fdcf2c79d9b3e6e3e9bec9bf8e3f173f28fc7f49de9f8e37cf86737f1d3b3f8e3e38f8fece3f87cbcf1b3d33e9b76f8791ff2f43bcdcbe3f1e3cea71fcd9de3e31f8f8f3bf179c78fe6ecdcf8d367b9f8e6e3cdec3e7c7cf28ff2f4e3f4ece68f3ec7d3d9f83ee3971f8fe98f3de3cdc77c796ecec797f83ee35eb9c7a7ec8f2fe31f1f9df1f8f87c1fb34fe3e6673e7ce33e1feca71fe3f8f88f6e1f3df173f11ff23ed9e33e8ff8f13b73c79e3be38f1f7ce9cef4f83e8f9bb3dc1f3dcb1f7c7c7cd3cea7e38fe51fb33e1fdcce7cc79be33d763d7c7c5ecdf24f3e73d937c7c77c3dd96e2ff15e1fc737f19bb33e3eb9f8c7ece33e3ebce3794ff83ee3dc2fc71ff8679ec78ff1cdec6e8f3ec7f82f3ec7c7cee33e7ce3f1cef4e39e5e9be51f79a7b3e38fe3f27c767a1ff42ff8e33ef8f49d7af13ef1c7bce6f8732fe6e5c7e3e63be97c3e7c1f76377ca7ec377ce37c8f9d7a1fc7f8f8e3731f735e37f2c7f18f9d3d1fcd973ecb7a3e3d9d1fe3f81f3d9d8ff81f7ce376e98fcde36e97e3e59ed9e63e1f798f67cdf1f4f8f1f81f7c3dcee6f1c77ccd2f738f9ee36e2ff1f89ed97a3e7cf2cdece6f14f67f1f8f8e33dcec73e1fcbf8f137c7e979e35e1f7c9eb39be3372ff1c7377c73f81f791f7cdc3bf8f1f8e51f3edcc7f4763e3e1f7c7ad9a7f1c7c7dc1f9ee33dbce3f27c1f9eb3cd1fc7bcb91fb97cf1f8c72fc7c7e6b33ec7375ef13b9e8f3776c78f1f2f7a9dd3bcb9f2e3e37af8a78f9b5ec7c77c9df4c7f897c7e39b3e1f1ff83e738f7ace7a3e1f5e1f3be6c7cd3b1f3ef8f2dc3b9e3ef897f89d6ee34f679b1f1f973d67a71f8f7c1f6737e373d91fcbf1c7d3769ecbf83e7cec3dc7379d8ff8f8f1c79d37e5c7bc3ed9e37cb9f1dccbe33ea7761f79";
const AFTER_ZERO_HELLO_HEX: &str = "0e0b26c11a70c15862c13464c183312c838526c1437086618958831c431970191c1cc48c7070c10e4c0b38236883130b383289076870386198c8340ec1238316833283e01c23070b8938830707074c23381c1cc1a11cc1854c1c1c8368e03416c1190e9134070e8389583864a1649832e04614623b9306c8ff829dd80b7a127bba23f52ef35f67360d868c26770ec807da31b5a10ed0e04daa70a9d00768388338c48c0783438c8670381613e01c1c0dc2266107c1e0c126850e0731e00d070d38983883830e1c7023e04689640e383407312c83383464898c0e58c4e00e8334b026070d70c10e3146c1b00d8c1c0e34853161c13870320d320e0e4c83833807c14c5868381a386216e0c1261c1a0770e04c580e701a0e26850e5886910de0071c890e1c3838e031617064980e68e08316890e0ee01a1c6223c12398e01ac11cc29858e00ec1076216c1587007071c38b013580707e02383161c8c4ce08619c116c48c6883689189850e2398e0a191c185c432d0c1e0c162193816a1c8e038702c310783c10ec81c61c1464c831c0e0738622ce083348cd0c807c1268307e0c1e098c134230e64070b38c886917070867026380791a1e031c283854c0e6823e01c4cc8837068c14c91c1581c701c38e02c262c860ee083984670161a38431c1c0b26e007e0e083d0648319893807383883c458a10e1ce038c11c8c6219680783e0c41c07830d1c346107460e38c11c8683262383e06807e091e08c8338e007078526161c38c1c8c470836443c80e8c3885130e38e00e07c4583819c1700e7086852658380ec170e02370e0071c68830e0e8958830e68384c070e0b268c071c1c586261e0074338381683b04cc13870c12cc438348338e0386438916832d0c11a079858c1831ae00d61e0e034e00783e00e26b0e0c834830e0b0e2ce0071a07701c98e01c0743e0c42c1c3213e038e01c6126160e19d03243231c580d833883c1c1260e68c11a38c40b0e2c68c870c1382c98163838d07038b03838e0831a831c61980be0c1e0c1c12c70c20ee0a1e00db06258683207c1c45883c1621c34381a85892c071c831c3132075886230d8343c16285e0e01a70862cc161c43838e0868c4c85e0831c0e0e3238c1a1911c196861988c6832833226c2070e9832e083e0c8c4c238831a641c851c64c4c18307382c31b083e038c89823830bc41c0ec1708313323838d0c813c81cc83419430e70e026b00d83072338b0c1912619a138c10b8907830e1c0738641cc289323407832c317083c883384c61704631381a830d61131634c10d070e191c610e381cc11a07c41c0e0ee0c1311683460e8370c1c1072670e06486380dc138b0071ce0703470c40b4383e070982c0e2c9838070e34c226160707831cc1071c2c314643c18316892c0d0e861998613861896470e0070ec4b0380e430e89701c8c260e0d38e08331580dc1d038621983584cc86838c15813c1381c1a8c0761c1c2311c0783388362850e38d0c843c27070688c0e1c38611358e023c146388c1c16c13807c1e058891c38461a834c2c07b031c8e0190d0e4c3807640e1c38230e194370707043614c85708c0ee0981cc1611c831a70c1e03170c1e0a11c4cc1c18568e01c83c1649861a1c10de0620e38191c7043c1830bc4581a1cc119a1161c58c407381c1a0b266483834383a1850ec20d64383807c126c88346431c13e081ec83e239c264c48538426c4413e086c87f58a5";

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("十六进制"))
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn decode_all(reader: &mut ShapedReader) -> Vec<DecodedRecord> {
    let mut records = Vec::new();
    while let Some(record) = reader.next_record().expect("解码失败") {
        records.push(record);
    }
    records
}

#[test]
fn profile_matches_independent_reference() {
    let profile = Profile::new(PSK);

    // BLAKE2b-256(profileSeed || psk)
    assert_eq!(
        encode_hex(&profile_secret(PSK)),
        "fa41469f206ba99e199f01ccadb224329ca9092375baee80b309fb9bfe5f2e37"
    );

    // namespace 派生
    assert_eq!(profile.namespaces.profile, 0xef0c_4788_5344_9105);
    assert_eq!(profile.namespaces.prefix, 0x0281_7f92_954a_ea64);
    assert_eq!(profile.namespaces.motif, 0x7afc_08cb_311b_829b);
    assert_eq!(profile.namespaces.salt, 0x0462_803f_319a_e2cc);
    assert_eq!(profile.namespaces.mix, 0x2c1b_d366_04a2_92e8);
    assert_eq!(profile.namespaces.chunk, 0xe59d_52a8_0819_64e3);
    assert_eq!(profile.namespaces.write, 0xe671_ce99_cec0_4b50);

    // default-mode 参数
    assert_eq!(profile.generator, 0);
    assert_eq!(profile.pad_min, 115);
    assert_eq!(profile.pad_max, 730);
    assert_eq!(profile.pad_count, 8);
    assert_eq!(profile.pad_interval, 3);
    assert_eq!(profile.small_limit, 503);
    assert_eq!(profile.bit_min, 32);
    assert_eq!(profile.bit_max, 66);
    assert_eq!(profile.prefix_min_record, 78);
    assert_eq!(profile.prefix_max_record, 128);
    assert_eq!(profile.mix_mode, 2);
    assert_eq!(profile.mix_rounds, 3);
    assert_eq!(profile.mix_stride, 3);
    assert_eq!(profile.mix_offset_base, 0);
    assert_eq!(profile.mix_block, 37);
    assert_eq!(profile.chunk_policy, 2);
    assert_eq!(profile.chunk_initial, 1403);
    assert_eq!(profile.first_record_cap, 353);
    assert_eq!(profile.chunk_max, 11362);
    assert_eq!(profile.chunk_step, 2920);
    assert_eq!(profile.chunk_jitter, 93);
    assert_eq!(profile.idle_reset_sec, 83);
    assert_eq!(profile.write_policy, 0);
    assert_eq!(profile.write_first, 6);
    assert_eq!(profile.write_jitter, 34);
    assert_eq!(profile.write_jitter_pct, 29);
    assert_eq!(profile.g1, 62);
    assert_eq!(profile.g2, 49);
    assert_eq!(profile.g3, 33);
    assert_eq!(profile.g4, 3);
    assert_eq!(profile.g5, 1);
    assert_eq!(profile.g6, 12);
    assert_eq!(profile.salt_block_len, 144);
    assert_eq!(profile.mix_stride_handshake, 228);
    assert_eq!(profile.mix_rounds_handshake, 1);
    assert_eq!(
        profile.chunk_buckets,
        [8415, 8175, 11229, 8383, 9678, 7058, 7316, 8571]
    );
    assert_eq!(
        profile.write_buckets,
        [1333, 1071, 446, 1383, 910, 421, 975, 1424]
    );
    assert_eq!(
        profile.write_seq,
        [1288, 1349, 1379, 1281, 1224, 927, 1170, 892]
    );
}

#[test]
fn default_profile_is_shaped_not_empty() {
    let profile = Profile::new(PSK);
    // 这些下界确保存在真实 padding、真实 record prefix、真实 mixing
    // 和真实 salt block，而不是用空 padding/unshaped 冒充 default。
    assert!(profile.pad_min >= 0x18);
    assert!(profile.pad_max >= profile.pad_min);
    assert!(profile.pad_count >= 2);
    assert!(profile.pad_interval >= 2);
    assert!(profile.prefix_min_record >= 0x08);
    assert!(profile.prefix_max_record >= profile.prefix_min_record);
    assert!(profile.salt_block_len >= SALT_LEN + 0x10);
    assert!(profile.mix_rounds >= 1);
    assert!(profile.chunk_max > profile.chunk_initial);
    assert!(profile.first_record_cap <= profile.chunk_initial);
    assert!(Mode::Default.is_implemented());
    assert!(!Mode::Unshaped.is_implemented());
    assert!(!Mode::UnsafeRaw.is_implemented());
}

#[test]
fn padding_and_prefix_match_reference() {
    let profile = Profile::new(PSK);

    assert_eq!(profile.record_prefix_len(0), 115);
    assert_eq!(
        (0..6)
            .map(|seq| profile.record_prefix_len(seq))
            .collect::<Vec<_>>(),
        [115, 114, 98, 128, 79, 123]
    );
    assert_eq!(
        profile.padding_len(
            0,
            5,
            115,
            profile.salt_block_len - SALT_LEN,
            profile.salt_block_len
        ),
        1138
    );

    let mut fill = [0u8; 32];
    profile.fill_padding(0, &mut fill);
    assert_eq!(
        encode_hex(&fill),
        "8fcd677c1f3e3ed33b3e3ef13ecd9d7af86ef2c7e5e3f1e3761ff18f8fcde56e"
    );
    let mut sentinel = [0u8; 32];
    profile.fill_padding(u32::MAX, &mut sentinel);
    assert_eq!(
        encode_hex(&sentinel),
        "3c5c0f78c3789ce8e1f0f02e876c668bf08b786c87e2e447786393f03cc3278d"
    );

    // salt block 的还原与写入必须互逆，且不是直接复制 salt。
    let salt: [u8; SALT_LEN] = std::array::from_fn(|index| index as u8);
    let mut block = vec![0u8; profile.salt_block_len];
    profile.fill_padding(u32::MAX, &mut block);
    profile.write_salt_block(&salt, &mut block);
    assert_eq!(profile.extract_salt(&block), salt);
    assert_ne!(&block[..SALT_LEN], &salt[..]);
}

#[test]
fn record_vector_matches_reference() {
    let expected = decode_hex(RECORD_HELLO_HEX);
    let mut writer = ShapedWriter::new(PSK, SALT).expect("writer");
    let record = writer.make_record(b"hello").expect("encode");
    assert_eq!(record.len(), 1441);
    assert_eq!(record, expected);

    let mut reader = ShapedReader::new(PSK);
    reader.push(&expected);
    assert_eq!(
        decode_all(&mut reader),
        vec![DecodedRecord::Data(b"hello".to_vec())]
    );
    assert_eq!(reader.buffered(), 0);
}

#[test]
fn record_vector_decodes_byte_by_byte() {
    let expected = decode_hex(RECORD_HELLO_HEX);
    let mut reader = ShapedReader::new(PSK);
    let mut decoded = Vec::new();
    for byte in &expected {
        reader.push(&[*byte]);
        while let Some(record) = reader.next_record().expect("解码失败") {
            decoded.push(record);
        }
    }
    assert_eq!(decoded, vec![DecodedRecord::Data(b"hello".to_vec())]);
    assert_eq!(reader.buffered(), 0);
}

#[test]
fn zero_chunk_advances_sequence_and_nonce() {
    let zero_expected = decode_hex(ZERO_CHUNK_HEX);
    let hello_expected = decode_hex(AFTER_ZERO_HELLO_HEX);

    let mut writer = ShapedWriter::new(PSK, SALT).expect("writer");
    let zero = writer.write_zero_chunk_at(777).expect("zero");
    assert_eq!(zero, zero_expected);
    assert_eq!(writer.seq(), 1);
    let hello = writer.make_record(b"hello").expect("hello");
    assert_eq!(hello, hello_expected);
    assert_eq!(writer.seq(), 2);

    let mut wire = zero;
    wire.extend_from_slice(&hello_expected);
    let mut reader = ShapedReader::new(PSK);
    reader.push(&wire);
    assert_eq!(
        decode_all(&mut reader),
        vec![DecodedRecord::Zero, DecodedRecord::Data(b"hello".to_vec())]
    );
}

#[test]
fn write_chunking_matches_reference_payload_boundaries() {
    let profile = Profile::new(PSK);
    let mut writer = ShapedWriter::new(PSK, SALT).expect("writer");

    // 与参考实现一致的两次 payload：首个记录被 first_record_cap 限制。
    let data = b"ABCDEFGHIJ".repeat(60);
    let wire = writer.write_data_at(&data, 1_234_567_890).expect("encode");
    assert_eq!(wire.len(), 2397);

    let mut reader = ShapedReader::new(PSK);
    reader.push(&wire);
    let records = decode_all(&mut reader);
    assert_eq!(records.len(), 2);
    let first_len = match &records[0] {
        DecodedRecord::Data(data) => data.len(),
        DecodedRecord::Zero => panic!("不应为零块"),
    };
    let second_len = match &records[1] {
        DecodedRecord::Data(data) => data.len(),
        DecodedRecord::Zero => panic!("不应为零块"),
    };
    assert_eq!((first_len, second_len), (353, 247));
    assert_eq!(first_len, profile.first_record_cap);

    let mut joined = Vec::new();
    for record in records {
        if let DecodedRecord::Data(data) = record {
            joined.extend_from_slice(&data);
        }
    }
    assert_eq!(joined, data);
}

#[test]
fn writer_reader_roundtrip_multiple_sizes() {
    for payload_len in [0usize, 1, 5, 64, 353, 700, 1403, 4096, 0xffff] {
        let payload: Vec<u8> = (0..payload_len)
            .map(|index| (index as u8).wrapping_mul(31))
            .collect();
        let mut writer = ShapedWriter::new(PSK, SALT).expect("writer");
        let wire = writer.write_data_at(&payload, 1000).expect("encode");
        if payload.is_empty() {
            assert!(wire.is_empty());
            continue;
        }
        let mut reader = ShapedReader::new(PSK);
        reader.push(&wire);
        let records = decode_all(&mut reader);
        let mut joined = Vec::new();
        for record in records {
            match record {
                DecodedRecord::Data(data) => joined.extend_from_slice(&data),
                DecodedRecord::Zero => panic!("不应为零块"),
            }
        }
        assert_eq!(joined, payload, "payload_len={payload_len}");
    }
}

#[test]
fn zero_chunk_roundtrip_after_multiple_records() {
    let mut writer = ShapedWriter::new(PSK, SALT).expect("writer");
    let mut wire = writer.write_data_at(b"hello", 1).expect("hello");
    wire.extend_from_slice(&writer.write_data_at(b"world", 2).expect("world"));
    wire.extend_from_slice(&writer.write_zero_chunk_at(3).expect("zero"));

    let mut reader = ShapedReader::new(PSK);
    reader.push(&wire);
    assert_eq!(
        decode_all(&mut reader),
        vec![
            DecodedRecord::Data(b"hello".to_vec()),
            DecodedRecord::Data(b"world".to_vec()),
            DecodedRecord::Zero,
        ]
    );
}

#[test]
fn tampered_record_is_rejected() {
    let mut writer = ShapedWriter::new(PSK, SALT).expect("writer");
    let mut record = writer.make_record(b"hello").expect("encode");
    let last = record.len() - 1;
    record[last] ^= 1;

    let mut reader = ShapedReader::new(PSK);
    reader.push(&record);
    let error = reader.next_record().expect_err("篡改必须失败");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn packet_mode_emits_one_record_and_advances_chunk_state() {
    let mut writer = ShapedWriter::new(PSK, SALT).expect("writer");
    let first = writer.write_packet_at(b"p", 10).expect("packet");
    let second = writer.write_packet_at(b"q", 10).expect("packet");
    assert_eq!(writer.seq(), 2);

    let mut wire = first;
    wire.extend_from_slice(&second);
    let mut reader = ShapedReader::new(PSK);
    reader.push(&wire);
    assert_eq!(
        decode_all(&mut reader),
        vec![
            DecodedRecord::Data(b"p".to_vec()),
            DecodedRecord::Data(b"q".to_vec()),
        ]
    );
}

#[test]
fn mode_names_match_upstream() {
    assert_eq!(Mode::parse("").expect("default"), Mode::Default);
    assert_eq!(Mode::parse("default").expect("default"), Mode::Default);
    assert_eq!(Mode::parse("unshaped").expect("unshaped"), Mode::Unshaped);
    assert_eq!(
        Mode::parse("unsafe-raw").expect("unsafe-raw"),
        Mode::UnsafeRaw
    );
    assert!(Mode::parse("other").is_err());
    assert_eq!(Mode::Default.as_str(), "default");
}
