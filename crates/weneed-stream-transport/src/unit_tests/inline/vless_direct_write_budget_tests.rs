// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn direct_record() -> Vec<u8> {
    let length = 16_401u16;
    let mut record = vec![23, 3, 3];
    record.extend_from_slice(&length.to_be_bytes());
    record.resize(5 + usize::from(length), 0x6c);
    record
}

#[test]
fn direct_budget_respects_a_small_carrier_and_retries_the_original_prefix() {
    for mode in [XorMode::Native, XorMode::XorPublic, XorMode::Random] {
        let (client, server, _) = one_rtt_pair(mode);
        let mut sender =
            EncryptedVlessStream::new(ScriptedWriter::partial(113, None), client).expect("writer");
        sender.write_all(b"framed").expect("before switch");
        sender.flush().expect("flush barrier");
        sender.enter_direct_write().expect("commit");
        let input = direct_record();
        assert_eq!(sender.write_limit(Some(16_375)), 16_375);
        assert_eq!(sender.write_limit(Some(0)), 1);
        let blocked = sender.get_ref().calls + 2;
        sender.get_mut().block_on_call = Some(blocked);
        assert_eq!(
            sender
                .write_for_carrier(&input, Some(16_375))
                .expect_err("partial write")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(sender.write_limit(Some(8)), 16_375);
        let n = sender
            .write_for_carrier(&input, Some(8))
            .expect("pending prefix");
        assert_eq!(n, 16_375);
        assert_eq!(sender.write_limit(Some(8)), 8);
        sender.write_all(&input[n..]).expect("suffix");
        let mut peer =
            EncryptedVlessStream::new(sender.get_ref().bytes.as_slice(), server).expect("reader");
        let mut pre = [0; 6];
        peer.read_exact(&mut pre).expect("authenticated data");
        assert_eq!(&pre, b"framed");
        peer.enter_direct_read().expect("reader direct");
        let mut got = Vec::new();
        peer.read_to_end(&mut got).expect("wire equality");
        assert_eq!(got, input);
    }
}

#[test]
fn direct_budget_without_outer_framing_accepts_one_complete_nested_record() {
    let (client, _, _) = one_rtt_pair(XorMode::Native);
    let mut sender = EncryptedVlessStream::new(Vec::new(), client).expect("writer");
    assert_eq!(sender.write_limit(None), MAX_RECORD_PLAINTEXT_LEN);
    sender.enter_direct_write().expect("switch");
    let input = direct_record();
    assert_eq!(sender.write(&input).expect("single write"), input.len());
    assert_eq!(sender.get_ref(), &input);
    assert!(sender.write_limit(None) <= 18_437);
}
