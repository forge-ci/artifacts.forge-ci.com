use super::producer::{bind_layer, LayerScope};
use std::io::Read;

// Soldr 0.9.70 cache dag seal / inspect with default 4 MiB slices.
// A disposable signer signed the block reference over a fixture v2 digest.
// cachelib.mirror.Mirror.publish used 3 MiB chunks and [7; 32] as its test key.
const BLOCK: &[u8] = include_bytes!("soldr-fixture.json");
const FCM: &str = concat!(
    "46434d31003000000000000000400004",
    "ab02be9f60b3cbfd8ac8805a7afada3005d535c74f8dccc16bcdedb097dd1349",
    "f6dd7fec8584ad00219a447071c1fa368a1caee4d9c146083d233713ddccd2c0",
    "27179059975dd520b91fa660e46f2d163b957569f8fe2f916fb8ef2a957f54d8",
    "27dfc42229a16265610f228d06c436bfd11174601f1855741385a4a103b996ba"
);
const STRIDE: usize = 4 << 20;

fn digest(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn scope() -> LayerScope {
    LayerScope {
        repo: "forge-ci/sample".into(),
        key: "sample/immutable/layer".into(),
        branch: "main".into(),
        git_commit: "abc".into(),
        compat_key: "sample-v1".into(),
        size: STRIDE as u64 + 4,
        sha256: digest("ab02be9f60b3cbfd8ac8805a7afada3005d535c74f8dccc16bcdedb097dd1349"),
        block_id: digest("44b4fe0344ba2c8b50e5c96151aa47bc8d55078b7fc15237dd098490940f9ef4"),
        signer: digest("21d21d7c019183e4fffcb3d132c1aa7603035c55d4bb8daf09a1707ee12db584"),
        attestation_v2_sha256: digest(
            "bf987c4f10cfb2e50706b3e71e202663f65acd4c8966b9c5bcdd6398bd00cb3a",
        ),
    }
}

fn payload() -> Vec<u8> {
    let mut data: Vec<_> = (0..=255u8).cycle().take(STRIDE).collect();
    data.extend_from_slice(b"tail");
    data
}

#[test]
fn binds_real_mirror_and_soldr_layouts_and_hands_off_verified_bytes() {
    let data = payload();
    let mut reader = data.as_slice();
    let mut result = bind_layer(
        &scope(),
        &[7; 32],
        &hex::decode(FCM).unwrap(),
        BLOCK,
        &mut reader,
    )
    .unwrap();
    assert!(reader.is_empty());
    assert_eq!(
        result.pin.block_id,
        digest("44b4fe0344ba2c8b50e5c96151aa47bc8d55078b7fc15237dd098490940f9ef4")
    );
    let mut stream = result
        .observer
        .download(
            &result.pin.key,
            Some(result.pin.size),
            Some(&hex::encode(result.pin.sha256)),
        )
        .unwrap();
    for (i, chunk) in data.chunks(STRIDE).enumerate() {
        stream.push((i * STRIDE) as u64, chunk);
        let piece = result.receiver.try_recv().unwrap();
        assert_eq!(piece.index, i as u32);
        assert_eq!(&*piece.bytes, chunk);
    }
}

struct MustNotRead;
impl Read for MustNotRead {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("unauthorized layer read")
    }
}

#[test]
fn rejects_wrong_authority_and_malformed_layouts_before_touching_the_file() {
    let raw = hex::decode(FCM).unwrap();
    let scope = scope();
    let reject = |s: &LayerScope, m: &[u8], b: &[u8]| {
        assert!(bind_layer(s, &[7; 32], m, b, MustNotRead).is_err())
    };
    assert!(bind_layer(&scope, &[8; 32], &raw, BLOCK, MustNotRead).is_err());
    reject(&scope, &raw[..25], BLOCK);
    for offset in [0, 8, 16, 48, 143] {
        let mut bad = raw.clone();
        bad[offset] ^= 1;
        reject(&scope, &bad, BLOCK);
    }
    for change in [
        |s: &mut LayerScope| s.repo = "other/repo".into(),
        |s: &mut LayerScope| s.branch = "other".into(),
        |s: &mut LayerScope| s.git_commit = "other".into(),
        |s: &mut LayerScope| s.compat_key = "other".into(),
        |s: &mut LayerScope| s.block_id[0] ^= 1,
        |s: &mut LayerScope| s.signer[0] ^= 1,
        |s: &mut LayerScope| s.attestation_v2_sha256[0] ^= 1,
        |s: &mut LayerScope| s.size += 1,
        |s: &mut LayerScope| s.sha256[0] ^= 1,
    ] {
        let mut altered = scope.clone();
        change(&mut altered);
        reject(&altered, &raw, BLOCK);
    }
    let block: serde_json::Value = serde_json::from_slice(BLOCK).unwrap();
    for path in [
        "/block_id",
        "/header/toolchain_hash",
        "/manifest/chunks/0/blake3",
        "/manifest/chunks/1/raw_blake3",
        "/attestations/0/signature_hex",
    ] {
        let mut altered = block.clone();
        let len = altered.pointer(path).unwrap().as_str().unwrap().len();
        *altered.pointer_mut(path).unwrap() = serde_json::json!("0".repeat(len.max(1)));
        reject(&scope, &raw, &serde_json::to_vec(&altered).unwrap());
    }
    let mut altered = block.clone();
    altered["attestations"] = serde_json::json!([]);
    reject(&scope, &raw, &serde_json::to_vec(&altered).unwrap());
    altered["attestations"] =
        serde_json::json!([block["attestations"][0], block["attestations"][0]]);
    reject(&scope, &raw, &serde_json::to_vec(&altered).unwrap());
}

#[test]
fn rejects_changed_truncated_extended_and_inconsistent_layer_data() {
    let mut bytes = payload();
    let mut raw = hex::decode(FCM).unwrap();
    let reject =
        |data: &[u8], m: &[u8]| assert!(bind_layer(&scope(), &[7; 32], m, BLOCK, data).is_err());
    reject(&bytes[..STRIDE + 2], &raw);
    bytes.push(1);
    reject(&bytes, &raw);
    bytes.pop();
    bytes[STRIDE - 1] ^= 1;
    reject(&bytes, &raw);
    bytes[STRIDE - 1] ^= 1;
    // A correctly authenticated manifest with an incorrect mirror chunk digest.
    raw[48] ^= 1;
    let (body, tag) = raw.split_at_mut(112);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[7; 32]);
    tag.copy_from_slice(ring::hmac::sign(&key, body).as_ref());
    reject(&bytes, &raw);
    // Correct chunks with a signed whole-layer digest inconsistent with the bytes.
    let mut scope = scope();
    scope.sha256[0] ^= 1;
    raw[48] ^= 1;
    raw[16] ^= 1;
    let (body, tag) = raw.split_at_mut(112);
    tag.copy_from_slice(ring::hmac::sign(&key, body).as_ref());
    assert!(bind_layer(&scope, &[7; 32], &raw, BLOCK, bytes.as_slice()).is_err());
}
