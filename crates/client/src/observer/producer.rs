//! Trusted producer boundary between an FCM1 mirror and an attested raw Soldr block.
//! This is a synchronous, opt-in verification pass over a single immutable full layer.

use std::io::{self, Read};

use ring::{hmac, signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use super::{ArtifactPin, PieceObserver, VerifiedPiece, MAX_PIECES, MAX_STRIDE};

/// Independently authorized by the supervisor for exactly one full layer.
/// Never take these fields from job data or from the block being checked.
#[derive(Clone)]
pub struct LayerScope {
    pub repo: String,
    pub branch: String,
    pub git_commit: String,
    pub compat_key: String,
    pub key: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub block_id: [u8; 32],
    pub signer: [u8; 32],
    /// Digest of the v2 evidence already approved under the supervisor's policy.
    pub attestation_v2_sha256: [u8; 32],
}

/// Retain within the scope for which the supervisor authorized the input.
pub struct VerifiedLayer {
    pub pin: ArtifactPin,
    pub observer: PieceObserver,
    pub receiver: mpsc::Receiver<VerifiedPiece>,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid full-layer binding")
}

const MAX_METADATA: usize = 16 << 20;

// forge-ci/cache cachelib/mirror.py _HEADER = >4sIQ32s. The HMAC covers
// the fixed header and ordered SHA-256 digest table, excluding the final tag.
fn verify_mirror<'a>(scope: &LayerScope, key: &[u8], raw: &'a [u8]) -> io::Result<(u32, &'a [u8])> {
    if key.len() < 32 || !(48 + 32..=MAX_METADATA).contains(&raw.len()) {
        return Err(invalid());
    }
    let (body, tag) = raw.split_at(raw.len() - 32);
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, key), body, tag).map_err(|_| invalid())?;
    let stride = u32::from_be_bytes(body[4..8].try_into().map_err(|_| invalid())?);
    if &body[..4] != b"FCM1"
        || !(1..=256 << 20).contains(&stride)
        || body[8..16] != scope.size.to_be_bytes()
        || body[16..48] != scope.sha256
        || !(body.len() - 48).is_multiple_of(32)
        || scope.size.div_ceil(u64::from(stride)) != ((body.len() - 48) / 32) as u64
    {
        return Err(invalid());
    }
    Ok((stride, &body[48..]))
}

// Soldr hashes compact JSON in declaration order. Do not serialize a sorted
// JSON map here. Reject schema changes until the wire contract is reviewed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderV1 {
    schema_version: u32,
    parent_block_ids: Vec<String>,
    compat_key: String,
    repo: String,
    branch: String,
    git_commit: String,
    git_tree_id: String,
    toolchain_hash: String,
    target_triple: String,
    profile: String,
    build_dir_layout: String,
    lockfile_hash: String,
    feature_set: String,
    dylint_driver_abi: String,
    codegen_env: String,
    chunks_merkle_root: String,
    tree_manifest_blake3: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cargo_global_cache_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Piece {
    index: u32,
    blake3: String,
    raw_blake3: String,
    raw_len: u64,
    wire_len: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    chunk_size: usize,
    chunks: Vec<Piece>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    block_id: String,
    attestation_v2_sha256: String,
    trust_tier: String,
    key_id: String,
    public_key_hex: String,
    signature_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Block {
    block_id: String,
    header: HeaderV1,
    manifest: Manifest,
    attestations: [Attestation; 1],
}

fn verify_block(scope: &LayerScope, block: &Block) -> io::Result<VerifiedLayer> {
    let header = &block.header;
    let att = &block.attestations[0];
    let stride = block.manifest.chunk_size;
    let chunks = &block.manifest.chunks;
    let context = [
        &scope.repo,
        &scope.branch,
        &scope.git_commit,
        &scope.compat_key,
    ];
    if context.iter().any(|v| v.trim().is_empty())
        || header.repo != scope.repo
        || header.branch != scope.branch
        || header.git_commit != scope.git_commit
        || header.compat_key != scope.compat_key
        || !matches!(header.build_dir_layout.as_str(), "classic" | "new_layout")
        || !(1..=MAX_STRIDE).contains(&stride)
        || chunks.len() > MAX_PIECES
        || chunks.is_empty()
        || scope.size.div_ceil(stride as u64) != chunks.len() as u64
    {
        return Err(invalid());
    }
    // Trust tier is unsigned metadata. Never use it to select an authority.
    if block.block_id != hex::encode(scope.block_id)
        || att.block_id != block.block_id
        || att.attestation_v2_sha256 != hex::encode(scope.attestation_v2_sha256)
        || att.public_key_hex != hex::encode(scope.signer)
        || att.key_id != hex::encode(&Sha256::digest(scope.signer)[..8])
        || !matches!(
            att.trust_tier.as_str(),
            "developer_signed" | "fleet_attested"
        )
    {
        return Err(invalid());
    }
    let msg = format!(
        "soldr-cache-block-attest-v1\0{}\0{}",
        att.block_id, att.attestation_v2_sha256
    );
    let mut sig = [0; 64];
    hex::decode_to_slice(&att.signature_hex, &mut sig).map_err(|_| invalid())?;
    signature::UnparsedPublicKey::new(&signature::ED25519, scope.signer)
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| invalid())?;

    let mut hashes = Vec::with_capacity(chunks.len());
    for (i, p) in chunks.iter().enumerate() {
        let len = (scope.size - i as u64 * stride as u64).min(stride as u64);
        let mut digest = [0; 32];
        hex::decode_to_slice(&p.blake3, &mut digest).map_err(|_| invalid())?;
        if p.index as usize != i
            || p.wire_len != len
            || p.raw_len != len
            || p.blake3 != p.raw_blake3
            || p.blake3 != hex::encode(digest)
        {
            return Err(invalid());
        }
        hashes.push(digest);
    }
    let pin = ArtifactPin {
        repo: scope.repo.clone(),
        key: scope.key.clone(),
        sha256: scope.sha256,
        size: scope.size,
        block_id: scope.block_id,
    };
    let canonical = serde_json::to_string(header).map_err(|_| invalid())?;
    let (observer, receiver) = PieceObserver::new(pin.clone(), &canonical, stride, hashes)?;
    Ok(VerifiedLayer {
        pin,
        observer,
        receiver,
    })
}

/// Verify a complete encoded layer before releasing the digest-to-block binding.
/// The trusted caller supplies a domain-specific mirror key, scope, original
/// signed Soldr block JSON and a finite stream starting at offset zero. Keep
/// this work off the async runtime. No signing material or file handle is retained.
pub fn bind_layer(
    scope: &LayerScope,
    mirror_key: &[u8],
    mirror_manifest: &[u8],
    soldr_block_json: &[u8],
    mut input: impl Read,
) -> io::Result<VerifiedLayer> {
    let (mirror_stride, refs) = verify_mirror(scope, mirror_key, mirror_manifest)?;
    if soldr_block_json.len() > MAX_METADATA {
        return Err(invalid());
    }
    let block: Block = serde_json::from_slice(soldr_block_json).map_err(|_| invalid())?;
    let layer = verify_block(scope, &block)?;
    let mut whole = Sha256::new();
    let mut tree = blake3::Hasher::new();
    let mut piece = blake3::Hasher::new();
    let mut buf = vec![0; 64 * 1024];
    let stride = block.manifest.chunk_size as u64;
    let mut pos = 0u64;
    for digest in refs.as_chunks::<32>().0 {
        let end = (pos + u64::from(mirror_stride)).min(scope.size);
        let mut chunk = Sha256::new();
        while pos < end {
            let n = (end - pos).min(stride - pos % stride).min(buf.len() as u64) as usize;
            let bytes = &mut buf[..n];
            input.read_exact(bytes)?;
            whole.update(&*bytes);
            chunk.update(&*bytes);
            tree.update(bytes);
            piece.update(bytes);
            pos += n as u64;
            if pos.is_multiple_of(stride) || pos == scope.size {
                let i = ((pos - 1) / stride) as usize;
                if piece.finalize().as_bytes() != &layer.observer.0.hashes[i] {
                    return Err(invalid());
                }
                piece.reset();
            }
        }
        if &chunk.finalize()[..] != digest {
            return Err(invalid());
        }
    }
    if input.read(&mut buf[..1])? != 0
        || whole.finalize()[..] != scope.sha256
        || tree.finalize().to_hex().as_str() != block.header.tree_manifest_blake3
    {
        return Err(invalid());
    }
    Ok(layer)
}
