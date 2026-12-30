//! Optional in-process handoff to a supervisor of one isolated trust domain.
//! Never construct a pin from a job, HTTP request or the bytes being observed.
//! No path or handle to a writable spool entry crosses this boundary.

pub mod producer;

use std::{io, sync::Arc};

use serde::Deserialize;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

const MAX_STRIDE: usize = 4 << 20;
const MAX_PIECES: usize = 65536;

/// Independent supervisor authorization for one encoded artifact and Soldr block.
/// The receiver belongs exclusively to this mapping.
#[derive(Clone)]
pub struct ArtifactPin {
    pub repo: String,
    pub key: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub block_id: [u8; 32],
}

/// A complete raw Soldr piece, including when the artifact itself is compressed.
pub struct VerifiedPiece {
    pub index: u32,
    pub bytes: Box<[u8]>,
}

struct Mapping {
    key: String,
    sha256: String,
    size: u64,
    stride: usize,
    hashes: Vec<[u8; 32]>,
    tx: mpsc::Sender<VerifiedPiece>,
    active: Arc<Semaphore>,
}

#[derive(Clone)]
pub struct PieceObserver(Arc<Mapping>);

#[derive(Deserialize)]
struct Header {
    schema_version: u32,
    repo: String,
    chunks_merkle_root: String,
}

impl PieceObserver {
    /// Bind the exact compact Soldr v1 header bytes and ordered raw BLAKE3 hashes
    /// to a pin. The supervisor must check the block's signer and repository
    /// permissions before installing this observer on an isolated daemon.
    pub fn new(
        pin: ArtifactPin,
        canonical_header: &str,
        stride: usize,
        hashes: Vec<[u8; 32]>,
    ) -> io::Result<(Self, mpsc::Receiver<VerifiedPiece>)> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid Soldr piece mapping");
        if !(1..=MAX_STRIDE).contains(&stride)
            || hashes.is_empty()
            || hashes.len() > MAX_PIECES
            || pin.size.div_ceil(stride as u64) != hashes.len() as u64
            || canonical_header.len() > 64 * 1024
            || pin.repo.trim().is_empty()
            || forge_artifacts_core::validate_artifact_key(&pin.key)
                .ok()
                .as_ref()
                != Some(&pin.key)
        {
            return Err(invalid());
        }
        let id = blake3::Hasher::new()
            .update(b"soldr-cache-block-v1\0")
            .update(canonical_header.as_bytes())
            .finalize();
        if id.as_bytes() != &pin.block_id {
            return Err(invalid());
        }
        let header: Header = serde_json::from_str(canonical_header).map_err(|_| invalid())?;
        // Soldr cache_dag::ChunkManifest::merkle_root. For raw slices the
        // wire and raw lengths and digests coincide. Rebuild both fields.
        let mut root = blake3::Hasher::new();
        root.update(b"soldr-chunk-merkle-v1\0")
            .update(&(stride as u64).to_le_bytes());
        for (i, digest) in hashes.iter().enumerate() {
            let len = (pin.size - i as u64 * stride as u64).min(stride as u64);
            let hash = blake3::Hash::from(*digest).to_hex();
            root.update(&(i as u32).to_le_bytes())
                .update(hash.as_bytes())
                .update(&[0])
                .update(hash.as_bytes())
                .update(&[0])
                .update(&len.to_le_bytes())
                .update(&len.to_le_bytes());
        }
        if header.schema_version != 1
            || header.repo != pin.repo
            || header.chunks_merkle_root != root.finalize().to_hex().as_str()
        {
            return Err(invalid());
        }
        let (tx, rx) = mpsc::channel(2);
        Ok((
            Self(Arc::new(Mapping {
                key: pin.key,
                sha256: hex::encode(pin.sha256),
                size: pin.size,
                stride,
                hashes,
                tx,
                active: Arc::new(Semaphore::new(1)),
            })),
            rx,
        ))
    }

    pub(crate) fn download(
        &self,
        key: &str,
        size: Option<u64>,
        sha256: Option<&str>,
    ) -> Option<Transfer> {
        if !self.0.sha256.eq_ignore_ascii_case(sha256?) {
            return None;
        }
        self.stream(key, size)
    }

    pub(crate) fn stream(&self, key: &str, size: Option<u64>) -> Option<Transfer> {
        if self.0.key != key || size != Some(self.0.size) || self.0.tx.is_closed() {
            return None;
        }
        let permit = self.0.active.clone().try_acquire_owned().ok()?;
        Some(Transfer {
            map: self.0.clone(),
            _permit: permit,
            index: 0,
            buffer: Vec::new(),
        })
    }
}

/// One bounded assembly buffer. Cancellation and failure simply drop it.
pub(crate) struct Transfer {
    map: Arc<Mapping>,
    _permit: OwnedSemaphorePermit,
    index: usize,
    buffer: Vec<u8>,
}

impl Transfer {
    pub(crate) fn push(&mut self, offset: u64, mut data: &[u8]) {
        let map = &self.map;
        if self.index == map.hashes.len() || map.tx.is_closed() {
            return;
        }
        // An ignored Range request or changed ETag rewinds the writer. Drop
        // only the unfinished piece and skip the previously delivered prefix.
        if offset == 0 {
            self.buffer.clear();
        }
        let next = self.index as u64 * map.stride as u64 + self.buffer.len() as u64;
        if offset > next {
            self.index = map.hashes.len();
            return;
        }
        let skip = (next - offset).min(data.len() as u64) as usize;
        data = &data[skip..];
        while !data.is_empty() && self.index < map.hashes.len() {
            let start = self.index as u64 * map.stride as u64;
            let len = (map.size - start).min(map.stride as u64) as usize;
            let take = data.len().min(len - self.buffer.len());
            if self.buffer.capacity() == 0 {
                self.buffer.reserve_exact(len);
            }
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buffer.len() == len {
                if blake3::hash(&self.buffer).as_bytes() != &map.hashes[self.index] {
                    self.index = map.hashes.len();
                    return;
                }
                let piece = VerifiedPiece {
                    index: self.index as u32,
                    bytes: std::mem::take(&mut self.buffer).into_boxed_slice(),
                };
                if map.tx.try_send(piece).is_err() {
                    // A slow or absent consumer must never pace normal transfers.
                    self.index = map.hashes.len();
                    return;
                }
                self.index += 1;
            }
        }
    }
}

#[cfg(test)]
mod producer_tests;
