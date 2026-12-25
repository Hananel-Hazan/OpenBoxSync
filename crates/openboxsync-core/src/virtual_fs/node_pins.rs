//! Reference-counted protection that keeps virtual nodes in active use out of metadata eviction.
//!
//! Guards release through a plain `std` mutex, so they can be held across `.await` points and
//! dropped without re-locking the metadata table.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Debug, Default)]
pub(super) struct PinCounts {
    nodes: HashMap<u64, usize>,
    listings: HashMap<u64, usize>,
}

impl PinCounts {
    /// `true` when the node itself, or the listing it belongs to, is in active use.
    pub(super) fn protects(&self, ino: u64, parent_ino: u64) -> bool {
        self.nodes.contains_key(&ino) || self.listings.contains_key(&parent_ino)
    }
}

/// Shared pin registry consulted by every metadata eviction pass.
#[derive(Debug, Clone, Default)]
pub struct NodePins(Arc<Mutex<PinCounts>>);

impl NodePins {
    /// Keeps one node (for example a folder with an open directory handle) in memory.
    #[must_use = "the node is only protected while the guard is alive"]
    pub fn pin_node(&self, ino: u64) -> NodePinGuard {
        self.pin(ino, false)
    }

    /// Keeps a folder and all of its direct children in memory while a listing is loaded and read.
    #[must_use = "the listing is only protected while the guard is alive"]
    pub fn pin_listing(&self, folder_ino: u64) -> NodePinGuard {
        self.pin(folder_ino, true)
    }

    fn pin(&self, ino: u64, listing: bool) -> NodePinGuard {
        let mut counts = self.lock();
        *counts.nodes.entry(ino).or_default() += 1;
        if listing {
            *counts.listings.entry(ino).or_default() += 1;
        }
        drop(counts);
        NodePinGuard {
            pins: self.clone(),
            ino,
            listing,
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, PinCounts> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Releases its pin on drop.
#[derive(Debug)]
pub struct NodePinGuard {
    pins: NodePins,
    ino: u64,
    listing: bool,
}

impl Drop for NodePinGuard {
    fn drop(&mut self) {
        fn release(counts: &mut HashMap<u64, usize>, ino: u64) {
            if let Some(n) = counts.get_mut(&ino) {
                *n -= 1;
                if *n == 0 {
                    counts.remove(&ino);
                }
            }
        }
        let mut counts = self.pins.lock();
        release(&mut counts.nodes, self.ino);
        if self.listing {
            release(&mut counts.listings, self.ino);
        }
    }
}
