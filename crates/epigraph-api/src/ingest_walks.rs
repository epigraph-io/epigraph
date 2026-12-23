//! Which document walks the write twins run at once (`routes::mcp_write_twins`,
//! backlog fff61b9e): at most a fixed number in all, and at most one per
//! author.
//!
//! The total bounds the request-pool connections walks hold. The rule per
//! author keeps one caller from holding all of them, which takes no bad
//! intent: a client that drops a request and sends the document again would
//! otherwise run it twice, and the first walk goes on without its client.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

/// The walks in flight. A clone shares them.
#[derive(Clone)]
pub struct IngestWalks {
    permits: Arc<Semaphore>,
    authors: Arc<Mutex<HashSet<Uuid>>>,
}

/// Why a walk may not start now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkRefused {
    /// This author already has a walk in flight.
    AuthorBusy,
    /// As many walks are in flight as may be, none of them this author's.
    Full,
}

/// One walk in flight. Dropping it, a panic included, ends the walk's claim on
/// its author and on the total.
#[must_use = "the walk stops counting when this is dropped"]
pub struct WalkPermit {
    _author: AuthorSlot,
    _permit: OwnedSemaphorePermit,
}

/// `author`'s entry in the set, removed on drop.
struct AuthorSlot {
    author: Uuid,
    authors: Arc<Mutex<HashSet<Uuid>>>,
}

impl Drop for AuthorSlot {
    fn drop(&mut self) {
        lock(&self.authors).remove(&self.author);
    }
}

/// The set is whole after any panic (each use is one insert or one remove), so
/// a poisoned lock is still good.
fn lock(authors: &Mutex<HashSet<Uuid>>) -> MutexGuard<'_, HashSet<Uuid>> {
    authors.lock().unwrap_or_else(PoisonError::into_inner)
}

impl IngestWalks {
    /// At most `limit` walks at once.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(limit.min(Semaphore::MAX_PERMITS))),
            authors: Arc::default(),
        }
    }

    /// Start a walk for `author`, or say why not. It never waits.
    ///
    /// # Errors
    /// [`WalkRefused::AuthorBusy`] while a walk of `author`'s is in flight;
    /// otherwise [`WalkRefused::Full`] when no permit is left.
    pub fn try_start(&self, author: Uuid) -> Result<WalkPermit, WalkRefused> {
        if !lock(&self.authors).insert(author) {
            return Err(WalkRefused::AuthorBusy);
        }
        // Built before the permit is asked for: a refusal below drops it.
        let slot = AuthorSlot {
            author,
            authors: Arc::clone(&self.authors),
        };
        let permit = Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| WalkRefused::Full)?;
        Ok(WalkPermit {
            _author: slot,
            _permit: permit,
        })
    }

    /// How many more walks may start now.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every way out of a walk frees its author: the end of the walk, a panic
    /// in it, and a refusal for the total (which must not leave the refused
    /// author marked busy for good).
    #[test]
    fn an_author_is_free_again_however_its_walk_ended() {
        let walks = IngestWalks::new(1);
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));

        let held = walks.try_start(a).expect("the first walk");
        assert_eq!(walks.try_start(a).err(), Some(WalkRefused::AuthorBusy));
        assert_eq!(walks.try_start(b).err(), Some(WalkRefused::Full));
        drop(held);

        let shared = walks.clone();
        std::thread::spawn(move || {
            let _held = shared.try_start(b).expect("b was refused, not marked busy");
            panic!("the walk fails");
        })
        .join()
        .expect_err("the walk panicked");

        assert_eq!(walks.available_permits(), 1);
        drop(walks.try_start(b).expect("b is free after its panic"));
        drop(walks.try_start(a).expect("a is free"));
    }
}
