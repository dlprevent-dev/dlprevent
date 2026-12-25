//! Places for content checks. A check opens a file a user names, and that
//! open can hang for as long as the user likes (an oplock nobody gives up).
//! With one pool for everyone, four such files stopped the checks of the
//! whole machine; so every account has its own places.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Per account. Every check may hold tens of megabytes.
const PER_ACCOUNT: usize = 4;
/// On the whole machine.
// ponytail: four accounts that block all their places still stop the rest;
// a deadline on the open itself (CancelSynchronousIo) if that is ever seen.
const IN_ALL: usize = 16;

pub struct Slots {
    all: Arc<Semaphore>,
    accounts: Mutex<HashMap<String, Arc<Semaphore>>>,
}

/// A taken place; free again once dropped.
pub struct Place(
    #[allow(dead_code)] OwnedSemaphorePermit,
    #[allow(dead_code)] OwnedSemaphorePermit,
);

impl Default for Slots {
    fn default() -> Self {
        Slots {
            all: Arc::new(Semaphore::new(IN_ALL)),
            accounts: Mutex::default(),
        }
    }
}

impl Slots {
    /// Wait for a place for `account`. Its own places first: whoever waits
    /// for those must not hold one of the machine's meanwhile.
    pub async fn take(&self, account: &str) -> Option<Place> {
        let own = self
            .accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(account.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(PER_ACCOUNT)))
            .clone();
        let own = own.acquire_owned().await.ok()?;
        Some(Place(own, self.all.clone().acquire_owned().await.ok()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn one_account_cannot_take_the_places_of_the_others() {
        let slots = Slots::default();
        let mut stuck = Vec::new();
        for _ in 0..PER_ACCOUNT {
            stuck.push(slots.take("S-1-5-21-1").await.unwrap());
        }
        let wait = Duration::from_millis(50);
        assert!(tokio::time::timeout(wait, slots.take("S-1-5-21-1"))
            .await
            .is_err());
        assert!(tokio::time::timeout(wait, slots.take("S-1-5-21-2"))
            .await
            .is_ok());
        stuck.pop();
        assert!(tokio::time::timeout(wait, slots.take("S-1-5-21-1"))
            .await
            .is_ok());
    }
}
