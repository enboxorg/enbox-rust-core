//! Injectable sync control for a session lifetime.
//!
//! Implementations receive the complete binding — connected DID, optional
//! delegate, and lifetime generation — so a delayed action for an old delegate
//! cannot park or resume its replacement. Parking stops repeated intake and
//! retries while preserving durable progress for explicit reapproval.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use super::SessionError;

pub type SessionSyncFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, SessionError>> + Send + 'a>>;

/// The identity/delegate/lifetime a sync action targets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SessionSyncBinding {
    pub connected_did: String,
    pub delegate_did: Option<String>,
    pub generation: u64,
}

/// Host-injected sync lifecycle control.
pub trait SessionSyncControl: Send + Sync {
    /// Stop or settle work owned by this binding. Repeated calls are safe.
    fn stop<'a>(&'a self, binding: SessionSyncBinding) -> SessionSyncFuture<'a, ()>;

    /// Park delegated intake for a confirmed caller decision. Repeated calls
    /// are safe; a stale binding is rejected without touching its replacement.
    fn park<'a>(&'a self, binding: SessionSyncBinding) -> SessionSyncFuture<'a, ()>;

    /// Re-enable a current, explicitly reapproved binding.
    fn resume<'a>(&'a self, binding: SessionSyncBinding) -> SessionSyncFuture<'a, ()>;

    /// Explicitly refresh/re-enable the current registration.
    fn refresh_registration<'a>(&'a self, binding: SessionSyncBinding)
        -> SessionSyncFuture<'a, ()>;
}

/// Observable state of one registered binding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemorySessionSyncState {
    pub stopped: bool,
    pub parked: bool,
    pub refreshes: u32,
}

#[derive(Clone, Debug)]
struct Registered {
    delegate_did: Option<String>,
    state: MemorySessionSyncState,
}

/// In-memory sync control for hosts and tests.
///
/// Registration is separate from session construction: a host registers the
/// binding it actually wants sync to serve and decides when that happens.
#[derive(Clone, Default)]
pub struct MemorySessionSyncControl {
    registrations: Arc<Mutex<BTreeMap<SessionSyncBinding, Registered>>>,
    retired: Arc<Mutex<BTreeSet<SessionSyncBinding>>>,
}

impl MemorySessionSyncControl {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register the binding sync should serve.
    ///
    /// A binding whose lifetime already stopped is registered stopped so a
    /// delayed startup that settles after teardown cannot begin intake.
    pub fn register(&self, binding: SessionSyncBinding) -> Result<(), SessionError> {
        // Hold the retired set across the registration insert so a concurrent
        // stop cannot mark this binding retired after the state was chosen.
        let retired_bindings = self
            .retired
            .lock()
            .map_err(|_| SessionError::LockPoisoned {
                detail: "sync retired lock poisoned".to_string(),
            })?;
        let retired = retired_bindings.contains(&binding);
        let mut registrations = self.lock()?;
        let state = if retired {
            MemorySessionSyncState {
                stopped: true,
                ..Default::default()
            }
        } else {
            MemorySessionSyncState::default()
        };
        registrations.insert(
            binding.clone(),
            Registered {
                delegate_did: binding.delegate_did,
                state,
            },
        );
        Ok(())
    }

    /// The state recorded for `binding`, if it is registered.
    pub fn state(
        &self,
        binding: &SessionSyncBinding,
    ) -> Result<Option<MemorySessionSyncState>, SessionError> {
        Ok(self
            .lock()?
            .get(binding)
            .map(|registered| registered.state.clone()))
    }

    pub fn is_parked(&self, binding: &SessionSyncBinding) -> Result<bool, SessionError> {
        Ok(self
            .lock()?
            .get(binding)
            .is_some_and(|registered| registered.state.parked))
    }

    fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<SessionSyncBinding, Registered>>, SessionError>
    {
        self.registrations
            .lock()
            .map_err(|_| SessionError::LockPoisoned {
                detail: "sync registration lock poisoned".to_string(),
            })
    }

    fn update(
        &self,
        binding: &SessionSyncBinding,
        operation: &'static str,
        update: impl FnOnce(&mut MemorySessionSyncState),
    ) -> Result<(), SessionError> {
        let mut registrations = self.lock()?;
        let Some(registered) = registrations.get_mut(binding) else {
            return Err(SessionError::StaleBinding {
                detail: format!(
                    "{operation} targets an unregistered lifetime for '{}'",
                    binding.connected_did
                ),
            });
        };
        if registered.delegate_did != binding.delegate_did {
            return Err(SessionError::StaleBinding {
                detail: format!(
                    "{operation} targets a stale delegate for '{}'",
                    binding.connected_did
                ),
            });
        }
        update(&mut registered.state);
        Ok(())
    }
}

impl SessionSyncControl for MemorySessionSyncControl {
    fn stop<'a>(&'a self, binding: SessionSyncBinding) -> SessionSyncFuture<'a, ()> {
        Box::pin(async move {
            // Record the retired lifetime even when nothing was registered yet,
            // so a delayed startup for it cannot begin intake later.
            self.retired
                .lock()
                .map_err(|_| SessionError::LockPoisoned {
                    detail: "sync retired lock poisoned".to_string(),
                })?
                .insert(binding.clone());
            let mut registrations = self.lock()?;
            if let Some(registered) = registrations.get_mut(&binding) {
                if registered.delegate_did == binding.delegate_did {
                    registered.state.stopped = true;
                }
            }
            Ok(())
        })
    }

    fn park<'a>(&'a self, binding: SessionSyncBinding) -> SessionSyncFuture<'a, ()> {
        Box::pin(async move {
            self.update(&binding, "park", |state| {
                state.parked = true;
            })
        })
    }

    fn resume<'a>(&'a self, binding: SessionSyncBinding) -> SessionSyncFuture<'a, ()> {
        Box::pin(async move {
            self.update(&binding, "resume", |state| {
                state.parked = false;
            })
        })
    }

    fn refresh_registration<'a>(
        &'a self,
        binding: SessionSyncBinding,
    ) -> SessionSyncFuture<'a, ()> {
        Box::pin(async move {
            self.update(&binding, "refresh registration", |state| {
                state.refreshes = state.refreshes.saturating_add(1);
            })
        })
    }
}

impl std::fmt::Debug for MemorySessionSyncControl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemorySessionSyncControl")
            .field(
                "registrations",
                &self.registrations.lock().map(|r| r.len()).unwrap_or(0),
            )
            .finish()
    }
}
