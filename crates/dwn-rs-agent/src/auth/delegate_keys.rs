//! Seam for clearing cached delegate decryption keys when a session ends.

/// Clears delegate decryption keys cached outside the vault.
pub trait DelegateKeyCleaner: Send + Sync + 'static {
    fn clear_delegate_decryption_keys(&self, delegate_did: &str);

    /// Clears every cached delegate decryption key.
    fn clear_all_delegate_decryption_keys(&self) {}
}

impl<T: DelegateKeyCleaner + ?Sized> DelegateKeyCleaner for std::sync::Arc<T> {
    fn clear_delegate_decryption_keys(&self, delegate_did: &str) {
        (**self).clear_delegate_decryption_keys(delegate_did);
    }

    fn clear_all_delegate_decryption_keys(&self) {
        (**self).clear_all_delegate_decryption_keys();
    }
}

/// Default cleaner used while no delegate-key cache exists.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopDelegateKeyCleaner;

impl DelegateKeyCleaner for NoopDelegateKeyCleaner {
    fn clear_delegate_decryption_keys(&self, _delegate_did: &str) {}
}
