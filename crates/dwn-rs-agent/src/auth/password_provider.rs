//! Host-supplied password acquisition for vault unlock and creation.
//!
//! Rust defines the provider contract only; terminal prompts, environment
//! variables, keychains, and biometric gates stay with the host application.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub type PasswordProviderFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, PasswordProviderError>> + Send + 'a>>;

/// Why the auth layer needs a password from the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordReason {
    /// First launch: the vault is being initialized.
    Create,
    /// Existing vault: the password unlocks it.
    Unlock,
}

/// Context passed to a [`PasswordProvider`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordContext {
    pub reason: PasswordReason,
}

/// Password acquisition failure.
///
/// Only [`Self::Unavailable`] lets a [`PasswordProviderChain`] advance to the
/// next provider; [`Self::Failed`] stops the chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PasswordProviderError {
    #[error("PasswordProviderUnavailable: {detail}")]
    Unavailable { detail: String },
    #[error("PasswordProviderFailed: {detail}")]
    Failed { detail: String },
}

impl PasswordProviderError {
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::Unavailable {
            detail: detail.into(),
        }
    }

    pub fn failed(detail: impl Into<String>) -> Self {
        Self::Failed {
            detail: detail.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Unavailable { .. } => "PasswordProviderUnavailable",
            Self::Failed { .. } => "PasswordProviderFailed",
        }
    }
}

/// Host-supplied strategy for obtaining a vault password.
pub trait PasswordProvider: Send + Sync + 'static {
    fn get_password<'a>(&'a self, context: PasswordContext) -> PasswordProviderFuture<'a, String>;
}

impl<T: PasswordProvider + ?Sized> PasswordProvider for Arc<T> {
    fn get_password<'a>(&'a self, context: PasswordContext) -> PasswordProviderFuture<'a, String> {
        (**self).get_password(context)
    }
}

/// Tries providers in order. Only an unavailable provider falls through; any
/// other failure stops the chain.
pub struct PasswordProviderChain {
    providers: Vec<Arc<dyn PasswordProvider>>,
}

impl PasswordProviderChain {
    pub fn new(providers: Vec<Arc<dyn PasswordProvider>>) -> Result<Self, PasswordProviderError> {
        if providers.is_empty() {
            return Err(PasswordProviderError::failed(
                "PasswordProvider.chain: at least one provider is required.",
            ));
        }
        Ok(Self { providers })
    }
}

impl fmt::Debug for PasswordProviderChain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordProviderChain")
            .field("providers", &self.providers.len())
            .finish()
    }
}

impl PasswordProvider for PasswordProviderChain {
    fn get_password<'a>(&'a self, context: PasswordContext) -> PasswordProviderFuture<'a, String> {
        Box::pin(async move {
            let mut last_unavailable = None;
            for provider in &self.providers {
                match provider.get_password(context).await {
                    Ok(password) => return Ok(password),
                    Err(PasswordProviderError::Unavailable { detail }) => {
                        last_unavailable = Some(PasswordProviderError::unavailable(detail));
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(last_unavailable.unwrap_or_else(|| {
                PasswordProviderError::unavailable("all password providers are unavailable")
            }))
        })
    }
}

/// Adapts an async callback to a [`PasswordProvider`].
pub struct CallbackPasswordProvider<F> {
    callback: F,
}

impl<F> fmt::Debug for CallbackPasswordProvider<F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CallbackPasswordProvider")
    }
}

pub fn from_callback<F, Fut>(callback: F) -> CallbackPasswordProvider<F>
where
    F: Fn(PasswordContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<String, PasswordProviderError>> + Send + 'static,
{
    CallbackPasswordProvider { callback }
}

impl<F, Fut> PasswordProvider for CallbackPasswordProvider<F>
where
    F: Fn(PasswordContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<String, PasswordProviderError>> + Send + 'static,
{
    fn get_password<'a>(&'a self, context: PasswordContext) -> PasswordProviderFuture<'a, String> {
        Box::pin((self.callback)(context))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(result: Result<String, PasswordProviderError>) -> Arc<dyn PasswordProvider> {
        Arc::new(from_callback(move |_| {
            let result = result.clone();
            async move { result }
        }))
    }

    #[tokio::test]
    async fn chain_falls_through_only_on_unavailable() {
        let chain = PasswordProviderChain::new(vec![
            provider(Err(PasswordProviderError::unavailable("no tty"))),
            provider(Ok("from-second".to_string())),
        ])
        .unwrap();
        let password = chain
            .get_password(PasswordContext {
                reason: PasswordReason::Unlock,
            })
            .await
            .unwrap();
        assert_eq!(password, "from-second");
    }

    #[tokio::test]
    async fn chain_stops_on_a_hard_failure() {
        let chain = PasswordProviderChain::new(vec![
            provider(Err(PasswordProviderError::failed("cancelled"))),
            provider(Ok("from-second".to_string())),
        ])
        .unwrap();
        let error = chain
            .get_password(PasswordContext {
                reason: PasswordReason::Create,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "PasswordProviderFailed");
        assert_eq!(error, PasswordProviderError::failed("cancelled"));
    }

    #[tokio::test]
    async fn chain_rejects_zero_providers() {
        let error = PasswordProviderChain::new(Vec::new()).unwrap_err();
        assert_eq!(error.code(), "PasswordProviderFailed");
    }

    #[tokio::test]
    async fn chain_returns_last_unavailable_when_all_fail_to_advance() {
        let chain = PasswordProviderChain::new(vec![
            provider(Err(PasswordProviderError::unavailable("first"))),
            provider(Err(PasswordProviderError::unavailable("second"))),
        ])
        .unwrap();
        let error = chain
            .get_password(PasswordContext {
                reason: PasswordReason::Unlock,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "PasswordProviderUnavailable");
        assert_eq!(error, PasswordProviderError::unavailable("second"));
    }

    #[tokio::test]
    async fn callback_receives_the_request_context() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let callback = from_callback(move |context| {
            recorded.lock().unwrap().push(context.reason);
            async move { Ok("secret".to_string()) }
        });
        let context = PasswordContext {
            reason: PasswordReason::Create,
        };
        assert_eq!(callback.get_password(context).await.unwrap(), "secret");
        assert_eq!(*seen.lock().unwrap(), vec![PasswordReason::Create]);
    }
}
