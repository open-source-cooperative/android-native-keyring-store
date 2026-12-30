#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum AndroidKeyringError {
    #[error(transparent)]
    JniError(#[from] jni::errors::Error),
    #[error("Java exception was thrown")]
    JavaExceptionThrow,
    #[error("{1}")]
    CorruptedData(Vec<u8>, CorruptedData),
    #[error("User authentication required but not provided")]
    UserNotAuthenticated,
    #[error("SharedPreferences commit failed to write to persistent storage")]
    CommitFailed,
    #[error(transparent)]
    KeyringError(#[from] keyring_core::Error),
}

impl From<AndroidKeyringError> for keyring_core::Error {
    fn from(value: AndroidKeyringError) -> Self {
        match value {
            AndroidKeyringError::JniError(error) => {
                keyring_core::Error::PlatformFailure(Box::new(error))
            }
            e @ AndroidKeyringError::JavaExceptionThrow => {
                keyring_core::Error::PlatformFailure(Box::new(e))
            }
            AndroidKeyringError::CorruptedData(data, error) => {
                keyring_core::Error::BadDataFormat(data, Box::new(error))
            }
            e @ AndroidKeyringError::CommitFailed => {
                keyring_core::Error::PlatformFailure(Box::new(e))
            }
            e @ AndroidKeyringError::UserNotAuthenticated => {
                keyring_core::Error::NoStorageAccess(Box::new(e))
            }
            AndroidKeyringError::KeyringError(error) => error,
        }
    }
}

pub(crate) type AndroidKeyringResult<T> = Result<T, AndroidKeyringError>;

#[derive(thiserror::Error, Debug)]
pub enum CorruptedData {
    #[error("IV length not specified on entry")]
    MissingIvLen,
    #[error("IV length in data is {actual}, but should be {expected}")]
    InvalidIvLen { actual: usize, expected: usize },
    #[error("Data is too small to contain IV and ciphertext, length = {0}")]
    DataTooSmall(usize),
    #[error("Verification of data signature/MAC failed")]
    DecryptionFailure,
}
