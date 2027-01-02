//! Command handling for the `solqrypt` binary.

use std::{
    fmt::{self, Write as _},
    fs::{self, DirBuilder, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use solqrypt_backend_fips203::MlKem768Backend;
use solqrypt_backend_fips204::{MlDsa44, MlDsa65};
use solqrypt_backend_fips205::{
    SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
    SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
    SlhDsaShake256f, SlhDsaShake256s,
};
use solqrypt_core::serialization::{Encode, expected_len};
use solqrypt_core::{
    AlgorithmId, KeyEncapsulation, ObjectKind, PrivateKey, SignatureAlgorithm, SignatureScheme,
};
use solqrypt_keystore::seal_private_key;
use zeroize::Zeroizing;

/// Usage text.
pub const USAGE: &str = "\
SolQrypt: post-quantum security toolkit for Solana

Usage: solqrypt <COMMAND>

Commands:
  algorithms                  List known algorithms and backend availability
  keygen --algorithm <NAME>   Generate a post-quantum key pair
  help                        Show this help
  version                     Show the version

Supported key generation algorithms:
  ML-DSA-65
  ML-DSA-44
  ML-KEM-768
  SLH-DSA-SHA2-128s  SLH-DSA-SHA2-128f  SLH-DSA-SHA2-192s  SLH-DSA-SHA2-192f
  SLH-DSA-SHA2-256s  SLH-DSA-SHA2-256f  SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f
  SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f

Implemented means a backend is linked. It is not a FIPS validation or certification.

Generated keys are stored in the ./keys directory.
Private keys are encrypted with a password.
";

const PUBLIC_KEY_MAGIC: &[u8; 8] = b"SQKPUB01";
const PUBLIC_KEY_FORMAT_VERSION: u16 = 1;
const MIN_PASSWORD_LENGTH: usize = 12;

static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct KeyDirectoryLock {
    path: PathBuf,
}

impl KeyDirectoryLock {
    fn acquire(final_directory: &Path) -> Result<Self, CliError> {
        let file_name = final_directory
            .file_name()
            .ok_or_else(|| CliError::Operation("Invalid key directory path".to_owned()))?;
        let lock_name = format!(".{}.lock", file_name.to_string_lossy());
        let lock_path = final_directory.with_file_name(lock_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        configure_private_file(&mut options);

        options.open(&lock_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                CliError::Operation(
                    "Key generation is already in progress or a stale lock exists".to_owned(),
                )
            } else {
                operation_io_error("Could not acquire key directory lock", &error)
            }
        })?;

        Ok(Self { path: lock_path })
    }
}

impl Drop for KeyDirectoryLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// The command line could not be understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageError;

/// Errors returned by CLI operations.
#[derive(Debug)]
pub enum CliError {
    /// The command line arguments are invalid.
    Usage(UsageError),
    /// A command failed during execution.
    Operation(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(_) => formatter.write_str("Invalid command or arguments"),
            Self::Operation(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for CliError {}

/// Runs a command and returns what should be written to standard output.
///
/// # Errors
///
/// Returns an error for invalid arguments or failed operations.
pub fn run(arguments: &[&str]) -> Result<String, CliError> {
    match arguments {
        [] | ["help" | "--help" | "-h"] => Ok(USAGE.to_owned()),
        ["version" | "--version" | "-V"] => Ok(format!("solqrypt {}\n", env!("CARGO_PKG_VERSION"))),
        ["algorithms"] => Ok(algorithm_table()),
        ["keygen", "--algorithm", "ML-KEM-768"] => generate_ml_kem_keypair(),
        ["keygen", "--algorithm", name] => {
            generate_signature_keypair(name).unwrap_or(Err(CliError::Usage(UsageError)))
        }
        _ => Err(CliError::Usage(UsageError)),
    }
}

/// Declares the signature backends linked into the CLI once, so that availability
/// reporting and key generation cannot disagree.
macro_rules! linked_signature_schemes {
    ($($scheme:ty),+ $(,)?) => {
        /// Reports whether a signature backend is linked for a parameter set.
        fn is_signature_backend_linked(algorithm: SignatureAlgorithm) -> bool {
            false $(|| algorithm == <$scheme as SignatureScheme>::ALGORITHM)+
        }

        /// Generates and stores a key pair for a linked signature algorithm name.
        /// Returns `None` when the name is not a linked signature algorithm.
        fn generate_signature_keypair(name: &str) -> Option<Result<String, CliError>> {
            $(
                if name == <$scheme as SignatureScheme>::ALGORITHM.name() {
                    return Some(generate_signature_keypair_for::<$scheme>());
                }
            )+
            None
        }
    };
}

linked_signature_schemes!(
    MlDsa65,
    MlDsa44,
    SlhDsaSha2_128s,
    SlhDsaShake128s,
    SlhDsaSha2_128f,
    SlhDsaShake128f,
    SlhDsaSha2_192s,
    SlhDsaShake192s,
    SlhDsaSha2_192f,
    SlhDsaShake192f,
    SlhDsaSha2_256s,
    SlhDsaShake256s,
    SlhDsaSha2_256f,
    SlhDsaShake256f,
);

/// Reports whether a concrete backend is linked for an algorithm.
fn is_backend_available(algorithm: AlgorithmId) -> bool {
    match algorithm {
        AlgorithmId::Signature(signature) => is_signature_backend_linked(signature),
        AlgorithmId::Kem(kem) => kem == <MlKem768Backend as KeyEncapsulation>::ALGORITHM,
    }
}

fn algorithm_table() -> String {
    let mut table =
        String::from("ALGORITHM            PUBLIC KEY  SIGNATURE  CIPHERTEXT  IMPLEMENTED\n");

    for algorithm in AlgorithmId::all() {
        let size = |object| {
            expected_len(algorithm, object).map_or_else(|| "-".to_owned(), |n| n.to_string())
        };

        let implemented = if is_backend_available(algorithm) {
            "yes"
        } else {
            "no"
        };

        let _ = writeln!(
            table,
            "{:<20} {:>10}  {:>9}  {:>10}  {}",
            algorithm.name(),
            size(ObjectKind::PublicKey),
            size(ObjectKind::Signature),
            size(ObjectKind::Ciphertext),
            implemented,
        );
    }

    table
}

fn ensure_key_directory_available(parent: &Path, algorithm: &str) -> Result<(), CliError> {
    let key_directory = parent.join(algorithm);

    match fs::symlink_metadata(&key_directory) {
        Ok(_) => Err(CliError::Operation(format!(
            "Key directory already exists for {algorithm}; refusing to overwrite it"
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(operation_io_error(
            "Could not inspect key directory",
            &error,
        )),
    }
}

fn generate_signature_keypair_for<S: SignatureScheme>() -> Result<String, CliError> {
    let name = S::ALGORITHM.name();
    ensure_key_directory_available(Path::new("keys"), name)?;

    let password = prompt_and_confirm_password()?;

    let keypair = S::generate_keypair()
        .map_err(|error| CliError::Operation(format!("{name} key generation failed: {error}")))?;

    persist_keypair(name, &keypair.public, &keypair.private, password.as_bytes())
}

fn generate_ml_kem_keypair() -> Result<String, CliError> {
    ensure_key_directory_available(Path::new("keys"), "ML-KEM-768")?;

    let password = prompt_and_confirm_password()?;

    let keypair = MlKem768Backend::generate_keypair().map_err(|error| {
        CliError::Operation(format!("ML-KEM-768 key generation failed: {error}"))
    })?;

    persist_keypair(
        "ML-KEM-768",
        &keypair.public,
        &keypair.private,
        password.as_bytes(),
    )
}

fn prompt_and_confirm_password() -> Result<Zeroizing<String>, CliError> {
    let password = Zeroizing::new(
        rpassword::prompt_password("Create keystore password: ")
            .map_err(|_| CliError::Operation("Could not read password input".to_owned()))?,
    );

    if password.len() < MIN_PASSWORD_LENGTH || password.len() > 1024 {
        return Err(CliError::Operation(format!(
            "Password must contain between {MIN_PASSWORD_LENGTH} and 1024 bytes"
        )));
    }

    let confirmation = Zeroizing::new(
        rpassword::prompt_password("Confirm keystore password: ")
            .map_err(|_| CliError::Operation("Could not read password confirmation".to_owned()))?,
    );

    if password.as_bytes() != confirmation.as_bytes() {
        return Err(CliError::Operation(
            "Password confirmation does not match".to_owned(),
        ));
    }

    Ok(password)
}

fn persist_keypair<P, K>(
    algorithm: &str,
    public_key: &P,
    private_key: &K,
    password: &[u8],
) -> Result<String, CliError>
where
    P: Encode,
    K: PrivateKey,
{
    persist_keypair_in(
        Path::new("keys"),
        algorithm,
        public_key,
        private_key,
        password,
    )
}

fn persist_keypair_in<P, K>(
    parent: &Path,
    algorithm: &str,
    public_key: &P,
    private_key: &K,
    password: &[u8],
) -> Result<String, CliError>
where
    P: Encode,
    K: PrivateKey,
{
    create_private_directory_all(parent)
        .map_err(|error| operation_io_error("Could not create keys directory", &error))?;

    let final_directory = parent.join(algorithm);

    ensure_key_directory_available(parent, algorithm)?;

    let staging_directory = create_staging_directory(parent, algorithm)?;

    let result: Result<(), CliError> = (|| {
        let public_bytes = encode_public_key(algorithm, public_key.as_bytes())?;

        let encrypted_private = seal_private_key(private_key, password).map_err(|error| {
            CliError::Operation(format!("Private-key encryption failed: {error}"))
        })?;

        write_new_file(&staging_directory.join("public.pub"), &public_bytes)?;
        write_new_file(&staging_directory.join("private.sqk"), &encrypted_private)?;

        Ok(())
    })();

    if let Err(error) = result {
        return cleanup_staging_directory(&staging_directory, error);
    }

    if let Err(error) = publish_staging_directory(&staging_directory, &final_directory) {
        return cleanup_staging_directory(&staging_directory, error);
    }

    Ok(format!(
        "Successfully generated {algorithm} key pair.\nPublic key: {}\nEncrypted private key: {}\n",
        final_directory.join("public.pub").display(),
        final_directory.join("private.sqk").display()
    ))
}

fn publish_staging_directory(
    staging_directory: &Path,
    final_directory: &Path,
) -> Result<(), CliError> {
    let _lock = KeyDirectoryLock::acquire(final_directory)?;

    match fs::symlink_metadata(final_directory) {
        Ok(_) => {
            return Err(CliError::Operation(
                "Key directory already exists; refusing to overwrite it".to_owned(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(operation_io_error(
                "Could not inspect key directory",
                &error,
            ));
        }
    }

    // Both paths share a parent, so the directory rename publishes the complete key pair at once.
    fs::rename(staging_directory, final_directory)
        .map_err(|error| operation_io_error("Could not publish key directory", &error))
}

fn create_staging_directory(parent: &Path, algorithm: &str) -> Result<PathBuf, CliError> {
    for _ in 0..100 {
        let sequence = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = format!(".{algorithm}.tmp-{}-{sequence}", std::process::id());
        let path = parent.join(name);

        match create_private_directory(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(operation_io_error(
                    "Could not create temporary key directory",
                    &error,
                ));
            }
        }
    }

    Err(CliError::Operation(
        "Could not allocate a unique temporary key directory".to_owned(),
    ))
}

fn cleanup_staging_directory(path: &Path, original_error: CliError) -> Result<String, CliError> {
    match fs::remove_dir_all(path) {
        Ok(()) => Err(original_error),
        Err(cleanup_error) => Err(CliError::Operation(format!(
            "{original_error}; temporary directory cleanup failed: {cleanup_error}"
        ))),
    }
}

fn encode_public_key(algorithm: &str, public_key: &[u8]) -> Result<Vec<u8>, CliError> {
    let algorithm_bytes = algorithm.as_bytes();

    let algorithm_length = u8::try_from(algorithm_bytes.len()).map_err(|_| {
        CliError::Operation("Public-key algorithm identifier is too long".to_owned())
    })?;

    let public_key_length = u32::try_from(public_key.len())
        .map_err(|_| CliError::Operation("Public key is too large".to_owned()))?;

    let mut output = Vec::with_capacity(
        PUBLIC_KEY_MAGIC.len() + 2 + 1 + algorithm_bytes.len() + 4 + public_key.len(),
    );

    output.extend_from_slice(PUBLIC_KEY_MAGIC);
    output.extend_from_slice(&PUBLIC_KEY_FORMAT_VERSION.to_be_bytes());
    output.push(algorithm_length);
    output.extend_from_slice(algorithm_bytes);
    output.extend_from_slice(&public_key_length.to_be_bytes());
    output.extend_from_slice(public_key);

    Ok(output)
}

fn write_new_file(path: &Path, contents: &[u8]) -> Result<(), CliError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    configure_private_file(&mut options);

    let mut file = options
        .open(path)
        .map_err(|error| operation_io_error("Could not create key file", &error))?;

    if let Err(error) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);

        if let Err(cleanup_error) = fs::remove_file(path) {
            return Err(CliError::Operation(format!(
                "Could not write key file: {error}; cleanup also failed: {cleanup_error}"
            )));
        }

        return Err(operation_io_error("Could not write key file", &error));
    }

    Ok(())
}

fn create_private_directory_all(path: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    configure_private_directory(&mut builder);
    builder.create(path)
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    configure_private_directory(&mut builder);
    builder.create(path)
}

#[cfg(unix)]
fn configure_private_directory(builder: &mut DirBuilder) {
    use std::os::unix::fs::DirBuilderExt as _;
    builder.mode(0o700);
}

#[cfg(not(unix))]
fn configure_private_directory(_builder: &mut DirBuilder) {}

#[cfg(unix)]
fn configure_private_file(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn configure_private_file(_options: &mut OpenOptions) {}

fn operation_io_error(context: &str, error: &std::io::Error) -> CliError {
    CliError::Operation(format!("{context}: {error}"))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };

    use solqrypt_backend_fips203::{MlKem768Backend, MlKem768PrivateKey};
    use solqrypt_backend_fips204::{MlDsa65, MlDsa65PrivateKey};
    use solqrypt_backend_fips205::{
        SlhDsaSha2_128f, SlhDsaSha2_128fPrivateKey, SlhDsaSha2_128s, SlhDsaSha2_128sPrivateKey,
        SlhDsaSha2_192f, SlhDsaSha2_192fPrivateKey, SlhDsaSha2_192s, SlhDsaSha2_192sPrivateKey,
        SlhDsaSha2_256f, SlhDsaSha2_256fPrivateKey, SlhDsaSha2_256s, SlhDsaSha2_256sPrivateKey,
        SlhDsaShake128f, SlhDsaShake128fPrivateKey, SlhDsaShake128s, SlhDsaShake128sPrivateKey,
        SlhDsaShake192f, SlhDsaShake192fPrivateKey, SlhDsaShake192s, SlhDsaShake192sPrivateKey,
        SlhDsaShake256f, SlhDsaShake256fPrivateKey, SlhDsaShake256s, SlhDsaShake256sPrivateKey,
    };
    use solqrypt_keystore::open_private_key;

    use super::*;

    static TEST_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    const TEST_PASSWORD: &[u8] = b"test-password-for-solqrypt";

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let sequence = TEST_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "solqrypt-cli-test-{}-{sequence}",
                std::process::id()
            ));

            fs::create_dir_all(&path).expect("test directory should be created");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reports_only_linked_backends_as_implemented() {
        let output = run(&["algorithms"]).unwrap();

        // Every registry entry has a linked backend: ML-DSA-65, ML-DSA-44, ML-KEM-768 and 12 SLH-DSA.
        let expected: Vec<(&str, &str)> = AlgorithmId::all()
            .map(|algorithm| (algorithm.name(), "yes"))
            .collect();
        assert_eq!(expected.len(), 15);
        assert_eq!(
            expected
                .iter()
                .filter(|(name, _)| name.starts_with("SLH-DSA-"))
                .count(),
            12
        );

        for (name, status) in expected {
            let line = output
                .lines()
                .find(|line| line.starts_with(name))
                .unwrap_or_else(|| panic!("missing algorithm: {name}"));

            assert!(
                line.ends_with(status),
                "unexpected implementation status for {name}: {line}"
            );
        }
    }

    #[test]
    fn rejects_unknown_commands() {
        assert!(matches!(run(&["sign"]), Err(CliError::Usage(_))));
        assert!(matches!(
            run(&["algorithms", "extra"]),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn public_key_envelope_contains_version_algorithm_and_payload() {
        let public_key = [1, 2, 3];
        let algorithm = "ML-KEM-768";
        let encoded = encode_public_key(algorithm, &public_key).unwrap();

        let mut offset = 0;

        assert_eq!(&encoded[offset..offset + 8], PUBLIC_KEY_MAGIC);
        offset += 8;

        assert_eq!(
            &encoded[offset..offset + 2],
            &PUBLIC_KEY_FORMAT_VERSION.to_be_bytes()
        );
        offset += 2;

        let algorithm_length = usize::from(encoded[offset]);
        offset += 1;

        assert_eq!(
            &encoded[offset..offset + algorithm_length],
            algorithm.as_bytes()
        );
        offset += algorithm_length;

        let payload_length = u32::from_be_bytes(
            encoded[offset..offset + 4]
                .try_into()
                .expect("length field must contain four bytes"),
        ) as usize;
        offset += 4;

        assert_eq!(payload_length, public_key.len());
        assert_eq!(&encoded[offset..], public_key);
    }

    #[test]
    fn checks_key_directory_availability_before_key_generation() {
        let directory = TestDirectory::new();

        assert!(ensure_key_directory_available(directory.path(), "ML-DSA-65").is_ok());

        let existing_directory = directory.path().join("ML-DSA-65");
        fs::create_dir(&existing_directory).unwrap();

        let result = ensure_key_directory_available(directory.path(), "ML-DSA-65");

        assert!(matches!(result, Err(CliError::Operation(message))
            if message == "Key directory already exists for ML-DSA-65; refusing to overwrite it"));
    }

    #[test]
    fn refuses_to_overwrite_an_existing_key_directory() {
        let directory = TestDirectory::new();
        let existing_directory = directory.path().join("ML-DSA-65");

        fs::create_dir_all(&existing_directory).unwrap();
        fs::write(existing_directory.join("keep.txt"), b"preserve").unwrap();

        let keypair = MlDsa65::generate_keypair().unwrap();

        let result = persist_keypair_in(
            directory.path(),
            "ML-DSA-65",
            &keypair.public,
            &keypair.private,
            TEST_PASSWORD,
        );

        assert!(result.is_err());
        assert_eq!(
            fs::read(existing_directory.join("keep.txt")).unwrap(),
            b"preserve"
        );
    }

    #[test]
    fn refuses_to_publish_into_an_existing_directory() {
        let directory = TestDirectory::new();
        let staging_directory = directory.path().join(".staging");
        let final_directory = directory.path().join("ML-DSA-65");

        fs::create_dir(&staging_directory).unwrap();
        fs::create_dir(&final_directory).unwrap();

        fs::write(staging_directory.join("public.pub"), b"new-public").unwrap();
        fs::write(staging_directory.join("private.sqk"), b"new-private").unwrap();
        fs::write(final_directory.join("keep.txt"), b"original").unwrap();

        let result = publish_staging_directory(&staging_directory, &final_directory);

        assert!(result.is_err());
        assert_eq!(
            fs::read(final_directory.join("keep.txt")).unwrap(),
            b"original"
        );
        assert!(staging_directory.exists());
    }

    #[test]
    fn publishes_staged_files_without_overwriting_existing_files() {
        let directory = TestDirectory::new();
        let staging_directory = directory.path().join(".staging");
        let final_directory = directory.path().join("ML-DSA-65");

        fs::create_dir(&staging_directory).unwrap();
        fs::write(staging_directory.join("public.pub"), b"public-data").unwrap();
        fs::write(
            staging_directory.join("private.sqk"),
            b"encrypted-private-data",
        )
        .unwrap();

        publish_staging_directory(&staging_directory, &final_directory).unwrap();

        assert_eq!(
            fs::read(final_directory.join("public.pub")).unwrap(),
            b"public-data"
        );
        assert_eq!(
            fs::read(final_directory.join("private.sqk")).unwrap(),
            b"encrypted-private-data"
        );
        assert!(!staging_directory.exists());
        assert!(!directory.path().join(".ML-DSA-65.lock").exists());
    }

    #[test]
    fn refuses_to_publish_when_a_key_directory_lock_exists() {
        let directory = TestDirectory::new();
        let staging_directory = directory.path().join(".staging");
        let final_directory = directory.path().join("ML-DSA-65");
        let lock_path = directory.path().join(".ML-DSA-65.lock");

        fs::create_dir(&staging_directory).unwrap();
        fs::write(staging_directory.join("public.pub"), b"public-data").unwrap();
        fs::write(staging_directory.join("private.sqk"), b"private-data").unwrap();
        fs::write(&lock_path, b"locked").unwrap();

        let result = publish_staging_directory(&staging_directory, &final_directory);

        assert!(result.is_err());
        assert!(staging_directory.exists());
        assert!(!final_directory.exists());
    }

    #[cfg(unix)]
    #[test]
    fn creates_key_files_with_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = TestDirectory::new();
        let file_path = directory.path().join("private.sqk");

        write_new_file(&file_path, b"encrypted-key-data").unwrap();

        let mode = fs::metadata(file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn creates_staging_directories_with_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = TestDirectory::new();
        let staging_directory = create_staging_directory(directory.path(), "ML-DSA-65").unwrap();

        let mode = fs::metadata(staging_directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn rejects_overwriting_an_existing_file() {
        let directory = TestDirectory::new();
        let file_path = directory.path().join("existing.pub");

        fs::write(&file_path, b"original").unwrap();

        let result = write_new_file(&file_path, b"replacement");

        assert!(result.is_err());
        assert_eq!(fs::read(file_path).unwrap(), b"original");
    }

    #[test]
    fn removes_staging_directory_during_cleanup() {
        let directory = TestDirectory::new();
        let staging_directory = directory.path().join(".staging");
        fs::create_dir(&staging_directory).unwrap();
        fs::write(staging_directory.join("partial.tmp"), b"partial").unwrap();

        let result = cleanup_staging_directory(
            &staging_directory,
            CliError::Operation("simulated write failure".to_owned()),
        );

        assert!(result.is_err());
        assert!(!staging_directory.exists());
    }

    #[test]
    fn persists_and_restores_encrypted_ml_dsa_65_private_key() {
        let directory = TestDirectory::new();
        let keypair = MlDsa65::generate_keypair().unwrap();

        let original_private_key = keypair.private.export().unwrap();
        let original_public_key = keypair.public.as_bytes().to_vec();

        persist_keypair_in(
            directory.path(),
            "ML-DSA-65",
            &keypair.public,
            &keypair.private,
            TEST_PASSWORD,
        )
        .unwrap();

        let key_directory = directory.path().join("ML-DSA-65");
        let public_file = fs::read(key_directory.join("public.pub")).unwrap();
        let encrypted_private_file = fs::read(key_directory.join("private.sqk")).unwrap();

        assert_eq!(
            public_file,
            encode_public_key("ML-DSA-65", &original_public_key).unwrap()
        );
        assert_ne!(encrypted_private_file, original_private_key.expose_secret());

        let restored =
            open_private_key::<MlDsa65PrivateKey>(&encrypted_private_file, TEST_PASSWORD).unwrap();
        let restored_bytes = restored.export().unwrap();

        assert_eq!(
            restored_bytes.expose_secret(),
            original_private_key.expose_secret()
        );
    }

    #[test]
    fn persists_and_restores_encrypted_ml_kem_768_private_key() {
        let directory = TestDirectory::new();
        let keypair = MlKem768Backend::generate_keypair().unwrap();

        let original_private_key = keypair.private.export().unwrap();
        let original_public_key = keypair.public.as_bytes().to_vec();

        persist_keypair_in(
            directory.path(),
            "ML-KEM-768",
            &keypair.public,
            &keypair.private,
            TEST_PASSWORD,
        )
        .unwrap();

        let key_directory = directory.path().join("ML-KEM-768");
        let public_file = fs::read(key_directory.join("public.pub")).unwrap();
        let encrypted_private_file = fs::read(key_directory.join("private.sqk")).unwrap();

        assert_eq!(
            public_file,
            encode_public_key("ML-KEM-768", &original_public_key).unwrap()
        );
        assert_ne!(encrypted_private_file, original_private_key.expose_secret());

        let restored =
            open_private_key::<MlKem768PrivateKey>(&encrypted_private_file, TEST_PASSWORD).unwrap();
        let restored_bytes = restored.export().unwrap();

        assert_eq!(
            restored_bytes.expose_secret(),
            original_private_key.expose_secret()
        );
    }

    #[test]
    fn reports_exactly_fifteen_algorithms_all_implemented() {
        let output = run(&["algorithms"]).unwrap();
        let rows: Vec<&str> = output.lines().skip(1).collect();

        assert_eq!(rows.len(), 15);
        assert!(rows.iter().all(|row| row.ends_with("yes")));
    }

    #[test]
    fn keygen_accepts_every_signature_name_and_rejects_unknown_names() {
        // Only names are checked here: key generation itself needs a terminal for the
        // password prompt, so unknown names are the only inputs that return early.
        for name in ["ML-DSA-87", "SLH-DSA-SHA2-128", "slh-dsa-sha2-128s", ""] {
            assert!(
                matches!(
                    run(&["keygen", "--algorithm", name]),
                    Err(CliError::Usage(_))
                ),
                "{name} must be rejected as a usage error"
            );
        }

        for algorithm in AlgorithmId::all() {
            if let AlgorithmId::Signature(signature) = algorithm {
                assert!(
                    is_signature_backend_linked(signature),
                    "{} must be dispatchable",
                    signature.name()
                );
            }
        }
    }

    #[test]
    fn usage_lists_every_implemented_algorithm_and_disclaims_certification() {
        for algorithm in AlgorithmId::all() {
            assert!(USAGE.contains(algorithm.name()), "{}", algorithm.name());
        }
        assert!(USAGE.contains("not a FIPS validation or certification"));
    }

    macro_rules! persist_round_trip_tests {
        ($($test:ident: $scheme:ty, $private:ty;)+) => {$(
            #[test]
            fn $test() {
                let directory = TestDirectory::new();
                let keypair = <$scheme>::generate_keypair().unwrap();
                let name = <$scheme as SignatureScheme>::ALGORITHM.name();
                let original = keypair.private.export().unwrap();

                persist_keypair_in(
                    directory.path(),
                    name,
                    &keypair.public,
                    &keypair.private,
                    TEST_PASSWORD,
                )
                .unwrap();

                let key_directory = directory.path().join(name);
                let public_file = fs::read(key_directory.join("public.pub")).unwrap();
                let encrypted = fs::read(key_directory.join("private.sqk")).unwrap();

                assert_eq!(
                    public_file,
                    encode_public_key(name, keypair.public.as_bytes()).unwrap()
                );
                assert_ne!(encrypted, original.expose_secret());

                let restored = open_private_key::<$private>(&encrypted, TEST_PASSWORD).unwrap();
                assert_eq!(
                    restored.export().unwrap().expose_secret(),
                    original.expose_secret()
                );
            }
        )+};
    }

    persist_round_trip_tests! {
        persists_slh_dsa_sha2_128s: SlhDsaSha2_128s, SlhDsaSha2_128sPrivateKey;
        persists_slh_dsa_shake_128s: SlhDsaShake128s, SlhDsaShake128sPrivateKey;
        persists_slh_dsa_sha2_128f: SlhDsaSha2_128f, SlhDsaSha2_128fPrivateKey;
        persists_slh_dsa_shake_128f: SlhDsaShake128f, SlhDsaShake128fPrivateKey;
        persists_slh_dsa_sha2_192s: SlhDsaSha2_192s, SlhDsaSha2_192sPrivateKey;
        persists_slh_dsa_shake_192s: SlhDsaShake192s, SlhDsaShake192sPrivateKey;
        persists_slh_dsa_sha2_192f: SlhDsaSha2_192f, SlhDsaSha2_192fPrivateKey;
        persists_slh_dsa_shake_192f: SlhDsaShake192f, SlhDsaShake192fPrivateKey;
        persists_slh_dsa_sha2_256s: SlhDsaSha2_256s, SlhDsaSha2_256sPrivateKey;
        persists_slh_dsa_shake_256s: SlhDsaShake256s, SlhDsaShake256sPrivateKey;
        persists_slh_dsa_sha2_256f: SlhDsaSha2_256f, SlhDsaSha2_256fPrivateKey;
        persists_slh_dsa_shake_256f: SlhDsaShake256f, SlhDsaShake256fPrivateKey;
    }
}
