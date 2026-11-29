use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    path::Path,
};

const BUFFER_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    Sha256,
    Blake3,
}

impl Algorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

impl std::str::FromStr for Algorithm {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sha256" => Ok(Self::Sha256),
            "blake3" => Ok(Self::Blake3),
            _ => Err(format!("unsupported algorithm: {value}")),
        }
    }
}

#[derive(Debug)]
pub enum HashError {
    Io(io::Error),
    UnsupportedType,
    AlgorithmUnavailable,
}

impl std::fmt::Display for HashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::UnsupportedType => write!(f, "input is not a regular file"),
            Self::AlgorithmUnavailable => write!(f, "BLAKE3 support was disabled at build time"),
        }
    }
}

impl std::error::Error for HashError {}

/// Hash a regular file using a fixed-size buffer and return lowercase hexadecimal.
pub fn hash_file(path: impl AsRef<Path>, algorithm: Algorithm) -> Result<String, HashError> {
    hash_file_with_size(path, algorithm).map(|(digest, _)| digest)
}

/// Hash a regular file and count bytes from the same opened stream.
pub fn hash_file_with_size(
    path: impl AsRef<Path>,
    algorithm: Algorithm,
) -> Result<(String, u64), HashError> {
    hash_file_with_size_after_check(path.as_ref(), algorithm, || {})
}

fn hash_file_with_size_after_check(
    path: &Path,
    algorithm: Algorithm,
    before_open: impl FnOnce(),
) -> Result<(String, u64), HashError> {
    if !std::fs::metadata(path).map_err(HashError::Io)?.is_file() {
        return Err(HashError::UnsupportedType);
    }
    before_open();
    let mut file = open_regular_file(path).map_err(HashError::Io)?;
    if !file.metadata().map_err(HashError::Io)?.is_file() {
        return Err(HashError::UnsupportedType);
    }
    hash_reader_with_size(&mut file, algorithm)
}

fn open_regular_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A path can be replaced with a FIFO between the metadata check and open.
        // Avoid blocking there, then reject the opened non-regular file below.
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

/// Hash any reader with bounded memory. The caller is responsible for choosing
/// an appropriate source; this function does not infer filesystem object type.
pub fn hash_reader(reader: &mut impl Read, algorithm: Algorithm) -> Result<String, HashError> {
    hash_reader_with_size(reader, algorithm).map(|(digest, _)| digest)
}

pub fn hash_reader_with_size(
    reader: &mut impl Read,
    algorithm: Algorithm,
) -> Result<(String, u64), HashError> {
    hash_reader_with_size_and_progress(reader, algorithm, |_| {})
}

pub(crate) fn hash_reader_with_size_and_progress(
    reader: &mut impl Read,
    algorithm: Algorithm,
    mut progress: impl FnMut(u64),
) -> Result<(String, u64), HashError> {
    let mut buffer = [0u8; BUFFER_SIZE];
    let mut size = 0u64;
    match algorithm {
        Algorithm::Sha256 => {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            loop {
                let count = reader.read(&mut buffer).map_err(HashError::Io)?;
                if count == 0 {
                    break;
                }
                size = size
                    .checked_add(count as u64)
                    .ok_or_else(|| HashError::Io(io::Error::other("input size overflow")))?;
                hasher.update(&buffer[..count]);
                progress(size);
            }
            Ok((encode_hex(&hasher.finalize()), size))
        }
        Algorithm::Blake3 => {
            #[cfg(feature = "blake3")]
            {
                let mut hasher = blake3::Hasher::new();
                loop {
                    let count = reader.read(&mut buffer).map_err(HashError::Io)?;
                    if count == 0 {
                        break;
                    }
                    size = size
                        .checked_add(count as u64)
                        .ok_or_else(|| HashError::Io(io::Error::other("input size overflow")))?;
                    hasher.update(&buffer[..count]);
                    progress(size);
                }
                Ok((encode_hex(hasher.finalize().as_bytes()), size))
            }
            #[cfg(not(feature = "blake3"))]
            {
                let _ = reader;
                Err(HashError::AlgorithmUnavailable)
            }
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[cfg(unix)]
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn sha256_empty_known_vector() {
        assert_eq!(
            hash_reader(&mut Cursor::new(b""), Algorithm::Sha256).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_abc_known_vector() {
        assert_eq!(
            hash_reader(&mut Cursor::new(b"abc"), Algorithm::Sha256).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(feature = "blake3")]
    #[test]
    fn blake3_empty_known_vector() {
        assert_eq!(
            hash_reader(&mut Cursor::new(b""), Algorithm::Blake3).unwrap(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[cfg(unix)]
    #[test]
    fn hash_open_does_not_block_if_path_becomes_fifo_after_check() {
        const CHILD_PATH: &str = "SEAL_HASH_FIFO_RACE_CHILD_PATH";
        const TEST_NAME: &str =
            "hash::tests::hash_open_does_not_block_if_path_becomes_fifo_after_check";

        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let path = std::path::PathBuf::from(path);
            std::fs::write(&path, b"initial regular file").unwrap();
            assert!(std::fs::metadata(&path).unwrap().is_file());

            let result = hash_file_with_size_after_check(&path, Algorithm::Sha256, || {
                std::fs::remove_file(&path).unwrap();
                let status = Command::new("mkfifo").arg(&path).status().unwrap();
                assert!(status.success());
            });
            assert!(matches!(result, Err(HashError::UnsupportedType)));
            return;
        }

        let path = std::env::temp_dir().join(format!("seal-hash-fifo-race-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_PATH, &path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let output = child.wait_with_output().unwrap();
                let _ = std::fs::remove_file(&path);
                assert!(
                    status.success(),
                    "FIFO replacement child failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(&path);
                panic!("opening a path replaced with a FIFO blocked past the timeout");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[test]
    fn hash_file_follows_symlink_to_regular_file() {
        use std::os::unix::fs::symlink;

        let target =
            std::env::temp_dir().join(format!("seal-hash-symlink-target-{}", std::process::id()));
        let link = std::env::temp_dir().join(format!("seal-hash-symlink-{}", std::process::id()));
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_file(&link);
        std::fs::write(&target, b"regular symlink target").unwrap();
        symlink(&target, &link).unwrap();

        assert_eq!(
            hash_file_with_size(&link, Algorithm::Sha256).unwrap(),
            hash_file_with_size(&target, Algorithm::Sha256).unwrap()
        );

        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(target).unwrap();
    }
}
