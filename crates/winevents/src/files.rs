//! Tells files apart, whatever their paths are.

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle as _;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
};

/// The drive of a file and its number there. A renamed file keeps them, and a new one with the same
/// name gets another number.
///
/// # Errors
/// If Windows does not tell.
pub fn id_of(file: &File) -> io::Result<(u64, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The handle is open, and Windows only writes to `info`.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let number = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((u64::from(info.dwVolumeSerialNumber), number))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renamed_file_is_the_same_and_a_new_one_is_not() {
        let dir = std::env::temp_dir().join(format!("hallow-file-id-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, moved) = (dir.join("app.log"), dir.join("app.log.1"));
        let before = id_of(&File::create(&path).unwrap()).unwrap();
        std::fs::rename(&path, &moved).unwrap();
        let new = id_of(&File::create(&path).unwrap()).unwrap();
        assert_eq!(id_of(&File::open(&moved).unwrap()).unwrap(), before);
        assert_ne!(new, before);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
