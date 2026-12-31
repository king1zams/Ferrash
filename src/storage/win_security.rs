//! OS-level security primitives for Ferrash Windows (DPAPI, restrictive ACLs,
//! atomic file replacement, reparse-point/junction checks, and free disk space).
//!
//! Uses direct Win32 system FFI (`crypt32.dll`, `advapi32.dll`, `kernel32.dll`)
//! to avoid introducing heavy external dependencies.

use std::io;
use std::path::Path;

/// Protects raw sensitive bytes (e.g. TLS private key DER) at rest using Windows DPAPI
/// scoped to the current user (`CRYPTPROTECT_UI_FORBIDDEN`).
#[cfg(windows)]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut core::ffi::c_void,
            p_prompt_struct: *mut core::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GetLastError() -> u32;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

    if plaintext.is_empty() {
        return Err("Cannot DPAPI-protect empty key material.".to_string());
    }

    let len = u32::try_from(plaintext.len())
        .map_err(|_| "DPAPI input exceeds u32 length.".to_string())?;
    let mut input_copy = plaintext.to_vec();
    let in_blob = DataBlob {
        cb_data: len,
        pb_data: input_copy.as_mut_ptr(),
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };

    let descr: Vec<u16> = "Ferrash TLS Identity Key\0".encode_utf16().collect();

    // SAFETY: `in_blob` points to valid memory for the duration of the call; `out_blob`
    // is freed via `LocalFree` after copying into a Rust `Vec<u8>`.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            descr.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    // Wipe temporary copy of plaintext key bytes.
    for b in &mut input_copy {
        unsafe { ptr::write_volatile(b, 0) };
    }

    if ok == 0 || out_blob.pb_data.is_null() {
        let code = unsafe { GetLastError() };
        return Err(format!("Windows DPAPI CryptProtectData failed (Win32 error {code})."));
    }

    let protected = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pb_data as *mut core::ffi::c_void);
        vec
    };

    Ok(protected)
}

#[cfg(not(windows))]
pub fn dpapi_protect(_plaintext: &[u8]) -> Result<Vec<u8>, String> {
    Err(
        "OS private-key encryption (Windows DPAPI) is unavailable on this platform; refusing plaintext fallback."
            .to_string(),
    )
}

/// Decrypts DPAPI-protected bytes previously produced by `dpapi_protect` for the current user.
#[cfg(windows)]
pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut core::ffi::c_void,
            p_prompt_struct: *mut core::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GetLastError() -> u32;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

    if ciphertext.is_empty() {
        return Err("Empty DPAPI ciphertext.".to_string());
    }

    let len = u32::try_from(ciphertext.len())
        .map_err(|_| "DPAPI ciphertext exceeds u32 length.".to_string())?;
    let mut in_copy = ciphertext.to_vec();
    let in_blob = DataBlob {
        cb_data: len,
        pb_data: in_copy.as_mut_ptr(),
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 || out_blob.pb_data.is_null() {
        let code = unsafe { GetLastError() };
        return Err(format!(
            "Windows DPAPI CryptUnprotectData failed (Win32 error {code})."
        ));
    }

    let plaintext = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize);
        let vec = slice.to_vec();
        for b in slice.iter_mut() {
            ptr::write_volatile(b, 0);
        }
        LocalFree(out_blob.pb_data as *mut core::ffi::c_void);
        vec
    };

    Ok(plaintext)
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(_ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    Err(
        "OS private-key decryption (Windows DPAPI) is unavailable on this platform; refusing plaintext fallback."
            .to_string(),
    )
}

/// Applies restrictive owner-only ACLs (Windows protected DACL: Owner + SYSTEM full access;
/// Unix `0o600`) to sensitive key/metadata files.
#[cfg(windows)]
pub fn apply_owner_only_acl(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut core::ffi::c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *const core::ffi::c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut core::ffi::c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut core::ffi::c_void,
            psid_group: *mut core::ffi::c_void,
            p_dacl: *mut core::ffi::c_void,
            p_sacl: *mut core::ffi::c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GetLastError() -> u32;
    }

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    // Protected DACL granting Full Access ONLY to file owner (OW) and Local System (SY).
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)\0".encode_utf16().collect();
    let mut sd: *mut core::ffi::c_void = ptr::null_mut();

    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        let code = unsafe { GetLastError() };
        return Err(format!("Failed to parse owner-only SDDL (Win32 error {code})."));
    }

    let mut dacl_present: i32 = 0;
    let mut dacl: *mut core::ffi::c_void = ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    let dacl_ok = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if dacl_ok == 0 || dacl_present == 0 || dacl.is_null() {
        unsafe { LocalFree(sd) };
        return Err("Failed to extract DACL from security descriptor.".to_string());
    }

    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    unsafe { LocalFree(sd) };

    if status != 0 {
        return Err(format!(
            "Failed to apply restrictive ACL to {} (Win32 error {status}).",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn apply_owner_only_acl(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 permissions: {e}"))?;
    }
    Ok(())
}

/// Atomically moves `src` onto `dst`. When `allow_replace` is true, uses Win32
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows
/// instead of non-atomic `remove_file` + `rename`.
#[cfg(windows)]
pub fn atomic_commit_file(src: &Path, dst: &Path, allow_replace: bool) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(lp_existing_file_name: *const u16, lp_new_file_name: *const u16, dw_flags: u32) -> i32;
    }

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x01;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x08;

    let mut src_w: Vec<u16> = src.as_os_str().encode_wide().collect();
    src_w.push(0);
    let mut dst_w: Vec<u16> = dst.as_os_str().encode_wide().collect();
    dst_w.push(0);

    let mut flags = MOVEFILE_WRITE_THROUGH;
    if allow_replace {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }

    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), flags) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn atomic_commit_file(src: &Path, dst: &Path, allow_replace: bool) -> io::Result<()> {
    if !allow_replace && dst.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination already exists",
        ));
    }
    std::fs::rename(src, dst)
}

/// Returns available free bytes for the current user on the volume containing `dir`.
#[cfg(windows)]
pub fn available_disk_space(dir: &Path) -> io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }

    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut free_available: u64 = 0;

    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_available,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(free_available)
}

#[cfg(unix)]
pub fn available_disk_space(dir: &Path) -> io::Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Directory path contains an interior NUL byte.",
        )
    })?;

    // SAFETY: `libc::statvfs` is a POD C struct; zero-initializing and passing a valid
    // NUL-terminated path pointer and mutable output pointer adheres to POSIX `statvfs(3)`.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    #[allow(clippy::unnecessary_cast)]
    let avail_blocks = stat.f_bavail as u64;
    #[allow(clippy::unnecessary_cast)]
    let frag_size = stat.f_frsize as u64;
    if frag_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "statvfs returned zero fragment size.",
        ));
    }

    avail_blocks.checked_mul(frag_size).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Available disk space calculation overflowed u64.",
        )
    })
}

#[cfg(all(not(windows), not(unix)))]
pub fn available_disk_space(_dir: &Path) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Disk space capacity query is not implemented on this platform.",
    ))
}

/// Returns `true` if `path` is a symlink or Windows NTFS reparse point (junction/mount point).
pub fn is_reparse_point_or_symlink(path: &Path) -> bool {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
        }
    }
    false
}

/// Securely overwrites sensitive byte slices in memory before drop.
pub fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r2_available_disk_space_succeeds_for_existing_dir_and_fails_closed_for_missing_dir() {
        let dir = std::env::temp_dir();
        let free = available_disk_space(&dir)
            .expect("available_disk_space must succeed on existing temp directory");
        assert!(free > 0, "expected non-zero free disk space, got {free}");

        let nonexistent = dir.join(format!("ferrash-nonexistent-dir-{}", uuid::Uuid::new_v4()));
        assert!(
            available_disk_space(&nonexistent).is_err(),
            "available_disk_space must fail closed for a non-existent path"
        );
    }
}
