// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use anyhow::{Result, anyhow};

use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};

use tpm2_protocol::{TpmError, TpmMarshal, TpmSized, TpmWriter, constant::TPM_MAX_COMMAND_SIZE};
use tpm2_tpmkey::TpmKeyFile;

#[cfg(unix)]
pub(crate) fn create_private(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
pub(crate) fn create_private(path: &Path) -> io::Result<fs::File> {
    use std::{
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle},
        },
        ptr::null_mut,
    };
    use windows_sys::{
        Win32::{
            Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
            Security::{
                Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
                },
                SECURITY_ATTRIBUTES,
            },
            Storage::FileSystem::{
                CREATE_NEW, CreateFileW, FILE_READ_ATTRIBUTES, GetVolumeInformationByHandleW,
            },
            System::SystemServices::FILE_PERSISTENT_ACLS,
        },
        core::w,
    };

    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    name.push(0);
    let mut descriptor = null_mut();
    // Protect the DACL from inheritance and grant full control only to the owner.
    // SAFETY: The SDDL string is terminated and the output pointer is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;FA;;;OW)"),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("fixed Win32 ABI size"),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: The name and descriptor stay live through CreateFileW. Capture
    // its error before freeing the descriptor allocated by the converter.
    let file = unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES,
            0,
            &raw const attributes,
            CREATE_NEW,
            0,
            null_mut(),
        );
        let result = if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(fs::File::from_raw_handle(handle))
        };
        LocalFree(descriptor);
        result
    }?;
    let mut flags = 0;
    // SAFETY: The file owns the live handle and only the flags are requested.
    if unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &raw mut flags,
            null_mut(),
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::other("output volume does not support file ACLs"));
    }
    Ok(file)
}

/// Reads a file verbatim or reads standard input if no path is given.
///
/// Trims surrounding whitespace only when standard input is valid UTF-8.
///
/// # Errors
///
/// Returns an error when no data is provided or on I/O failure.
pub fn read_file_input(input: Option<&Path>) -> Result<Vec<u8>> {
    let mut bytes = if let Some(path) = input {
        fs::read(path)?
    } else {
        let mut buffer = Vec::new();
        io::stdin().read_to_end(&mut buffer)?;
        buffer
    };

    if bytes.is_empty() {
        return Err(anyhow!("unexpected eof"));
    }

    if input.is_none()
        && let Ok(s) = std::str::from_utf8(&bytes)
    {
        bytes = s.trim().as_bytes().to_vec();
    }

    Ok(bytes)
}

/// Writes the key in PEM format to `output`, or to `writer` if no path is set.
///
/// # Errors
///
/// Returns an error if encoding the key or writing the output fails.
pub fn write_key_data(
    writer: &mut dyn Write,
    tpm_key: &TpmKeyFile,
    output: Option<&Path>,
) -> Result<()> {
    let pem = tpm_key.to_pem()?;
    if let Some(path) = output {
        fs::write(path, pem.as_bytes())?;
    } else {
        write!(writer, "{pem}")?;
    }
    Ok(())
}

/// Marshals a TPM value into a new byte vector.
///
/// # Errors
///
/// Returns a `TpmError` if the object cannot be serialized into the buffer.
pub fn write_object<T: TpmMarshal + TpmSized>(obj: &T) -> Result<Vec<u8>, TpmError> {
    let mut buf = vec![0; obj.len().min(TPM_MAX_COMMAND_SIZE)];
    let len = {
        let mut writer = TpmWriter::new(&mut buf);
        obj.marshal(&mut writer)?;
        writer.len()
    };
    buf.truncate(len);
    Ok(buf)
}

/// Parses a decimal or `0x`-prefixed hexadecimal `u32`.
///
/// # Errors
///
/// Returns an error if the string is not a valid number.
pub fn parse_u32(s: &str) -> Result<u32, std::num::ParseIntError> {
    let trimmed = s.trim();
    if let Some(stripped) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(stripped, 16)
    } else {
        trimmed.parse::<u32>()
    }
}
