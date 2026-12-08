//! Synchronous guest-only file APIs. No std::fs or native file calls are used.
use super::*;
use anyhow::Context;
use emumee_core::filesystem::FileError;
/// Handle-directed file operations beyond the create/transfer/seek/close core.
#[derive(Clone, Copy)]
pub(super) enum Call {
    Size,
    SeekEx,
    EndOfFile,
    Times { set: bool },
    Information,
    Flush,
    LegacyOpen { wide: bool },
    LegacyClose,
    LegacySeek,
}
pub(super) fn definition(
    architecture: Architecture,
    module: &str,
    name: &str,
) -> Option<(Call, usize, T)> {
    if !matches!(module, "kernel32" | "kernelbase") {
        return None;
    }
    // A LARGE_INTEGER passed by value occupies two x86 stack slots.
    let quad = usize::from(architecture == Architecture::X86);
    Some(match name {
        "GetFileSize" => (Call::Size, 2, T::U32),
        "SetFilePointerEx" => (Call::SeekEx, 4 + quad, T::U32),
        "SetEndOfFile" => (Call::EndOfFile, 1, T::U32),
        "GetFileTime" => (Call::Times { set: false }, 4, T::U32),
        "SetFileTime" => (Call::Times { set: true }, 4, T::U32),
        "GetFileInformationByHandle" => (Call::Information, 2, T::U32),
        "FlushFileBuffers" => (Call::Flush, 1, T::U32),
        "_lopenA" | "_lopenW" => (
            Call::LegacyOpen {
                wide: name.ends_with('W'),
            },
            2,
            T::U32,
        ),
        "_lclose" => (Call::LegacyClose, 1, T::U32),
        "_llseek" => (Call::LegacySeek, 3, T::U32),
        _ => return None,
    })
}
fn fail(engine: &mut Unicorn<Trace>, error: FileError, failure: u64) -> Result<u64> {
    ensure!(error.win32 != 50, "{}", error);
    engine.get_data_mut().apis.last_error = error.win32;
    Ok(failure)
}
fn valid_output(engine: &mut Unicorn<Trace>, address: u64, length: u64) -> bool {
    if length == 0
        || engine
            .get_data()
            .apis
            .memory
            .allows(address, length, P::WRITE)
    {
        true
    } else {
        engine.get_data_mut().apis.last_error = 998;
        false
    }
}
pub(super) fn path(engine: &Unicorn<Trace>, address: u64, wide: bool) -> Result<String> {
    let mut units = Vec::new();
    for index in 0..32768u64 {
        let at = address
            .checked_add(index * if wide { 2 } else { 1 })
            .context("Guest path pointer overflow")?;
        let unit = if wide {
            let raw = read(engine, at, 2)?;
            u16::from_le_bytes(raw.try_into().unwrap())
        } else {
            byte(engine, at)? as u16
        };
        if unit == 0 {
            return if wide {
                String::from_utf16(&units).map_err(|_| anyhow::anyhow!("Invalid UTF-16 guest path"))
            } else {
                emumee_core::persona::Encoding::Cp1252
                    .decode(&units.into_iter().map(|u| u as u8).collect::<Vec<_>>())
                    .map_err(Into::into)
            };
        }
        units.push(unit);
    }
    bail!("Guest path exceeds 32768 characters")
}
pub(super) fn create(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool) -> Result<u64> {
    let owner = user_processes::pid(engine);
    let name = path(engine, args[0], wide)?;
    if let Some(value) = console::create(engine, args, &name)? {
        return Ok(value);
    }
    ensure!(
        args[3] == 0 && args[6] == 0,
        "CreateFile security/template parameters are not modeled"
    );
    ensure!(
        [0, 0x80].contains(&(args[5] as u32)),
        "CreateFile flags/attributes 0x{:x} are not modeled",
        args[5]
    );
    let result = engine.get_data_mut().apis.files.open(
        &name,
        args[1] as u32,
        args[2] as u32,
        args[4] as u32,
        owner,
    );
    let failure = if engine.get_data().architecture == Architecture::X86 {
        u32::MAX as u64
    } else {
        u64::MAX
    };
    match result {
        Ok((handle, last)) => {
            engine.get_data_mut().apis.last_error = last;
            Ok(handle)
        }
        Err(error) => fail(engine, error, failure),
    }
}
pub(super) fn transfer(engine: &mut Unicorn<Trace>, args: &[u64], write: bool) -> Result<u64> {
    let owner = user_processes::pid(engine);
    if let Some(value) = console::transfer(engine, args, write)? {
        return Ok(value);
    }
    ensure!(
        args[4] == 0,
        "Overlapped file I/O requires the pending I/O model"
    );
    let count = args[2] as u32 as u64;
    ensure!(
        count <= MAX_TRANSFER,
        "File I/O exceeds 16MiB transfer bound"
    );
    if !valid_output(engine, args[3], 4) {
        return Ok(0);
    }
    if write {
        let data = read(engine, args[1], count)?;
        match engine
            .get_data_mut()
            .apis
            .files
            .write(args[0], owner, &data)
        {
            Ok(written) => {
                crate::cpu::write(engine, args[3], &(written as u32).to_le_bytes())?;
                Ok(1)
            }
            Err(error) => fail(engine, error, 0),
        }
    } else {
        if !valid_output(engine, args[1], count) {
            return Ok(0);
        }
        match engine
            .get_data_mut()
            .apis
            .files
            .read(args[0], owner, count as usize)
        {
            Ok(data) => {
                if !data.is_empty() {
                    crate::cpu::write(engine, args[1], &data)?;
                }
                crate::cpu::write(engine, args[3], &(data.len() as u32).to_le_bytes())?;
                Ok(1)
            }
            Err(error) => fail(engine, error, 0),
        }
    }
}
pub(super) fn seek(engine: &mut Unicorn<Trace>, args: &[u64]) -> Result<u64> {
    let owner = user_processes::pid(engine);
    let offset = if args[2] == 0 {
        args[1] as u32 as i32 as i64
    } else {
        if !valid_output(engine, args[2], 4) {
            return Ok(u32::MAX as u64);
        }
        let high = u32::from_le_bytes(read(engine, args[2], 4)?.try_into().unwrap());
        ((high as u64) << 32 | args[1] as u32 as u64) as i64
    };
    match engine
        .get_data_mut()
        .apis
        .files
        .seek(args[0], owner, offset, args[3] as u32)
    {
        Ok(position) => {
            if args[2] != 0 {
                crate::cpu::write(engine, args[2], &((position >> 32) as u32).to_le_bytes())?;
            }
            engine.get_data_mut().apis.last_error = 0;
            Ok(position as u32 as u64)
        }
        Err(error) => fail(engine, error, u32::MAX as u64),
    }
}
pub(super) fn size(engine: &mut Unicorn<Trace>, args: &[u64]) -> Result<u64> {
    let owner = user_processes::pid(engine);
    if !valid_output(engine, args[1], 8) {
        return Ok(0);
    }
    match engine.get_data().apis.files.size(args[0], owner) {
        Ok(size) => {
            crate::cpu::write(engine, args[1], &size.to_le_bytes())?;
            Ok(1)
        }
        Err(error) => fail(engine, error, 0),
    }
}
pub(super) fn close(engine: &mut Unicorn<Trace>, args: &[u64]) -> Result<u64> {
    let owner = user_processes::pid(engine);
    // Closing a pseudo handle (-1 through -6) succeeds and changes nothing.
    if super::user_threads::pseudo_handle(engine, args[0]) {
        return Ok(1);
    }
    if let Some(result) = user_processes::close(engine, args[0]) {
        return Ok(result);
    }
    match engine.get_data_mut().apis.user_sync.close_checked(args[0]) {
        Ok(true) => return Ok(1),
        Err(error) => { engine.get_data_mut().apis.last_error=error; return Ok(0); },
        Ok(false) => {}
    }
    if let Some(value) = super::user_threads::close(engine, args[0]) {
        return Ok(value);
    }
    if let Some(value) = super::user_runtime::close(engine, args[0]) {
        return Ok(value);
    }
    if engine.get_data_mut().apis.security.close_token(args[0]) {
        return Ok(1);
    }
    if let Some(value) = console::close(engine, args[0])? {
        return Ok(value);
    }
    match engine.get_data_mut().apis.files.close(args[0], owner) {
        Ok(()) => Ok(1),
        Err(error) => fail(engine, error, 0),
    }
}
fn legacy_failure() -> u64 {
    // HFILE_ERROR is -1 in the legacy 16-bit-derived file API.
    u32::MAX as u64
}
pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    let owner = user_processes::pid(engine);
    match call {
        Call::Size => {
            // The modeled file bound is far below 4 GiB, so the high output is
            // always zero when the caller asks for it.
            match engine.get_data().apis.files.size(args[0], owner) {
                Ok(size) => {
                    if args[1] != 0 {
                        if !valid_output(engine, args[1], 4) {
                            return Ok(u32::MAX as u64);
                        }
                        crate::cpu::write(engine, args[1], &((size >> 32) as u32).to_le_bytes())?;
                    }
                    engine.get_data_mut().apis.last_error = 0;
                    Ok(size as u32 as u64)
                }
                Err(error) => fail(engine, error, u32::MAX as u64),
            }
        }
        Call::SeekEx => {
            let x86 = engine.get_data().architecture == Architecture::X86;
            let (distance, output, method) = if x86 {
                (
                    ((args[2] << 32) | (args[1] & 0xffff_ffff)) as i64,
                    args[3],
                    args[4] as u32,
                )
            } else {
                (args[1] as i64, args[2], args[3] as u32)
            };
            if output != 0 && !valid_output(engine, output, 8) {
                return Ok(0);
            }
            match engine
                .get_data_mut()
                .apis
                .files
                .seek(args[0], owner, distance, method)
            {
                Ok(position) => {
                    if output != 0 {
                        crate::cpu::write(engine, output, &position.to_le_bytes())?;
                    }
                    engine.get_data_mut().apis.last_error = 0;
                    Ok(1)
                }
                Err(error) => fail(engine, error, 0),
            }
        }
        Call::EndOfFile => match engine
            .get_data_mut()
            .apis
            .files
            .set_end_of_file(args[0], owner)
        {
            Ok(_) => {
                engine.get_data_mut().apis.last_error = 0;
                Ok(1)
            }
            Err(error) => fail(engine, error, 0),
        },
        Call::Times { set } => {
            if set {
                let mut requested = [None; 3];
                for (slot, at) in requested.iter_mut().zip([args[1], args[2], args[3]]) {
                    if at == 0 {
                        continue;
                    }
                    let value = u64::from_le_bytes(read(engine, at, 8)?.try_into().unwrap());
                    // A zero FILETIME leaves the time alone, as a null pointer
                    // does; the documented "do not update" sentinel is also
                    // recorded rather than treated as a real timestamp.
                    if value != 0 && value != u64::MAX {
                        *slot = Some(value);
                    }
                }
                match engine
                    .get_data_mut()
                    .apis
                    .files
                    .set_handle_times(args[0], owner, requested)
                {
                    Ok(()) => {
                        engine.get_data_mut().apis.last_error = 0;
                        Ok(1)
                    }
                    Err(error) => fail(engine, error, 0),
                }
            } else {
                let times = match engine.get_data().apis.files.handle_times(args[0], owner) {
                    Ok(times) => times,
                    Err(error) => return fail(engine, error, 0),
                };
                for at in [args[1], args[2], args[3]] {
                    if at != 0 && !valid_output(engine, at, 8) {
                        return Ok(0);
                    }
                }
                for (at, value) in [args[1], args[2], args[3]].into_iter().zip(times) {
                    if at != 0 {
                        crate::cpu::write(engine, at, &value.to_le_bytes())?;
                    }
                }
                engine.get_data_mut().apis.last_error = 0;
                Ok(1)
            }
        }
        Call::Information => {
            let information = match engine
                .get_data()
                .apis
                .files
                .handle_information(args[0], owner)
            {
                Ok(information) => information,
                Err(error) => return fail(engine, error, 0),
            };
            let serial = engine.get_data().apis.persona.model.volume().serial();
            if !valid_output(engine, args[1], 52) {
                return Ok(0);
            }
            let mut image = vec![0u8; 52];
            image[..4].copy_from_slice(&information.attributes.to_le_bytes());
            for (index, time) in information.times.iter().enumerate() {
                image[4 + index * 8..12 + index * 8].copy_from_slice(&time.to_le_bytes());
            }
            image[28..32].copy_from_slice(&serial.to_le_bytes());
            image[32..36].copy_from_slice(&((information.size >> 32) as u32).to_le_bytes());
            image[36..40].copy_from_slice(&(information.size as u32).to_le_bytes());
            image[40..44].copy_from_slice(&information.links.to_le_bytes());
            image[44..48].copy_from_slice(&((information.index >> 32) as u32).to_le_bytes());
            image[48..52].copy_from_slice(&(information.index as u32).to_le_bytes());
            crate::cpu::write(engine, args[1], &image)?;
            engine.get_data_mut().apis.last_error = 0;
            Ok(1)
        }
        Call::Flush => {
            // Guest file bytes live in the owned virtual filesystem, so there
            // is no write-behind cache to flush; the handle is still checked.
            match engine.get_data().apis.files.size(args[0], owner) {
                Ok(_) => {
                    engine.get_data_mut().apis.last_error = 0;
                    Ok(1)
                }
                Err(error) => fail(engine, error, 0),
            }
        }
        Call::LegacyOpen { wide } => {
            // OF_READ/OF_WRITE/OF_READWRITE in the low bits; the sharing and
            // behavior bits above them have no model here.
            let mode = args[1] as u32;
            ensure!(
                mode & !0x3 == 0,
                "_lopen sharing and behavior flags 0x{mode:x} are not modeled"
            );
            let access = match mode & 0x3 {
                0 => 0x80000000u32,
                1 => 0x40000000,
                2 => 0xc0000000,
                _ => return Ok(legacy_failure()),
            };
            let name = path(engine, args[0], wide)?;
            // The legacy opener never creates: OPEN_EXISTING only.
            match engine
                .get_data_mut()
                .apis
                .files
                .open(&name, access, 0, 3, owner)
            {
                Ok((handle, last)) => {
                    engine.get_data_mut().apis.last_error = last;
                    Ok(handle)
                }
                Err(error) => fail(engine, error, legacy_failure()),
            }
        }
        Call::LegacyClose => match engine.get_data_mut().apis.files.close(args[0], owner) {
            // _lclose answers zero on success, unlike CloseHandle.
            Ok(()) => Ok(0),
            Err(error) => fail(engine, error, legacy_failure()),
        },
        Call::LegacySeek => {
            let offset = args[1] as u32 as i32 as i64;
            match engine
                .get_data_mut()
                .apis
                .files
                .seek(args[0], owner, offset, args[2] as u32)
            {
                Ok(position) => Ok(position as u32 as u64),
                Err(error) => fail(engine, error, legacy_failure()),
            }
        }
    }
}
