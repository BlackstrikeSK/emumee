use super::*;
use emumee_core::kernel_time::{self, TimeFields};

#[derive(Clone, Copy)]
pub(super) enum Calendar {
    Utc,
    Local,
    Zone,
    DynamicZone,
    Compare,
    Fields,
    FromFields,
    SystemTimes,
    MultimediaUptime,
}

fn system_time(fields: TimeFields) -> [u8; 16] {
    let mut data = [0; 16];
    for (slot, value) in data.chunks_exact_mut(2).zip([
        fields.year,
        fields.month,
        fields.weekday,
        fields.day,
        fields.hour,
        fields.minute,
        fields.second,
        fields.milliseconds,
    ]) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    data
}

fn zone_name(label: &str, output: &mut [u8]) {
    let mut units = output.chunks_exact_mut(2);
    for letter in label.chars() {
        let mut encoded = [0; 2];
        let name = letter.encode_utf16(&mut encoded);
        // Keep one NUL unit and never cut a surrogate pair in half.
        if units.len() <= name.len() {
            break;
        }
        for unit in name {
            units.next().unwrap().copy_from_slice(&unit.to_le_bytes());
        }
    }
}

fn zone(engine: &mut Unicorn<Trace>, destination: u64, dynamic: bool) -> Result<u64> {
    let size = if dynamic { 432 } else { 172 };
    let error = if destination == 0 {
        87
    } else if require(engine, destination, size as u64, P::WRITE).is_err() {
        998
    } else {
        0
    };
    if error != 0 {
        engine.get_data_mut().apis.last_error = error;
        return Ok(u64::from(u32::MAX));
    }
    let trace = engine.get_data();
    let mut data = [0; 432];
    data[..4].copy_from_slice(&(-trace.clock.utc_offset_minutes).to_le_bytes());
    zone_name(trace.machine.timezone(), &mut data[4..68]);
    if dynamic {
        zone_name(trace.machine.timezone(), &mut data[172..428]);
        data[428] = 1;
    }
    crate::cpu::write(engine, destination, &data[..size])?;
    engine.get_data_mut().apis.last_error = 0;
    Ok(0)
}

pub(super) fn calendar(engine: &mut Unicorn<Trace>, call: Calendar, args: &[u64]) -> Result<u64> {
    ensure!(
        !engine.get_data().apis.kernel_mode,
        "Calendar API requires a user process"
    );
    match call {
        Calendar::Utc | Calendar::Local => {
            engine.get_data_mut().clock.observe()?;
            let clock = &engine.get_data().clock;
            let mut value = i64::try_from(clock.utc_filetime)?;
            if matches!(call, Calendar::Local) {
                value = kernel_time::local_time(value, clock.utc_offset_minutes)?;
            }
            if args[0] != 0 {
                require(engine, args[0], 16, P::WRITE)?;
                let data = system_time(kernel_time::time_fields(value)?);
                crate::cpu::write(engine, args[0], &data)?;
            }
            Ok(0)
        }
        Calendar::Zone | Calendar::DynamicZone => {
            zone(engine, args[0], matches!(call, Calendar::DynamicZone))
        }
        Calendar::Compare => {
            let left = u64::from_le_bytes(read(engine, args[0], 8)?.try_into().unwrap());
            let right = u64::from_le_bytes(read(engine, args[1], 8)?.try_into().unwrap());
            Ok(u64::from(left.cmp(&right) as i32 as u32))
        }
        Calendar::Fields => {
            let input = u64::from_le_bytes(read(engine, args[0], 8)?.try_into().unwrap());
            let fields = i64::try_from(input)
                .ok()
                .and_then(|ticks| kernel_time::time_fields(ticks).ok());
            let Some(fields) = fields else {
                engine.get_data_mut().apis.last_error = 87;
                return Ok(0);
            };
            if require(engine, args[1], 16, P::WRITE).is_err() {
                engine.get_data_mut().apis.last_error = if args[1] == 0 { 87 } else { 998 };
                return Ok(0);
            }
            crate::cpu::write(engine, args[1], &system_time(fields))?;
            Ok(1)
        }
        Calendar::FromFields => {
            if args.contains(&0) {
                return Ok(failure(engine, 87));
            }
            let Ok(bytes) = read(engine, args[0], 16) else {
                return Ok(failure(engine, 998));
            };
            let fields =
                std::array::from_fn(|i| u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]));
            let Ok(ticks) = kernel_time::system_time_to_filetime(fields) else {
                return Ok(failure(engine, 87));
            };
            if require(engine, args[1], 8, P::WRITE).is_err() {
                return Ok(failure(engine, 998));
            }
            crate::cpu::write(engine, args[1], &ticks.to_le_bytes())?;
            Ok(1)
        }
        Calendar::SystemTimes => {
            let outputs = || args.iter().copied().filter(|&address| address != 0);
            for address in outputs() {
                if require(engine, address, 8, P::WRITE).is_err() {
                    return Ok(failure(engine, 998));
                }
            }
            // Retain the frozen synthetic FILETIME sequence and its equal
            // low-DWORD values, without reporting host CPU accounting.
            let counter = engine.get_data().system_time_query_ticks;
            let bytes = u64::from(counter).to_le_bytes();
            for address in outputs() {
                crate::cpu::write(engine, address, &bytes)?;
            }
            engine.get_data_mut().system_time_query_ticks = counter.wrapping_add(10_000_000);
            Ok(1)
        }
        Calendar::MultimediaUptime => {
            let clock = &mut engine.get_data_mut().clock;
            clock.observe()?;
            Ok(u64::from(clock.uptime_ms as u32))
        }
    }
}

fn failure(engine: &mut Unicorn<Trace>, code: u32) -> u64 {
    engine.get_data_mut().apis.last_error = code;
    0
}

pub(super) fn call(engine: &mut Unicorn<Trace>, model: Model, args: &[u64]) -> Result<u64> {
    let kernel = matches!(
        model,
        Model::KernelCounter | Model::KernelTime | Model::InterruptTime
    );
    ensure!(
        !kernel || engine.get_data().apis.kernel_mode,
        "Kernel time API requires a native driver target"
    );
    if !matches!(model, Model::Frequency) {
        engine.get_data_mut().clock.observe()?;
    }
    let value = match model {
        Model::Frequency => 10_000_000,
        Model::FileTime | Model::KernelTime => engine.get_data().clock.utc_filetime,
        _ => engine.get_data().clock.qpc(),
    };
    if matches!(model, Model::InterruptTime) {
        return Ok(value);
    }
    if matches!(model, Model::KernelCounter) && args[0] == 0 {
        return Ok(value);
    }
    if matches!(model, Model::FileTime) && args[0] == 0 {
        return Ok(0);
    }
    if let Err(error) = require(engine, args[0], 8, P::WRITE) {
        if matches!(model, Model::Counter | Model::Frequency) {
            engine.get_data_mut().apis.last_error = 998;
            return Ok(0);
        }
        return Err(error);
    }
    crate::cpu::write(
        engine,
        args[0],
        &if matches!(model, Model::KernelCounter) {
            10_000_000u64
        } else {
            value
        }
        .to_le_bytes(),
    )?;
    Ok(if matches!(model, Model::KernelCounter) {
        value
    } else if matches!(model, Model::Counter | Model::Frequency) {
        1
    } else {
        0
    })
}
