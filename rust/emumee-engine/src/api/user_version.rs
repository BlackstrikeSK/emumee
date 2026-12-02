//! Persona-backed version APIs with the primary image's compatibility view.
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Layout {
    Ansi,
    Wide,
    Native,
    Generic,
}

impl Layout {
    fn base_size(self, size: usize) -> usize {
        match self {
            Self::Ansi => 148,
            Self::Wide | Self::Native => 276,
            Self::Generic if matches!(size, 276 | 284) => 276,
            Self::Generic => 148,
        }
    }

    fn version(self, engine: &Unicorn<Trace>) -> (u32, u32, u32) {
        let trace = engine.get_data();
        let build = trace.machine.windows_build();
        match self {
            Self::Native | Self::Generic => (10, 0, build),
            Self::Ansi | Self::Wide => trace.process.version_compatibility.win32_version(build),
        }
    }

    fn suite_mask(self) -> u16 {
        if matches!(self, Self::Generic) {
            0x100
        } else {
            0
        }
    }

    fn status(
        self,
        engine: &mut Unicorn<Trace>,
        result: Result<(), Failure>,
        invalid: u32,
    ) -> Result<u64> {
        if matches!(self, Self::Native) {
            return Ok(match result {
                Ok(()) => 0,
                Err(Failure::Invalid) => 0xc000000d,
                Err(Failure::Denied(_)) => 0xc0000005,
                Err(Failure::Mismatch) => 0xc0000059,
            });
        }
        let error = match result {
            Ok(()) => return Ok(1),
            Err(Failure::Invalid) => invalid,
            Err(Failure::Denied(error)) if matches!(self, Self::Generic) => return Err(error),
            Err(Failure::Denied(_)) => 998,
            Err(Failure::Mismatch) => 1150,
        };
        engine.get_data_mut().apis.last_error = error;
        Ok(0)
    }
}

enum Failure {
    Invalid,
    Denied(anyhow::Error),
    Mismatch,
}

fn write(engine: &mut Unicorn<Trace>, address: u64, bytes: &[u8]) -> Result<()> {
    require(engine, address, bytes.len() as u64, P::WRITE)?;
    crate::cpu::write(engine, address, bytes)
}

fn header(
    engine: &Unicorn<Trace>,
    address: u64,
    layout: Layout,
) -> Result<(usize, usize), Failure> {
    if address == 0 && !matches!(layout, Layout::Generic) {
        return Err(Failure::Invalid);
    }
    let bytes = read(engine, address, 4).map_err(Failure::Denied)?;
    let size = u32::from_le_bytes(bytes.try_into().unwrap()) as usize;
    Ok((size, layout.base_size(size)))
}

pub(super) fn packed(engine: &Unicorn<Trace>) -> u64 {
    let (major, minor, build) = Layout::Wide.version(engine);
    u64::from((build << 16) | (minor << 8) | major)
}

pub(super) fn info(engine: &mut Unicorn<Trace>, address: u64, layout: Layout) -> Result<u64> {
    let result = (|| {
        let (size, basic) = header(engine, address, layout)?;
        if size != basic && size != basic + 8 {
            return Err(Failure::Invalid);
        }
        let (major, minor, build) = layout.version(engine);
        let mut bytes = vec![0; size];
        for (slot, value) in [size as u32, major, minor, build, 2]
            .into_iter()
            .enumerate()
        {
            bytes[slot * 4..slot * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        if size > basic {
            bytes[basic + 4..basic + 6].copy_from_slice(&layout.suite_mask().to_le_bytes());
            bytes[basic + 6] = 1;
        }
        write(engine, address, &bytes).map_err(Failure::Denied)
    })();
    layout.status(engine, result, 87)
}

pub(super) fn numbers(engine: &mut Unicorn<Trace>, args: &[u64]) -> Result<u64> {
    let (major, minor, build) = Layout::Native.version(engine);
    for (address, value) in args.iter().copied().zip([major, minor, build | 0xf0000000]) {
        if address != 0 {
            write(engine, address, &value.to_le_bytes())?;
        }
    }
    Ok(0)
}

fn predicate(left: u32, right: u32, op: u8) -> bool {
    match op {
        1 => left == right,
        2 => left > right,
        3 => left >= right,
        4 => left < right,
        5 => left <= right,
        6 => left & right == right,
        7 => left & right != 0,
        _ => false,
    }
}

fn compare(
    engine: &Unicorn<Trace>,
    address: u64,
    selected: u32,
    mask: u64,
    layout: Layout,
) -> Result<(), Failure> {
    let generic = matches!(layout, Layout::Generic);
    let invalid_type = selected == 0 || selected & !0xff != 0;
    if generic && (invalid_type || mask == 0) {
        return Err(Failure::Invalid);
    }
    let (size, basic) = header(engine, address, layout)?;
    if size != basic + 8 {
        return Err(Failure::Invalid);
    }
    let requested = read(engine, address, size as u64).map_err(Failure::Denied)?;
    if invalid_type {
        return Err(Failure::Invalid);
    }
    let dword = |at: usize| u32::from_le_bytes(requested[at..at + 4].try_into().unwrap());
    let word = |at: usize| {
        u32::from(u16::from_le_bytes(
            requested[at..at + 2].try_into().unwrap(),
        ))
    };
    let (major, minor, build) = layout.version(engine);
    let actual = [
        minor,
        major,
        build,
        2,
        0,
        0,
        u32::from(layout.suite_mask()),
        1,
    ];
    let requested = [
        dword(8),
        dword(4),
        dword(12),
        dword(16),
        word(basic + 2),
        word(basic),
        word(basic + 4),
        u32::from(requested[basic + 6]),
    ];
    let enabled = |slot: usize| selected & (1 << slot) != 0;
    let order = [1, 0, 5, 4];
    let first = order.into_iter().find(|&slot| enabled(slot));
    let operator = |slot: usize| {
        let slot = if generic && order.contains(&slot) {
            first.unwrap_or(slot)
        } else {
            slot
        };
        ((mask >> (slot * 3)) & 7) as u8
    };
    for slot in (0..8).filter(|&slot| enabled(slot)) {
        let allowed = if slot == 6 { 6..=7 } else { 1..=5 };
        if !allowed.contains(&operator(slot)) {
            return Err(Failure::Invalid);
        }
    }
    // Equal components continue to the next selected field. Each component
    // has its own condition and the first difference settles the tuple.
    let mut hierarchy = order.into_iter().filter(|&slot| enabled(slot)).peekable();
    while let Some(slot) = hierarchy.next() {
        if actual[slot] != requested[slot] || hierarchy.peek().is_none() {
            if !predicate(actual[slot], requested[slot], operator(slot)) {
                return Err(Failure::Mismatch);
            }
            break;
        }
    }
    for slot in [2, 3, 6, 7].into_iter().filter(|&slot| enabled(slot)) {
        let operation = operator(slot);
        if generic && slot == 6 && operation == 7 && requested[slot] == 0 {
            continue;
        }
        if !predicate(actual[slot], requested[slot], operation) {
            return Err(Failure::Mismatch);
        }
    }
    Ok(())
}

pub(super) fn verify(engine: &mut Unicorn<Trace>, args: &[u64], layout: Layout) -> Result<u64> {
    let mask = if engine.get_data().architecture == Architecture::X86 {
        args[2] | (args[3] << 32)
    } else {
        args[2]
    };
    let result = compare(engine, args[0], args[1] as u32, mask, layout);
    let invalid = if matches!(layout, Layout::Generic) {
        160
    } else {
        87
    };
    layout.status(engine, result, invalid)
}
