//! The kernel32 local atom table: `AddAtom`, `FindAtom`, `GetAtomName` and
//! `DeleteAtom`, as the installed x86 and x64 libraries behave.
//!
//! Integer atoms (below 0xC000) need no table: a pointer below 0x10000 or a
//! `#` followed only by decimal digits names one. String atoms are counted
//! references in a table of 0x4000 slots, numbered from 0xC000; a freed slot is
//! reused last-in, first-out. Names compare without regard to ASCII case only.
//! None of these calls clears the last error on success.
use super::*;
use emumee_core::codepage::CodePage;

const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_INVALID_NAME: u32 = 123;
const ERROR_MORE_DATA: u32 = 234;
const FIRST_STRING_ATOM: u32 = 0xC000;
const SLOTS: usize = 0x4000;
const MAX_NAME: usize = 255;
/// Bound on a guest name read, in code units; a longer name is rejected.
const READ_LIMIT: u64 = 0x8000;

#[derive(Clone, Copy)]
pub(super) enum Call {
    Add { wide: bool },
    Find { wide: bool },
    Name { wide: bool },
    Delete,
}

struct Entry {
    name: Vec<u16>,
    references: u32,
}

#[derive(Default)]
pub(crate) struct State {
    slots: Vec<Option<Entry>>,
    free: Vec<usize>,
}

impl State {
    fn find(&self, name: &[u16]) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|entry| entry.name.len() == name.len() && entry.name.iter().zip(name).all(|(a, b)| fold(*a) == fold(*b)))
        })
    }

    fn entry(&mut self, atom: u32) -> Option<&mut Entry> {
        let index = atom.checked_sub(FIRST_STRING_ATOM)? as usize;
        self.slots.get_mut(index)?.as_mut()
    }
}

pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T)> {
    if module != "kernel32" {
        return None;
    }
    Some(match name {
        "AddAtomA" => (Call::Add { wide: false }, 1, T::U32),
        "AddAtomW" => (Call::Add { wide: true }, 1, T::U32),
        "FindAtomA" => (Call::Find { wide: false }, 1, T::U32),
        "FindAtomW" => (Call::Find { wide: true }, 1, T::U32),
        "GetAtomNameA" => (Call::Name { wide: false }, 3, T::U32),
        "GetAtomNameW" => (Call::Name { wide: true }, 3, T::U32),
        "DeleteAtom" => (Call::Delete, 1, T::U32),
        _ => return None,
    })
}

/// Only ASCII letters fold; other characters compare exactly.
fn fold(unit: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) { unit - 32 } else { unit }
}

fn fail(engine: &mut Unicorn<Trace>, error: u32) -> u64 {
    engine.get_data_mut().apis.last_error = error;
    0
}

/// The guest name as UTF-16 code units; `None` when it exceeds the read bound.
/// An unreadable name faults, as it does natively.
fn name(engine: &Unicorn<Trace>, at: u64, wide: bool) -> Result<Option<Vec<u16>>> {
    let width = if wide { 2 } else { 1 };
    let mut units = vec![];
    for index in 0..READ_LIMIT {
        let bytes = read(engine, at.wrapping_add(index * width), width)?;
        let unit = if wide { u16::from_le_bytes([bytes[0], bytes[1]]) } else { u16::from(bytes[0]) };
        if unit == 0 {
            if wide {
                return Ok(Some(units));
            }
            let raw: Vec<u8> = units.iter().map(|unit| *unit as u8).collect();
            let text = CodePage::Ansi1252.decode(&raw).unwrap_or_default();
            return Ok(Some(text.encode_utf16().collect()));
        }
        units.push(unit);
    }
    Ok(None)
}

enum Parsed {
    Integer(u32),
    Invalid,
    Text(Vec<u16>),
}

/// `#` and decimal digits only name an integer atom; the value wraps at 32 bits.
fn parse(units: Vec<u16>) -> Parsed {
    let digits = units.get(1..).unwrap_or_default();
    if units.first() == Some(&u16::from(b'#'))
        && !digits.is_empty()
        && digits.iter().all(|unit| (u16::from(b'0')..=u16::from(b'9')).contains(unit))
    {
        let value = digits.iter().fold(0u32, |value, unit| {
            value.wrapping_mul(10).wrapping_add(u32::from(unit - u16::from(b'0')))
        });
        return if value == 0 || value >= FIRST_STRING_ATOM { Parsed::Invalid } else { Parsed::Integer(value) };
    }
    Parsed::Text(units)
}

fn lookup(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool, add: bool) -> Result<u64> {
    let pointer = args[0];
    if pointer >> 16 == 0 {
        // MAKEINTATOM: zero answers 0 and keeps the last error.
        return Ok(match pointer as u32 {
            0 => 0,
            value if value < FIRST_STRING_ATOM => u64::from(value),
            _ => fail(engine, ERROR_INVALID_PARAMETER),
        });
    }
    let Some(units) = name(engine, pointer, wide)? else {
        return Ok(fail(engine, if add { ERROR_INVALID_PARAMETER } else { ERROR_FILE_NOT_FOUND }));
    };
    if units.is_empty() {
        return Ok(fail(engine, ERROR_INVALID_NAME));
    }
    let units = match parse(units) {
        Parsed::Integer(value) => return Ok(u64::from(value)),
        Parsed::Invalid => return Ok(fail(engine, ERROR_INVALID_PARAMETER)),
        Parsed::Text(units) => units,
    };
    if units.len() > MAX_NAME {
        return Ok(fail(engine, if add { ERROR_INVALID_PARAMETER } else { ERROR_FILE_NOT_FOUND }));
    }
    let state = &mut engine.get_data_mut().apis.atoms;
    if let Some(index) = state.find(&units) {
        if add {
            let entry = state.slots[index].as_mut().expect("found slot");
            entry.references = entry.references.saturating_add(1);
        }
        return Ok(u64::from(FIRST_STRING_ATOM) + index as u64);
    }
    if !add {
        return Ok(fail(engine, ERROR_FILE_NOT_FOUND));
    }
    let entry = Entry { name: units, references: 1 };
    let index = if let Some(index) = state.free.pop() {
        state.slots[index] = Some(entry);
        index
    } else if state.slots.len() < SLOTS {
        state.slots.push(Some(entry));
        state.slots.len() - 1
    } else {
        return Ok(fail(engine, ERROR_NOT_ENOUGH_MEMORY));
    };
    Ok(u64::from(FIRST_STRING_ATOM) + index as u64)
}

fn atom_name(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool) -> Result<u64> {
    // ATOM and int are the typed widths; upper register bits are ignored.
    let (atom, buffer, size) = (u32::from(args[0] as u16), args[1], args[2] as u32 as i32);
    if size == 0 {
        return Ok(fail(engine, ERROR_MORE_DATA));
    }
    if atom == 0 {
        return Ok(fail(engine, ERROR_INVALID_PARAMETER));
    }
    let units: Vec<u16> = if atom < FIRST_STRING_ATOM {
        format!("#{atom}").encode_utf16().collect()
    } else {
        match engine.get_data_mut().apis.atoms.entry(atom) {
            Some(entry) => entry.name.clone(),
            None => return Ok(fail(engine, ERROR_INVALID_HANDLE)),
        }
    };
    if wide && buffer == 0 && size > 0 {
        // The wide query with no buffer reports the given size untouched.
        return Ok(size as u64);
    }
    if size == 1 {
        return Ok(fail(engine, ERROR_INSUFFICIENT_BUFFER));
    }
    let bytes: Vec<u8> = if wide {
        units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
    } else {
        let text = String::from_utf16_lossy(&units);
        CodePage::Ansi1252.encode(&text, b'?').0
    };
    let width = if wide { 2 } else { 1 };
    let length = bytes.len() / width;
    let count = if size < 0 { length } else { length.min(size as usize - 1) };
    let mut output = bytes[..count * width].to_vec();
    output.extend(std::iter::repeat_n(0, width));
    // A null buffer faults on the store, as it does natively.
    require(engine, buffer, output.len() as u64, P::WRITE)?;
    crate::cpu::write(engine, buffer, &output)?;
    Ok(count as u64)
}

pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    match call {
        Call::Add { wide } => lookup(engine, args, wide, true),
        Call::Find { wide } => lookup(engine, args, wide, false),
        Call::Name { wide } => atom_name(engine, args, wide),
        Call::Delete => {
            let atom = u32::from(args[0] as u16);
            if atom < FIRST_STRING_ATOM {
                return Ok(0);
            }
            let state = &mut engine.get_data_mut().apis.atoms;
            let Some(entry) = state.entry(atom) else {
                return Ok(fail(engine, ERROR_INVALID_HANDLE));
            };
            entry.references -= 1;
            if entry.references == 0 {
                let index = (atom - FIRST_STRING_ATOM) as usize;
                state.slots[index] = None;
                state.free.push(index);
            }
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn integer_names_wrap_and_bound() {
        assert!(matches!(parse(units("#5")), Parsed::Integer(5)));
        assert!(matches!(parse(units(&format!("#{}5", "0".repeat(300)))), Parsed::Integer(5)));
        assert!(matches!(parse(units("#4294967301")), Parsed::Integer(5)));
        assert!(matches!(parse(units("#49151")), Parsed::Integer(49151)));
        for invalid in ["#0", "#49152", "#65536", "#99999999999"] {
            assert!(matches!(parse(units(invalid)), Parsed::Invalid), "{invalid}");
        }
        for text in ["#", "#+5", "#5 ", " #5", "#0x10", "#-1", "#12x"] {
            assert!(matches!(parse(units(text)), Parsed::Text(_)), "{text}");
        }
    }

    #[test]
    fn only_ascii_folds() {
        let mut state = State::default();
        state.slots.push(Some(Entry { name: units("Äb"), references: 1 }));
        state.slots.push(Some(Entry { name: units("Alpha"), references: 1 }));
        assert_eq!(state.find(&units("ÄB")), Some(0));
        assert_eq!(state.find(&units("äB")), None);
        assert_eq!(state.find(&units("aLpHa")), Some(1));
        assert_eq!(definition("kernel32", "GetAtomNameW").map(|(_, count, _)| count), Some(3));
        assert!(definition("kernelbase", "AddAtomA").is_none());
    }
}
