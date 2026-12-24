//! The advapi32 CryptoAPI providers: contexts, hashes, derived keys and
//! decryption, with the algorithm sets, key sizes, salts, errors and object
//! lifetimes of the installed Microsoft providers.
//!
//! Key containers live in guest state only. Every provider error is the last
//! error Windows sets, and handles are valid only while their provider is.
use super::*;
use emumee_core::legacy_ciphers::{BlockCipher, md2, md4};

const CALG_MD2: u32 = 0x8001;
const CALG_MD4: u32 = 0x8002;
const CALG_MD5: u32 = 0x8003;
const CALG_SHA1: u32 = 0x8004;
const CALG_MAC: u32 = 0x8005;
const CALG_SSL3_SHAMD5: u32 = 0x8008;
const CALG_TLS1PRF: u32 = 0x800a;
const CALG_HMAC: u32 = 0x8009;
const CALG_SHA_256: u32 = 0x800c;
const CALG_SHA_384: u32 = 0x800d;
const CALG_SHA_512: u32 = 0x800e;
const CALG_DES: u32 = 0x6601;
const CALG_RC2: u32 = 0x6602;
const CALG_3DES: u32 = 0x6603;
const CALG_3DES_112: u32 = 0x6609;
const CALG_AES_128: u32 = 0x660e;
const CALG_AES_192: u32 = 0x660f;
const CALG_AES_256: u32 = 0x6610;
const CALG_RC4: u32 = 0x6801;
/// Algorithms the RSA providers have, but not as hashes.
const RSA_KEY_ALGS: [u32; 11] = [
    CALG_DES,
    CALG_RC2,
    CALG_3DES,
    CALG_3DES_112,
    CALG_AES_128,
    CALG_AES_192,
    CALG_AES_256,
    CALG_RC4,
    0x2400, // CALG_RSA_SIGN
    0xa400, // CALG_RSA_KEYX
    0xaa02, // CALG_DH_EPHEM
];

const HP_ALGID: u32 = 1;
const HP_HASHVAL: u32 = 2;
const HP_HASHSIZE: u32 = 4;

const CRYPT_NEWKEYSET: u32 = 0x8;
const CRYPT_DELETEKEYSET: u32 = 0x10;
const CRYPT_MACHINE_KEYSET: u32 = 0x20;
const CRYPT_SILENT: u32 = 0x40;
/// Any of these bits asks for a context without a key container.
const CRYPT_VERIFYCONTEXT: u32 = 0xf000_0000;

const CRYPT_USERDATA: u32 = 0x1;
const CRYPT_EXPORTABLE: u32 = 0x1;
const CRYPT_CREATE_SALT: u32 = 0x4;
const CRYPT_UPDATE_KEY: u32 = 0x8;
const CRYPT_NO_SALT: u32 = 0x10;
const CRYPT_SERVER: u32 = 0x400;
/// CRYPT_DECRYPT_RSA_NO_PADDING_CHECK and CRYPT_OAEP; symmetric keys ignore both.
const DECRYPT_FLAGS: u32 = 0x60;

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_SUPPORTED: u32 = 50;
const NTE_BAD_UID: u32 = 0x8009_0001;
const NTE_BAD_HASH: u32 = 0x8009_0002;
const NTE_BAD_KEY: u32 = 0x8009_0003;
const NTE_BAD_LEN: u32 = 0x8009_0004;
const NTE_BAD_DATA: u32 = 0x8009_0005;
const NTE_BAD_ALGID: u32 = 0x8009_0008;
const NTE_BAD_FLAGS: u32 = 0x8009_0009;
const NTE_BAD_TYPE: u32 = 0x8009_000a;
const NTE_BAD_HASH_STATE: u32 = 0x8009_000c;
const NTE_EXISTS: u32 = 0x8009_000f;
const NTE_BAD_PROV_TYPE: u32 = 0x8009_0014;
const NTE_BAD_KEYSET: u32 = 0x8009_0016;
const NTE_PROV_TYPE_NOT_DEF: u32 = 0x8009_0017;
const NTE_KEYSET_NOT_DEF: u32 = 0x8009_0019;
const NTE_PROV_TYPE_NO_MATCH: u32 = 0x8009_001b;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Csp {
    Base,
    Strong,
    Enhanced,
    Aes,
    Dss,
    DssDh,
    EnhancedDssDh,
    DhSchannel,
    RsaSchannel,
}

/// Provider names with their types. The first entry of a type is its default.
const PROVIDERS: [(&str, u32, Csp); 9] = [
    ("Microsoft Strong Cryptographic Provider", 1, Csp::Strong),
    ("Microsoft Base Cryptographic Provider v1.0", 1, Csp::Base),
    ("Microsoft Enhanced Cryptographic Provider v1.0", 1, Csp::Enhanced),
    ("Microsoft Base DSS Cryptographic Provider", 3, Csp::Dss),
    ("Microsoft RSA SChannel Cryptographic Provider", 12, Csp::RsaSchannel),
    (
        "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider",
        13,
        Csp::EnhancedDssDh,
    ),
    ("Microsoft Base DSS and Diffie-Hellman Cryptographic Provider", 13, Csp::DssDh),
    ("Microsoft DH SChannel Cryptographic Provider", 18, Csp::DhSchannel),
    ("Microsoft Enhanced RSA and AES Cryptographic Provider", 24, Csp::Aes),
];
const SMART_CARD: &str = "Microsoft Base Smart Card Crypto Provider";

impl Csp {
    fn find(name: &str, kind: u32) -> Result<std::result::Result<Self, u32>> {
        if !(1..=999).contains(&kind) {
            return Ok(Err(NTE_BAD_PROV_TYPE));
        }
        if name.is_empty() {
            return Ok(PROVIDERS
                .iter()
                .find(|provider| provider.1 == kind)
                .map(|provider| provider.2)
                .ok_or(NTE_PROV_TYPE_NOT_DEF));
        }
        ensure!(
            !name.eq_ignore_ascii_case(SMART_CARD),
            "The smart card provider is not modeled"
        );
        Ok(match PROVIDERS.iter().find(|provider| provider.0.eq_ignore_ascii_case(name)) {
            Some(provider) if provider.1 == kind => Ok(provider.2),
            Some(_) => Err(NTE_PROV_TYPE_NO_MATCH),
            None => Err(NTE_KEYSET_NOT_DEF),
        })
    }

    /// The providers of the RSA library. The DSS and Diffie-Hellman providers come
    /// from another one, with its own order of checks and its own errors. Neither
    /// library knows the other's handles.
    fn rsa(self) -> bool {
        matches!(self, Self::Base | Self::Strong | Self::Enhanced | Self::Aes | Self::RsaSchannel)
    }

    /// The export-grade providers, held to 56-bit keys and 40 effective RC2 bits.
    fn weak(self) -> bool {
        matches!(self, Self::Base | Self::DssDh)
    }

    fn hashes(self, alg: u32) -> bool {
        match alg {
            CALG_MD5 | CALG_SHA1 => true,
            CALG_SSL3_SHAMD5 => self.rsa(),
            CALG_MD2 | CALG_MD4 => self.rsa() && self != Self::RsaSchannel,
            CALG_SHA_256 | CALG_SHA_384 | CALG_SHA_512 => self == Self::Aes,
            _ => false,
        }
    }

    /// The key length in bits for `requested` bits (0 for the default), or the error.
    fn key_bits(self, alg: u32, requested: u32) -> std::result::Result<u32, u32> {
        let offered = match alg {
            _ if self == Self::Dss => false,
            CALG_RC2 | CALG_RC4 | CALG_DES => true,
            CALG_3DES | CALG_3DES_112 => !self.weak(),
            CALG_AES_128 | CALG_AES_256 => matches!(self, Self::Aes | Self::RsaSchannel),
            CALG_AES_192 => self == Self::Aes,
            _ => false,
        };
        if !offered {
            return Err(NTE_BAD_ALGID);
        }
        let valid = |sizes: &[u32], bits: u32| {
            if requested == 0 || sizes.contains(&requested) { Ok(bits) } else { Err(NTE_BAD_FLAGS) }
        };
        match alg {
            CALG_DES => valid(&[56, 64], 64),
            CALG_3DES => valid(&[168, 192], 192),
            CALG_3DES_112 => valid(&[112, 128], 128),
            CALG_AES_128 => valid(&[128], 128),
            CALG_AES_192 => valid(&[192], 192),
            CALG_AES_256 => valid(&[256], 256),
            _ if requested == 0 => {
                Ok(if self.weak() || self == Self::DhSchannel { 40 } else { 128 })
            }
            _ => {
                let most = if self.weak() { 56 } else { 128 };
                if (40..=most).contains(&requested) && requested % 8 == 0 {
                    Ok(requested)
                } else {
                    Err(NTE_BAD_FLAGS)
                }
            }
        }
    }

    /// The salt that follows a stream or RC2 key of `bits` bits cut from `hash`.
    fn salt(self, bits: u32, flags: u32, hash: &[u8]) -> Vec<u8> {
        let create = flags & CRYPT_CREATE_SALT != 0;
        let created = match self {
            Self::Base | Self::Strong => create,
            Self::DssDh | Self::EnhancedDssDh | Self::DhSchannel => {
                create && flags & CRYPT_NO_SALT == 0 && bits == 40
            }
            _ => false,
        };
        if created {
            let mut salt: Vec<u8> =
                hash.iter().skip(bits as usize / 8).take(11).copied().collect();
            salt.resize(11, 0);
            salt
        } else if bits == 40 && !create && flags & CRYPT_NO_SALT == 0 {
            vec![0; 11]
        } else {
            Vec::new()
        }
    }
}

#[derive(Clone, Debug)]
struct Hash {
    provider: u64,
    alg: u32,
    data: Vec<u8>,
    /// Reading the value or deriving a key ends the hash.
    finished: bool,
}

impl Hash {
    /// Append data the way CryptHashData does, or name the error. Only the RSA
    /// library accepts empty data for a finished hash.
    fn update(&mut self, bytes: &[u8], rsa: bool) -> std::result::Result<(), u32> {
        if bytes.is_empty() && (rsa || !self.finished) {
            return Ok(());
        }
        if self.finished {
            return Err(NTE_BAD_HASH_STATE);
        }
        if self.alg == CALG_SSL3_SHAMD5 {
            return Err(ERROR_INVALID_HANDLE);
        }
        self.data.extend_from_slice(bytes);
        Ok(())
    }
}

#[derive(Clone, Debug)]
enum Cipher {
    Stream(Box<Rc4>),
    Block { cipher: BlockCipher, chain: Vec<u8> },
}

#[derive(Clone, Debug)]
struct Key {
    provider: u64,
    fresh: Cipher,
    current: Cipher,
}

#[derive(Default)]
pub(super) struct State {
    providers: BTreeMap<u64, Csp>,
    hashes: BTreeMap<u64, Hash>,
    keys: BTreeMap<u64, Key>,
    /// Lowercase container names; the default container is the empty name.
    containers: BTreeSet<String>,
}

#[derive(Clone, Copy)]
pub(in crate::api) enum Call {
    AcquireContext { wide: bool },
    ReleaseContext,
    CreateHash,
    HashData,
    GetHashParam,
    DestroyHash,
    DeriveKey,
    Decrypt,
    GenRandom,
}

fn digest(alg: u32, data: &[u8]) -> Vec<u8> {
    match alg {
        CALG_MD2 => md2(data).to_vec(),
        CALG_MD4 => md4(data).to_vec(),
        CALG_MD5 => md5(data).to_vec(),
        CALG_SHA1 => sha1(data).to_vec(),
        CALG_SHA_256 => Sha256::digest(data).to_vec(),
        CALG_SHA_384 => Sha384::digest(data).to_vec(),
        CALG_SHA_512 => Sha512::digest(data).to_vec(),
        _ => unreachable!("a hash object holds a digest algorithm"),
    }
}

fn digest_size(alg: u32) -> u32 {
    match alg {
        CALG_MD2 | CALG_MD4 | CALG_MD5 => 16,
        CALG_SHA1 => 20,
        CALG_SHA_256 => 32,
        CALG_SSL3_SHAMD5 => 36,
        CALG_SHA_384 => 48,
        _ => 64,
    }
}

/// The key bytes CryptDeriveKey takes from a hash value. Triple DES and AES keys
/// from a digest older than SHA-2 come from its padded expansion.
fn key_material(alg: u32, hash_alg: u32, value: &[u8], length: usize) -> Vec<u8> {
    let expand = matches!(hash_alg, CALG_MD2 | CALG_MD4 | CALG_MD5 | CALG_SHA1)
        && matches!(alg, CALG_3DES | CALG_AES_128 | CALG_AES_192 | CALG_AES_256);
    let mut material = if expand {
        [0x36u8, 0x5c]
            .into_iter()
            .flat_map(|pad| {
                let mut block = [pad; 64];
                for (byte, part) in block.iter_mut().zip(value) {
                    *byte ^= part;
                }
                digest(hash_alg, &block)
            })
            .collect()
    } else {
        value.to_vec()
    };
    material.truncate(length);
    material
}

fn build_cipher(csp: Csp, alg: u32, bits: u32, flags: u32, hash_alg: u32, value: &[u8]) -> Cipher {
    let mut key = key_material(alg, hash_alg, value, bits as usize / 8);
    if matches!(alg, CALG_RC2 | CALG_RC4) {
        key.extend(csp.salt(bits, flags, value));
    }
    let cipher = match alg {
        CALG_RC4 => return Cipher::Stream(Box::new(Rc4::new(&key))),
        CALG_RC2 => BlockCipher::rc2(&key, if csp.weak() { 40 } else { bits as usize }),
        CALG_DES | CALG_3DES | CALG_3DES_112 => BlockCipher::des(&key),
        _ => BlockCipher::aes(&key),
    };
    let chain = vec![0; cipher.block_size()];
    Cipher::Block { cipher, chain }
}

/// What a final block decryption leaves behind.
struct Unpadded {
    /// The plaintext length Windows stores, even when the padding is bad.
    length: u32,
    /// How many plaintext bytes reach the caller's buffer.
    copied: usize,
    valid: bool,
}

/// Strip PKCS #5 padding from decrypted `data`, which holds at least one block.
fn unpad(data: &[u8], block: usize) -> Unpadded {
    let pad = data[data.len() - 1];
    let count = usize::from(pad);
    let length = (data.len() as u32).wrapping_sub(u32::from(pad));
    Unpadded {
        length,
        copied: data.len() - block + (length as usize & (block - 1)),
        valid: (1..=block).contains(&count)
            && data[data.len() - count..].iter().all(|byte| *byte == pad),
    }
}

impl State {
    fn rsa(&self, provider: u64) -> bool {
        self.providers.get(&provider).is_some_and(|csp| csp.rsa())
    }

    /// Why `provider` refuses a hash that another provider owns.
    fn hash_owner(&self, provider: u64, hash: &Hash) -> std::result::Result<(), u32> {
        let rsa = self.rsa(provider);
        if hash.provider == provider {
            Ok(())
        } else if rsa != self.rsa(hash.provider) {
            Err(ERROR_INVALID_PARAMETER)
        } else {
            Err(if rsa { NTE_BAD_UID } else { NTE_BAD_HASH })
        }
    }
}

fn state<'a>(engine: &'a mut Unicorn<Trace>) -> &'a mut State {
    &mut engine.get_data_mut().apis.crypto.provider
}

pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    let result = match call {
        Call::AcquireContext { wide } => acquire(engine, args, wide)?,
        Call::ReleaseContext => release(engine, args),
        Call::CreateHash => create_hash(engine, args)?,
        Call::HashData => hash_data(engine, args)?,
        Call::GetHashParam => hash_param(engine, args)?,
        Call::DestroyHash => {
            state(engine).hashes.remove(&args[0]).map(drop).ok_or(ERROR_INVALID_PARAMETER)
        }
        Call::DeriveKey => derive_key(engine, args)?,
        Call::Decrypt => decrypt(engine, args)?,
        Call::GenRandom => {
            // CryptGenRandom(hProv, dwLen, pbBuffer).
            if args[2] == 0 || !state(engine).providers.contains_key(&args[0]) {
                Err(ERROR_INVALID_PARAMETER)
            } else {
                random_into(engine, args[2], args[1] as u32 as u64)?;
                Ok(())
            }
        }
    };
    match result {
        Ok(()) => {
            // Only these two clear the last error on success.
            let clears = match call {
                Call::AcquireContext { .. } => true,
                Call::Decrypt => {
                    let state = state(engine);
                    state.keys.get(&args[0]).is_some_and(|key| state.rsa(key.provider))
                }
                _ => false,
            };
            if clears {
                engine.get_data_mut().apis.last_error = 0;
            }
            Ok(1)
        }
        Err(code) => fail(engine, code),
    }
}

type Outcome = Result<std::result::Result<(), u32>>;

/// CryptAcquireContext(phProv, szContainer, szProvider, dwProvType, dwFlags).
fn acquire(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool) -> Outcome {
    let text = |engine: &Unicorn<Trace>, address: u64| {
        if address == 0 { Ok(String::new()) } else { files::path(engine, address, wide) }
    };
    let container = text(engine, args[1])?.to_lowercase();
    let csp = match Csp::find(&text(engine, args[2])?, args[3] as u32)? {
        Ok(csp) => csp,
        Err(code) => return Ok(Err(code)),
    };
    if args[0] == 0 {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    }
    write_handle(engine, args[0], 0)?;
    let flags = args[4] as u32;
    let known = CRYPT_VERIFYCONTEXT
        | CRYPT_NEWKEYSET
        | CRYPT_DELETEKEYSET
        | CRYPT_MACHINE_KEYSET
        | CRYPT_SILENT;
    let verify = flags & CRYPT_VERIFYCONTEXT != 0;
    if flags & !known != 0 || verify && !container.is_empty() {
        return Ok(Err(NTE_BAD_FLAGS));
    }
    let delete = flags & CRYPT_DELETEKEYSET != 0;
    if verify {
        if delete {
            return Ok(Err(ERROR_INVALID_PARAMETER));
        }
    } else if delete {
        // Deleting a container opens no context.
        let removed = state(engine).containers.remove(&container);
        return Ok(if removed { Ok(()) } else { Err(NTE_BAD_KEYSET) });
    } else if flags & CRYPT_NEWKEYSET != 0 {
        if !state(engine).containers.insert(container) {
            return Ok(Err(NTE_EXISTS));
        }
    } else if !state(engine).containers.contains(&container) {
        return Ok(Err(NTE_BAD_KEYSET));
    }
    let handle = engine.get_data_mut().apis.crypto.handle();
    state(engine).providers.insert(handle, csp);
    write_handle(engine, args[0], handle)?;
    Ok(Ok(()))
}

/// CryptReleaseContext(hProv, dwFlags). Nonzero flags fail but still release.
fn release(engine: &mut Unicorn<Trace>, args: &[u64]) -> std::result::Result<(), u32> {
    let state = state(engine);
    if state.providers.remove(&args[0]).is_none() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    state.hashes.retain(|_, hash| hash.provider != args[0]);
    state.keys.retain(|_, key| key.provider != args[0]);
    if args[1] as u32 == 0 { Ok(()) } else { Err(NTE_BAD_FLAGS) }
}

/// CryptCreateHash(hProv, Algid, hKey, dwFlags, phHash).
fn create_hash(engine: &mut Unicorn<Trace>, args: &[u64]) -> Outcome {
    let (provider, alg, key) = (args[0], args[1] as u32, args[2]);
    let state = state(engine);
    let Some(csp) = state.providers.get(&provider).copied() else {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    };
    // Whether the key comes from this provider's library.
    let known = match state.keys.get(&key) {
        _ if args[4] == 0 => return Ok(Err(ERROR_INVALID_PARAMETER)),
        None if key != 0 => return Ok(Err(ERROR_INVALID_PARAMETER)),
        None => true,
        Some(object) => state.rsa(object.provider) == csp.rsa(),
    };
    if !known && !csp.rsa() {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    }
    if args[3] as u32 != 0 {
        return Ok(Err(NTE_BAD_FLAGS));
    }
    let keyed = matches!(alg, CALG_MAC | CALG_HMAC | CALG_TLS1PRF);
    if !csp.rsa() && !keyed && !csp.hashes(alg) {
        return Ok(Err(NTE_BAD_ALGID));
    }
    if keyed != (key != 0) {
        return Ok(Err(NTE_BAD_KEY));
    }
    if !known {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    }
    ensure!(!keyed, "Keyed CryptoAPI hashes are not modeled");
    if !csp.hashes(alg) {
        let other = RSA_KEY_ALGS.contains(&alg);
        return Ok(Err(if other { ERROR_NOT_SUPPORTED } else { NTE_BAD_ALGID }));
    }
    let handle = engine.get_data_mut().apis.crypto.handle();
    write_handle(engine, args[4], handle)?;
    let hash = Hash { provider, alg, data: Vec::new(), finished: false };
    self::state(engine).hashes.insert(handle, hash);
    Ok(Ok(()))
}

/// CryptHashData(hHash, pbData, dwDataLen, dwFlags).
fn hash_data(engine: &mut Unicorn<Trace>, args: &[u64]) -> Outcome {
    let objects = state(engine);
    let Some(hash) = objects.hashes.get(&args[0]) else {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    };
    let (rsa, finished) = (objects.rsa(hash.provider), hash.finished);
    if args[3] as u32 & !CRYPT_USERDATA != 0 {
        return Ok(Err(NTE_BAD_FLAGS));
    }
    let length = args[2] as u32 as u64;
    if length != 0 && args[1] == 0 {
        return Ok(Err(match (rsa, finished) {
            (true, _) => NTE_BAD_DATA,
            (false, true) => NTE_BAD_HASH_STATE,
            (false, false) => ERROR_INVALID_PARAMETER,
        }));
    }
    ensure!(length <= 1 << 24, "CryptHashData length exceeds its modeled bound");
    let bytes = read(engine, args[1], length)?;
    Ok(state(engine).hashes.get_mut(&args[0]).unwrap().update(&bytes, rsa))
}

/// CryptGetHashParam(hHash, dwParam, pbData, pdwDataLen, dwFlags).
fn hash_param(engine: &mut Unicorn<Trace>, args: &[u64]) -> Outcome {
    let Some(hash) = state(engine).hashes.get(&args[0]).cloned() else {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    };
    if args[4] as u32 != 0 {
        return Ok(Err(NTE_BAD_FLAGS));
    }
    let selector = args[1] as u32;
    let known = matches!(selector, HP_ALGID | HP_HASHVAL | HP_HASHSIZE);
    if args[3] == 0 {
        let typed = known || state(engine).rsa(hash.provider);
        return Ok(Err(if typed { ERROR_INVALID_PARAMETER } else { NTE_BAD_TYPE }));
    }
    let value = match selector {
        HP_ALGID => hash.alg.to_le_bytes().to_vec(),
        HP_HASHSIZE => digest_size(hash.alg).to_le_bytes().to_vec(),
        // Only CryptSetHashParam can give this hash a value.
        HP_HASHVAL if hash.alg == CALG_SSL3_SHAMD5 && args[2] != 0 => {
            return Ok(Err(NTE_BAD_HASH_STATE));
        }
        HP_HASHVAL if hash.alg == CALG_SSL3_SHAMD5 => vec![0; 36],
        HP_HASHVAL => digest(hash.alg, &hash.data),
        _ => return Ok(Err(NTE_BAD_TYPE)),
    };
    let capacity = read_dword(engine, args[3])? as usize;
    write_dword(engine, args[3], value.len() as u32)?;
    if args[2] == 0 {
        return Ok(Ok(()));
    }
    if capacity < value.len() {
        return Ok(Err(ERROR_MORE_DATA));
    }
    put(engine, args[2], &value)?;
    if selector == HP_HASHVAL {
        state(engine).hashes.get_mut(&args[0]).unwrap().finished = true;
    }
    Ok(Ok(()))
}

/// CryptDeriveKey(hProv, Algid, hBaseData, dwFlags, phKey). The high word of the
/// flags is the key length in bits.
fn derive_key(engine: &mut Unicorn<Trace>, args: &[u64]) -> Outcome {
    let (provider, alg, flags) = (args[0], args[1] as u32, args[3] as u32);
    let objects = state(engine);
    let (Some(csp), Some(hash)) =
        (objects.providers.get(&provider).copied(), objects.hashes.get(&args[2]).cloned())
    else {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    };
    if args[4] == 0 {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    }
    // An update needs a valid key in *phKey.
    if flags & CRYPT_UPDATE_KEY != 0 {
        let current = read_handle(engine, args[4])?;
        ensure!(
            !state(engine).keys.contains_key(&current),
            "CryptDeriveKey into an existing key is not modeled"
        );
        return Ok(Err(ERROR_INVALID_PARAMETER));
    }
    let owner = state(engine).hash_owner(provider, &hash);
    let known = CRYPT_EXPORTABLE | CRYPT_CREATE_SALT | CRYPT_NO_SALT | CRYPT_SERVER;
    let bits = match (csp.key_bits(alg, flags >> 16), owner) {
        (_, Err(code)) if !csp.rsa() => Err(code),
        _ if flags & 0xffff & !known != 0 => Err(NTE_BAD_FLAGS),
        (Err(NTE_BAD_ALGID), _) => Err(NTE_BAD_ALGID),
        (_, Err(code)) => Err(code),
        (Ok(_), _) if hash.alg == CALG_SSL3_SHAMD5 => Err(NTE_BAD_HASH_STATE),
        (bits, _) => bits,
    };
    let bits = match bits {
        Ok(bits) => bits,
        Err(code) => {
            // The RSA library clears the handle before it checks the request.
            if csp.rsa() {
                write_handle(engine, args[4], 0)?;
            }
            return Ok(Err(code));
        }
    };
    let value = digest(hash.alg, &hash.data);
    let cipher = build_cipher(csp, alg, bits, flags, hash.alg, &value);
    let handle = engine.get_data_mut().apis.crypto.handle();
    write_handle(engine, args[4], handle)?;
    let objects = state(engine);
    objects.hashes.get_mut(&args[2]).unwrap().finished = true;
    let key = Key { provider, fresh: cipher.clone(), current: cipher };
    objects.keys.insert(handle, key);
    Ok(Ok(()))
}

/// CryptDecrypt(hKey, hHash, Final, dwFlags, pbData, pdwDataLen).
fn decrypt(engine: &mut Unicorn<Trace>, args: &[u64]) -> Outcome {
    let objects = state(engine);
    let Some(mut key) = objects.keys.get(&args[0]).cloned() else {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    };
    if args[5] == 0 || args[1] != 0 && !objects.hashes.contains_key(&args[1]) {
        return Ok(Err(ERROR_INVALID_PARAMETER));
    }
    let provider = key.provider;
    let rsa = objects.rsa(provider);
    let owner = match objects.hashes.get(&args[1]) {
        Some(hash) => objects.hash_owner(provider, hash),
        None => Ok(()),
    };
    // The RSA library looks at the hash only after it has decrypted.
    if let (false, Err(code)) = (rsa, owner) {
        return Ok(Err(code));
    }
    if args[3] as u32 & !(if rsa { DECRYPT_FLAGS } else { 0 }) != 0 {
        return Ok(Err(NTE_BAD_FLAGS));
    }
    let last = args[2] as u32 != 0;
    let length = read_dword(engine, args[5])?;
    ensure!(length <= 1 << 24, "CryptDecrypt length exceeds its modeled bound");
    if rsa && last && length == 0 {
        return Ok(Err(NTE_BAD_LEN));
    }
    if let Cipher::Block { cipher, .. } = &key.current {
        if length as usize % cipher.block_size() != 0 {
            return Ok(Err(NTE_BAD_DATA));
        }
    }
    let mut plain = Vec::new();
    let mut valid = true;
    if args[4] != 0 {
        plain = read(engine, args[4], length as u64)?;
        let mut kept = plain.len();
        let mut stored = length;
        match &mut key.current {
            Cipher::Stream(stream) => stream.apply(&mut plain),
            Cipher::Block { cipher, chain } => {
                cipher.decrypt_cbc(chain, &mut plain);
                if last && length != 0 {
                    let end = unpad(&plain, cipher.block_size());
                    (kept, stored, valid) = (end.copied, end.length, end.valid);
                }
            }
        }
        put(engine, args[4], &plain[..kept])?;
        write_dword(engine, args[5], stored)?;
        if valid {
            plain.truncate(stored as usize);
        }
    }
    if last {
        key.current = key.fresh.clone();
    }
    state(engine).keys.insert(args[0], key);
    if !valid {
        return Ok(Err(NTE_BAD_DATA));
    }
    // The plaintext is already in place when its hash refuses it.
    if args[1] == 0 || args[4] == 0 || owner.is_err() {
        return Ok(owner);
    }
    Ok(state(engine).hashes.get_mut(&args[1]).unwrap().update(&plain, rsa))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_lookup_follows_the_type_then_the_name() {
        let find = |name, kind| Csp::find(name, kind).unwrap();
        assert_eq!(find("", 1), Ok(Csp::Strong));
        assert_eq!(find("", 24), Ok(Csp::Aes));
        assert_eq!(find("MICROSOFT BASE CRYPTOGRAPHIC PROVIDER V1.0", 1), Ok(Csp::Base));
        assert_eq!(find("nope", 0), Err(NTE_BAD_PROV_TYPE));
        assert_eq!(find("", 1000), Err(NTE_BAD_PROV_TYPE));
        assert_eq!(find("", 99), Err(NTE_PROV_TYPE_NOT_DEF));
        assert_eq!(find("nope", 99), Err(NTE_KEYSET_NOT_DEF));
        assert_eq!(
            find("Microsoft Enhanced RSA and AES Cryptographic Provider", 1),
            Err(NTE_PROV_TYPE_NO_MATCH)
        );
        assert!(Csp::find(SMART_CARD, 1).is_err());
    }

    #[test]
    fn key_sizes_depend_on_the_provider() {
        assert_eq!(Csp::Base.key_bits(CALG_RC4, 0), Ok(40));
        assert_eq!(Csp::Base.key_bits(CALG_RC4, 64), Err(NTE_BAD_FLAGS));
        assert_eq!(Csp::Strong.key_bits(CALG_RC4, 0), Ok(128));
        assert_eq!(Csp::Strong.key_bits(CALG_RC4, 41), Err(NTE_BAD_FLAGS));
        assert_eq!(Csp::Strong.key_bits(CALG_AES_128, 0), Err(NTE_BAD_ALGID));
        assert_eq!(Csp::Aes.key_bits(CALG_DES, 56), Ok(64));
        assert_eq!(Csp::RsaSchannel.key_bits(CALG_AES_192, 0), Err(NTE_BAD_ALGID));
        assert_eq!(Csp::DhSchannel.key_bits(CALG_RC2, 0), Ok(40));
        assert_eq!(Csp::Dss.key_bits(CALG_DES, 0), Err(NTE_BAD_ALGID));
    }

    #[test]
    fn salts_follow_the_flags_and_the_provider() {
        let hash: Vec<u8> = (0..20).collect();
        assert_eq!(Csp::Strong.salt(40, 0, &hash), vec![0; 11]);
        assert_eq!(Csp::Strong.salt(40, CRYPT_NO_SALT, &hash), Vec::<u8>::new());
        assert_eq!(Csp::Strong.salt(40, CRYPT_CREATE_SALT, &hash), hash[5..16]);
        assert_eq!(Csp::Aes.salt(40, CRYPT_CREATE_SALT, &hash), Vec::<u8>::new());
        assert_eq!(Csp::Strong.salt(128, 0, &hash), Vec::<u8>::new());
        let long = Csp::Strong.salt(128, CRYPT_CREATE_SALT, &hash);
        assert_eq!((long.len(), &long[..5]), (11, &[16, 17, 18, 19, 0][..]));
        let both = CRYPT_CREATE_SALT | CRYPT_NO_SALT;
        assert_eq!(Csp::EnhancedDssDh.salt(40, both, &hash), Vec::<u8>::new());
        assert_eq!(Csp::Base.salt(40, both, &hash).len(), 11);
    }

    #[test]
    fn padding_errors_still_report_a_length_and_copy_part_of_the_block() {
        let block = |tail: &[u8]| {
            let mut data = vec![b'Z'; 32 - tail.len()];
            data.extend_from_slice(tail);
            let end = unpad(&data, 16);
            (end.length, end.copied, end.valid)
        };
        assert_eq!(block(&[1]), (31, 31, true));
        assert_eq!(block(&[16; 16]), (16, 16, true));
        assert_eq!(block(&[3, 2]), (30, 30, false));
        assert_eq!(block(&[0]), (32, 16, false));
        assert_eq!(block(&[17]), (15, 31, false));
        assert_eq!(block(&[0xff]), (0xffff_ff21, 17, false));
    }
}
