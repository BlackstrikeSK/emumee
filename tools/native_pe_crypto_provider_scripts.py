"""Self-checking guests for the advapi32 CryptoAPI providers and the two bare random exports.

The first hash a process creates loads more libraries on Windows, which can clear the last error. So every guest
that needs a hash creates one first without checking its last error.

Contexts are always opened with CRYPT_VERIFYCONTEXT, so no guest creates a key container in the profile of the
user who runs the native twin. The only container names are ones that do not exist, to check their errors.
Digests of the modern algorithms are computed here; the other vectors were measured on the installed providers.
"""
import hashlib
import struct

from native_pe_format_scripts import FormatScript, encode, twin
from native_pe_script_guest import NONZERO, POISON, Slot

__all__ = ['EXPORTS', 'build', 'twin']

EXPORTS = {
    'CryptAcquireContextA': dict(argc=5, modules=('advapi32',), parts=2),
    'CryptAcquireContextW': dict(argc=5, modules=('advapi32',), parts=2),
    'CryptReleaseContext': dict(argc=2, modules=('advapi32',)),
    'CryptCreateHash': dict(argc=5, modules=('advapi32',), parts=2),
    'CryptHashData': dict(argc=4, modules=('advapi32',), parts=2),
    'CryptGetHashParam': dict(argc=5, modules=('advapi32',), parts=2),
    'CryptDestroyHash': dict(argc=1, modules=('advapi32',)),
    'CryptDeriveKey': dict(argc=5, modules=('advapi32',), parts=7),
    'CryptDecrypt': dict(argc=6, modules=('advapi32',), parts=4),
    'CryptGenRandom': dict(argc=3, modules=('advapi32',)),
    'SystemFunction036': dict(argc=2, modules=('advapi32',)),
    'ProcessPrng': dict(argc=2, modules=('bcryptprimitives',)),
}
HELPERS = ('CryptAcquireContextW', 'CryptReleaseContext', 'CryptCreateHash', 'CryptHashData', 'CryptGetHashParam',
           'CryptDestroyHash', 'CryptDeriveKey', 'CryptDecrypt')
VERIFY = 0xF0000000
MD2, MD4, MD5, SHA1, SSL3, SHA256, SHA384, SHA512 = 0x8001, 0x8002, 0x8003, 0x8004, 0x8008, 0x800C, 0x800D, 0x800E
MAC, HMAC = 0x8005, 0x8009
DES, RC2, TDES, TDES2, AES128, AES192, AES256, RC4 = 0x6601, 0x6602, 0x6603, 0x6609, 0x660E, 0x660F, 0x6610, 0x6801
INVALID_HANDLE, NOT_SUPPORTED, PARAMETER, MORE_DATA = 6, 50, 87, 234
BAD_UID, BAD_HASH, BAD_KEY, BAD_LEN, BAD_DATA = 0x80090001, 0x80090002, 0x80090003, 0x80090004, 0x80090005
BAD_ALGID, BAD_FLAGS, BAD_TYPE, BAD_HASH_STATE = 0x80090008, 0x80090009, 0x8009000A, 0x8009000C
BAD_PROV_TYPE, BAD_KEYSET, TYPE_NOT_DEF = 0x80090014, 0x80090016, 0x80090017
KEYSET_NOT_DEF, TYPE_NO_MATCH = 0x80090019, 0x8009001B
BASE = 'Microsoft Base Cryptographic Provider v1.0'
STRONG = 'Microsoft Strong Cryptographic Provider'
ENHANCED = 'Microsoft Enhanced Cryptographic Provider v1.0'
AES = 'Microsoft Enhanced RSA and AES Cryptographic Provider'
DSS = 'Microsoft Base DSS Cryptographic Provider'
DSS_DH = 'Microsoft Base DSS and Diffie-Hellman Cryptographic Provider'
ENHANCED_DSS_DH = 'Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider'
DH_SCHANNEL = 'Microsoft DH SChannel Cryptographic Provider'
RSA_SCHANNEL = 'Microsoft RSA SChannel Cryptographic Provider'
MISSING = 'emumee-no-such-container'
JUNK = 0x1234  # Not a handle.
UNTOUCHED = 0x5151515151515151
PLAIN = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'


class CryptoScript(FormatScript):
    def __init__(self, case, header):
        self.companions = frozenset(HELPERS) if case['export'].startswith('Crypt') else frozenset()
        super().__init__(case, header, HELPERS if self.companions else ())
        self.next = 0
        self.texts = {}

    def handle(self):
        """A fresh slot, prefilled with 'Q'."""
        index, self.next = self.next, self.next + 1
        self.guest.write(self.slot(index) - self.guest.base, b'Q' * self.width)
        return index

    def text(self, value, wide):
        if value is None:
            return 0
        if (value, wide) not in self.texts:
            self.texts[value, wide] = self.place(encode(value + '\0', wide))
        return self.texts[value, wide]

    def check_handle(self, index, expected):
        """`expected` is NONZERO, 0 or UNTOUCHED."""
        if expected == NONZERO:
            self.slot_is(index, NONZERO)
        else:
            self.slot_is(index, expected & (1 << 8 * self.width) - 1)

    def done(self, api, arguments, error=None, *, dss=False):
        """A call that succeeds, or fails with `error`. Two exports clear the last error on success.

        `dss` marks a key of the DSS library, whose decryption does not.
        """
        cleared = api.startswith('CryptAcquireContext') or api == 'CryptDecrypt' and not dss
        self.call(api, arguments, result=1 if error is None else 0,
                  error=error if error is not None else 0 if cleared else POISON)

    def prime(self):
        self.call('CryptCreateHash', [Slot(self.acquire()), MD5, 0, 0, self.slot(self.handle())], result=1)

    def acquire(self, kind=24, name=None):
        index = self.handle()
        self.done('CryptAcquireContextW', [self.slot(index), 0, self.text(name, True), kind, VERIFY])
        return index

    def create(self, provider, algorithm, data=None):
        index = self.handle()
        self.done('CryptCreateHash', [Slot(provider), algorithm, 0, 0, self.slot(index)])
        if data is not None:
            self.done('CryptHashData', [Slot(index), self.place(data), len(data), 0])
        return index

    def derive(self, provider, algorithm, *, base=SHA1, flags=0, password=b'pw'):
        index = self.handle()
        digest = self.create(provider, base, password)
        self.done('CryptDeriveKey', [Slot(provider), algorithm, Slot(digest), flags, self.slot(index)])
        return index

    def length(self, value):
        return self.place(struct.pack('<I', value) + b'QQQQ')

    def value(self, digest, expected, *, capacity=64):
        """Read a hash value and check it, its size and the bytes after it."""
        region, size = self.output_region(len(expected) + 4), self.length(capacity)
        self.done('CryptGetHashParam', [Slot(digest), 2, region, size, 0])
        self.same(size, struct.pack('<I', len(expected)) + b'QQQQ', 'hash size')
        self.same(region, expected + b'QQQQ', 'hash value')

    def output_region(self, size):
        return self.place(b'Q' * size)

    def decrypt(self, key, data, expected, *, length=None, stored=None, last=1, digest=0, error=None, flags=0,
                dss=False):
        """Decrypt a copy of `data` and check the buffer and the length left behind."""
        region = self.place(data + b'QQQQ')
        size = self.length(len(data) if length is None else length)
        self.done('CryptDecrypt', [Slot(key), Slot(digest) if digest else 0, last, flags, region, size], error,
                  dss=dss)
        self.same(region, expected + data[len(expected):] + b'QQQQ', 'decrypted buffer')
        left = len(expected) if stored is None else stored
        self.same(size, struct.pack('<I', left & 0xFFFFFFFF) + b'QQQQ', 'decrypted length')


def acquire(s, export, part):
    wide = export.endswith('W')

    def open_(name, kind, flags=VERIFY, error=None, handle=None, container=None):
        index = s.handle()
        s.done(export, [s.slot(index), s.text(container, wide), s.text(name, wide), kind, flags], error)
        s.check_handle(index, handle if handle is not None else NONZERO if error is None else 0)

    if part == 1:
        for name, kind in ((None, 1), (None, 3), (None, 12), (None, 13), (None, 18), (None, 24), (BASE, 1),
                           (STRONG, 1), (ENHANCED, 1), (AES, 24), (DSS, 3), (DSS_DH, 13), (ENHANCED_DSS_DH, 13),
                           (DH_SCHANNEL, 18), (RSA_SCHANNEL, 12), (BASE.upper(), 1), ('', 1)):
            open_(name, kind)
        return
    # The type and the provider name are read before the handle is cleared.
    for name, kind, error in ((None, 0, BAD_PROV_TYPE), (None, 1000, BAD_PROV_TYPE), ('nope', 0, BAD_PROV_TYPE),
                              (None, 99, TYPE_NOT_DEF), (None, 999, TYPE_NOT_DEF), ('nope', 99, KEYSET_NOT_DEF),
                              ('nope', 1, KEYSET_NOT_DEF), (AES, 1, TYPE_NO_MATCH), (BASE, 24, TYPE_NO_MATCH)):
        open_(name, kind, error=error, handle=UNTOUCHED)
    open_(None, 1, VERIFY | 1, BAD_FLAGS)
    open_(None, 1, VERIFY | 0x10, PARAMETER)
    open_(None, 1, container=MISSING, error=BAD_FLAGS)
    open_(None, 1, container='')
    for flags in (VERIFY | 0x40, VERIFY | 0x20, 0x80000000):
        open_(None, 1, flags)
    for flags in (0, 0x10, 0x40):
        open_(None, 1, flags, BAD_KEYSET, container=MISSING)
    open_(None, 1, 0x100, BAD_FLAGS, container=MISSING)
    s.done(export, [0, 0, 0, 1, VERIFY], PARAMETER)
    s.done(export, [0, 0, 0, 0, VERIFY], BAD_PROV_TYPE)


def release(s):
    first, second = s.acquire(1), s.acquire(24)
    digest = s.create(first, MD5)
    key = s.derive(first, RC4)
    other = s.create(second, MD5, b'abc')
    s.done('CryptReleaseContext', [Slot(first), 0])
    s.done('CryptReleaseContext', [Slot(first), 0], PARAMETER)
    # The provider's hashes and keys go with it.
    s.done('CryptHashData', [Slot(digest), s.place(b'abc'), 3, 0], PARAMETER)
    s.done('CryptDestroyHash', [Slot(digest)], PARAMETER)
    s.decrypt(key, b'abc', b'', stored=3, error=PARAMETER)
    s.value(other, hashlib.md5(b'abc').digest())
    # Nonzero flags fail but still release.
    s.done('CryptReleaseContext', [Slot(second), 1], BAD_FLAGS)
    s.done('CryptReleaseContext', [Slot(second), 0], PARAMETER)
    s.done('CryptHashData', [Slot(other), s.place(b'abc'), 3, 0], PARAMETER)
    s.done('CryptReleaseContext', [0, 0], PARAMETER)
    s.done('CryptReleaseContext', [JUNK, 0], PARAMETER)


def create_hash(s, part):
    export = 'CryptCreateHash'

    def make(provider, algorithm, error=None):
        index = s.handle()
        s.done(export, [Slot(provider), algorithm, 0, 0, s.slot(index)], error)
        s.check_handle(index, NONZERO if error is None else UNTOUCHED)

    if part == 1:
        for kind, accepted in ((24, (MD2, MD4, MD5, SHA1, SSL3, SHA256, SHA384, SHA512)),
                               (1, (MD2, MD4, MD5, SHA1, SSL3)), (13, (MD5, SHA1))):
            provider = s.acquire(kind)
            for algorithm in (MD2, MD4, MD5, SHA1, SSL3, SHA256, SHA512):
                make(provider, algorithm, None if algorithm in accepted else BAD_ALGID)
        return
    provider = s.acquire(24)
    make(provider, RC4, NOT_SUPPORTED)
    make(provider, DES, NOT_SUPPORTED)
    make(provider, 0, BAD_ALGID)
    make(provider, 0x9999, BAD_ALGID)
    make(provider, MAC, BAD_KEY)
    make(provider, HMAC, BAD_KEY)
    dss, schannel = s.acquire(3), s.acquire(12)
    make(dss, RC4, BAD_ALGID)
    make(dss, MD2, BAD_ALGID)
    make(schannel, SSL3)
    make(schannel, MD4, BAD_ALGID)
    key = s.derive(provider, RC4)
    out = s.slot(s.handle())
    s.done(export, [Slot(provider), MD5, Slot(key), 0, out], BAD_KEY)
    s.done(export, [Slot(provider), MD5, JUNK, 0, out], PARAMETER)
    s.done(export, [Slot(provider), MD5, 0, 1, out], BAD_FLAGS)
    s.done(export, [Slot(provider), 0x9999, Slot(key), 0, out], BAD_KEY)
    s.done(export, [Slot(provider), 0x9999, 0, 1, out], BAD_FLAGS)
    s.done(export, [Slot(dss), MD5, Slot(key), 1, out], PARAMETER)  # Another library's key.
    s.done(export, [Slot(provider), MD5, 0, 0, 0], PARAMETER)
    s.done(export, [0, MD5, 0, 0, out], PARAMETER)
    s.done(export, [JUNK, MD5, 0, 0, out], PARAMETER)


def hash_data(s, part):
    export = 'CryptHashData'
    provider = s.acquire(24 if part == 1 else 13)
    text = s.place(b'abcdef')
    if part == 2:  # The DSS library.
        digest = s.create(provider, SHA1)
        s.done(export, [Slot(digest), text, 6, 1])
        s.done(export, [Slot(digest), 0, 0, 0])
        s.done(export, [Slot(digest), text, 0, 0])
        s.done(export, [Slot(digest), 0, 3, 0], PARAMETER)
        s.done(export, [Slot(digest), 0, 3, 2], BAD_FLAGS)
        s.value(digest, hashlib.sha1(b'abcdef').digest())
        s.done(export, [Slot(digest), text, 3, 0], BAD_HASH_STATE)
        s.done(export, [Slot(digest), text, 0, 0], BAD_HASH_STATE)
        s.done(export, [Slot(digest), 0, 3, 0], BAD_HASH_STATE)
        s.done(export, [Slot(digest), text, 3, 2], BAD_FLAGS)
        return
    digest = s.create(provider, MD5)
    s.done(export, [Slot(digest), text, 3, 0])
    s.done(export, [Slot(digest), text, 0, 0])
    s.done(export, [Slot(digest), 0, 0, 0])
    s.done(export, [Slot(digest), text, 6, 1])  # CRYPT_USERDATA has no effect here.
    s.done(export, [Slot(digest), text, 3, 2], BAD_FLAGS)
    s.done(export, [Slot(digest), 0, 3, 2], BAD_FLAGS)
    s.done(export, [Slot(digest), 0, 3, 0], BAD_DATA)
    s.value(digest, hashlib.md5(b'abcabcdef').digest())
    # Reading the value ends the hash; empty data is still accepted.
    s.done(export, [Slot(digest), text, 3, 0], BAD_HASH_STATE)
    s.done(export, [Slot(digest), text, 0, 0])
    s.value(digest, hashlib.md5(b'abcabcdef').digest())
    long = bytes(range(200))
    digest = s.create(provider, SHA1)
    for start, size in ((0, 1), (1, 63), (64, 136)):
        s.done(export, [Slot(digest), s.place(long[start:start + size]), size, 0])
    s.value(digest, hashlib.sha1(long).digest())
    joined = s.create(provider, SSL3)
    s.done(export, [Slot(joined), text, 3, 0], INVALID_HANDLE)
    s.done(export, [Slot(joined), text, 0, 0])
    for handle in (0, JUNK):
        s.done(export, [handle, text, 3, 0], PARAMETER)


def hash_param(s, part):
    export = 'CryptGetHashParam'
    provider = s.acquire(24)
    if part == 1:
        long = b'a' * 70
        for algorithm, data, expected in (
                (MD2, b'abc', bytes.fromhex('da853b0d3f88d99b30283a69e6ded6bb')),
                (MD4, b'abc', bytes.fromhex('a448017aaf21d8525fc10ae87aa6729d')),
                (MD5, long, hashlib.md5(long).digest()), (SHA1, None, hashlib.sha1().digest()),
                (SHA1, long, hashlib.sha1(long).digest()), (SHA256, long, hashlib.sha256(long).digest()),
                (SHA384, b'abc', hashlib.sha384(b'abc').digest()), (SHA512, long, hashlib.sha512(long).digest())):
            s.value(s.create(provider, algorithm, data), expected)
        return
    digest = s.create(provider, SHA1, b'abc')

    def ask(selector, capacity, written, *, stored=None, error=None, flags=0, buffer=True, hash_=digest):
        region, size = s.output_region(24), s.length(capacity)
        s.done(export, [Slot(hash_), selector, region if buffer else 0, size, flags], error)
        s.same(region, written.ljust(24, b'Q'), f'param {selector}')
        s.same(size, struct.pack('<I', capacity if stored is None else stored) + b'QQQQ', f'param {selector} size')

    ask(1, 24, struct.pack('<I', SHA1), stored=4)
    ask(4, 24, struct.pack('<I', 20), stored=4)
    ask(1, 0, b'', stored=4, buffer=False)
    ask(1, 3, b'', stored=4, error=MORE_DATA)
    ask(3, 24, b'', error=BAD_TYPE)
    ask(99, 24, b'', error=BAD_TYPE)
    ask(1, 24, b'', error=BAD_FLAGS, flags=1)
    ask(99, 24, b'', error=BAD_FLAGS, flags=1)
    # A size query and a short buffer do not end the hash.
    ask(2, 0, b'', stored=20, buffer=False)
    ask(2, 19, b'', stored=20, error=MORE_DATA)
    s.done('CryptHashData', [Slot(digest), s.place(b'def'), 3, 0])
    ask(2, 20, hashlib.sha1(b'abcdef').digest(), stored=20)
    s.done('CryptHashData', [Slot(digest), s.place(b'def'), 3, 0], BAD_HASH_STATE)
    s.done(export, [Slot(digest), 99, 0, 0, 0], PARAMETER)
    s.done(export, [Slot(digest), 1, 0, 0, 1], BAD_FLAGS)
    s.done(export, [Slot(s.create(s.acquire(13), MD5)), 99, 0, 0, 0], BAD_TYPE)
    joined = s.create(provider, SSL3)
    ask(4, 24, struct.pack('<I', 36), stored=4, hash_=joined)
    ask(2, 64, b'', error=BAD_HASH_STATE, hash_=joined)
    s.done(export, [Slot(digest), 1, 0, 0, 0], PARAMETER)
    for handle in (0, JUNK):
        s.done(export, [handle, 1, 0, s.length(4), 0], PARAMETER)


def destroy_hash(s):
    export = 'CryptDestroyHash'
    provider = s.acquire(1)
    first, second = s.create(provider, MD5), s.create(provider, MD5, b'abc')
    s.done(export, [Slot(first)])
    s.done(export, [Slot(first)], PARAMETER)
    s.done('CryptHashData', [Slot(first), s.place(b'abc'), 3, 0], PARAMETER)
    s.value(second, hashlib.md5(b'abc').digest())
    s.done(export, [Slot(second)])
    key = s.derive(provider, RC4)
    s.done(export, [Slot(key)], PARAMETER)
    s.done(export, [Slot(provider)], PARAMETER)
    s.done(export, [0], PARAMETER)
    s.done(export, [JUNK], PARAMETER)


# What each derived key makes of sixteen zero bytes: (algorithm, base hash, flags): plaintext. The key length in
# bits is the high word of the flags; the low word holds CRYPT_CREATE_SALT (4) and CRYPT_NO_SALT (16).
STRONG_KEYS = {
    (RC4, MD5, 0): '1238227dcbdf813489fac2169671d70d', (RC4, SHA1, 0): 'd4df14018f6f9c4a98bf303c6471c254',
    (RC4, SHA1, 0x280000): '7ccd7476f801d630cb831d82589dddce',
    (RC4, SHA1, 0x280004): 'd4df14018f6f9c4a98bf303c6471c254',
    (RC4, SHA1, 0x280010): '93dd4a83ddb1abaf0e35ac937a758765',
    (RC4, SHA1, 0x380000): '19e0bc04ffae5ce61553f068357d5dc5',
    (RC2, MD5, 0): 'd5e1a207caa77981' * 2, (RC2, SHA1, 0): 'ab803fa58acf36c8' * 2,
}
LEGACY_KEYS = {
    (RC2, SHA1, 0x280000): '4b07986aa1789658' * 2, (RC2, SHA1, 0x280004): '90918128fea3c231' * 2,
    (RC2, SHA1, 0x280010): 'e4d8cecb924e2cfe' * 2,
    (DES, MD5, 0): 'be9e12af113abcec' * 2, (DES, SHA1, 0x380000): '8b8a9ba4fa0f73f1' * 2,
    (TDES, MD5, 0): 'ed210963a5e372b4' * 2, (TDES, SHA1, 0xA80000): 'd5572373d0ed2656' * 2,
    (TDES2, SHA1, 0): '88bd4aaa9a32f717' * 2,
}
AES_KEYS = {
    (AES128, MD5, 0): 'be74aebd990d5745ab5d8ad2f901e9bc', (AES128, SHA1, 0): 'da67bf483bc358a673aba608c331a303',
    (AES128, SHA256, 0): 'b56959090a9abb7faafa36cebff7f608', (AES192, SHA1, 0): '642326f3e8542b6d547025bc8df25044',
    (AES192, SHA256, 0): '9ba2171f94bf3d74cf443f2ce3a04164', (AES256, MD5, 0): 'a8e3b210f08a3862200aee34fd51f5e6',
    (AES256, SHA1, 0x1000000): '2c879b7bf9a32e7fea1e03946705aea0',
    (AES256, SHA256, 0): '330bb6ac62789ba76ab4a84bf202eae1',
}
SHA2_KEYS = {
    (RC4, SHA256, 0): '76d54e76d0834bdb5abedc8f53ddef6f', (RC4, SHA256, 0x280004): '3b0641d52714affc597a21bb7915c204',
    (RC2, SHA256, 0): 'ae51d20de17e0842' * 2, (DES, SHA256, 0): '5ecf8f4b24ddecd0' * 2,
    (TDES, SHA256, 0): 'a1ec9122d85a59b4' * 2, (TDES2, SHA256, 0): 'ea6b8b5e1be0d7aa' * 2,
    (RC4, SHA1, 0x280004): '93dd4a83ddb1abaf0e35ac937a758765',
}
BASE_KEYS = {
    (RC4, SHA1, 0): '7ccd7476f801d630cb831d82589dddce', (RC4, SHA1, 0x280004): 'd4df14018f6f9c4a98bf303c6471c254',
    (RC4, SHA1, 0x380000): '19e0bc04ffae5ce61553f068357d5dc5', (RC2, SHA1, 0): '4b07986aa1789658' * 2,
    (RC2, SHA1, 0x380000): '341799b839836568' * 2, (DES, SHA1, 0): '8b8a9ba4fa0f73f1' * 2,
}
VECTORS = {1: (1, None, STRONG_KEYS), 2: (13, None, LEGACY_KEYS), 3: (24, None, AES_KEYS), 4: (24, None, SHA2_KEYS),
           5: (1, BASE, BASE_KEYS)}


def dss_derive(s):
    """The DSS library checks the hash first and leaves the handle alone when it refuses."""
    provider, other, rsa = s.acquire(13), s.acquire(13), s.acquire(24)
    own, foreign, alien = (s.create(owner, SHA1, b'pw') for owner in (provider, other, rsa))
    for digest, algorithm, flags, error in (
            (own, AES128, 0, BAD_ALGID), (own, 0x9999, 0x20, BAD_FLAGS), (own, RC4, 41 << 16, BAD_FLAGS),
            (own, RC4, 8, PARAMETER), (foreign, RC4, 0, BAD_HASH), (foreign, 0x9999, 0x20, BAD_HASH),
            (alien, RC4, 0, PARAMETER), (alien, 0x9999, 0, PARAMETER)):
        index = s.handle()
        s.done('CryptDeriveKey', [Slot(provider), algorithm, Slot(digest), flags, s.slot(index)], error)
        s.check_handle(index, UNTOUCHED)


def derive_key(s, part):
    export = 'CryptDeriveKey'
    if part in VECTORS:
        kind, name, vectors = VECTORS[part]
        provider = s.acquire(kind, name)
        for (algorithm, base, flags), plain in vectors.items():
            key = s.derive(provider, algorithm, base=base, flags=flags)
            s.decrypt(key, bytes(16), bytes.fromhex(plain), last=0, dss=kind == 13)
        return
    if part == 7:
        dss_derive(s)
        return
    aes, base, dss = s.acquire(24), s.acquire(1, BASE), s.acquire(13)
    digests = {provider: s.create(provider, SHA1, b'pw') for provider in (aes, base, dss)}

    def refuse(provider, algorithm, flags, error, *, digest=None, left=0):
        index = s.handle()
        digest = digests[provider] if digest is None else digest
        s.done(export, [Slot(provider), algorithm, Slot(digest), flags, s.slot(index)], error)
        s.check_handle(index, left)

    refuse(aes, 0x9999, 0, BAD_ALGID)
    refuse(aes, RC4, 41 << 16, BAD_FLAGS)
    refuse(aes, RC4, 136 << 16, BAD_FLAGS)
    refuse(aes, AES128, 192 << 16, BAD_FLAGS)
    refuse(aes, AES128, 0x20, BAD_FLAGS)
    refuse(aes, RC4, 8, PARAMETER, left=UNTOUCHED)
    refuse(base, AES128, 0, BAD_ALGID)
    refuse(base, TDES, 0, BAD_ALGID)
    refuse(base, RC4, 64 << 16, BAD_FLAGS)
    refuse(aes, 0x9999, 0x20, BAD_FLAGS)
    refuse(aes, 0x9999, 0, BAD_ALGID, digest=digests[dss])
    refuse(aes, RC4, 41 << 16, PARAMETER, digest=digests[dss])  # Another library's hash.
    refuse(aes, RC4, 41 << 16, BAD_UID, digest=digests[base])
    refuse(aes, RC4, 0, BAD_HASH_STATE, digest=s.create(aes, SSL3))
    # A refusal leaves the hash open; deriving a key ends it, but another key may follow.
    text, out = s.place(b'x'), s.slot(s.handle())
    s.done('CryptHashData', [Slot(digests[aes]), text, 1, 0])
    s.done(export, [Slot(aes), RC4, Slot(digests[aes]), 0, out])
    s.done('CryptHashData', [Slot(digests[aes]), text, 1, 0], BAD_HASH_STATE)
    s.done(export, [Slot(aes), AES256, Slot(digests[aes]), 1, out])
    s.done(export, [Slot(aes), RC4, Slot(digests[aes]), 0, 0], PARAMETER)
    s.done(export, [Slot(aes), RC4, JUNK, 0, out], PARAMETER)
    s.done(export, [JUNK, RC4, Slot(digests[aes]), 0, out], PARAMETER)


AES_TEXT = bytes.fromhex('6a56d0cc31a3e0774d785b6e734586099d41e9356524e9b6'
                         '02402f29ab65a21f24c172a65a4aeffb7a61e0f46f8d5f00')
RC4_TEXT = bytes.fromhex('959d5745ca29db02d1f57b70293f8d0455ce522298940aefa5318bb94282d99eba86171f')


def decrypt(s, part):
    export = 'CryptDecrypt'
    provider = s.acquire(24)
    if part == 1:
        key = s.derive(provider, AES128)
        for _ in range(2):  # A final block resets the chain.
            s.decrypt(key, AES_TEXT, PLAIN)
        s.decrypt(key, AES_TEXT[:16], PLAIN[:16], last=0)
        s.decrypt(key, AES_TEXT[16:32], PLAIN[16:32], last=0)
        s.decrypt(key, AES_TEXT[32:], PLAIN[32:])
        digest = s.create(provider, MD5)
        s.decrypt(key, AES_TEXT, PLAIN, digest=digest)
        s.value(digest, hashlib.md5(PLAIN).digest())
        # The hash is finished, but the plaintext is already in place.
        s.decrypt(key, AES_TEXT, PLAIN, digest=digest, error=BAD_HASH_STATE)
        s.decrypt(key, AES_TEXT, PLAIN, flags=0x40)
        return
    if part == 2:
        key = s.derive(provider, RC4)
        s.decrypt(key, RC4_TEXT, PLAIN)
        s.decrypt(key, RC4_TEXT[:5], PLAIN[:5], last=0)
        s.decrypt(key, RC4_TEXT[5:], PLAIN[5:])
        s.decrypt(key, RC4_TEXT[:7], PLAIN[:7])
        s.decrypt(key, b'', b'', last=0)
        s.decrypt(key, b'', b'', error=BAD_LEN)
        digest = s.create(provider, SHA1)
        s.decrypt(key, RC4_TEXT[:9], PLAIN[:9], last=0, digest=digest)
        s.decrypt(key, RC4_TEXT[9:], PLAIN[9:], digest=digest)
        s.value(digest, hashlib.sha1(PLAIN).digest())
        # The plaintext is in place before the hash is looked at.
        for owner, error in ((24, BAD_UID), (13, PARAMETER)):
            s.decrypt(key, RC4_TEXT, PLAIN, digest=s.create(s.acquire(owner), MD5), error=error)
        return
    if part == 4:  # The DSS library: hashes come first, and an empty final block is fine.
        provider, other = s.acquire(13), s.acquire(13)
        key = s.derive(provider, RC4)
        first = bytes(a ^ b for a, b in zip(PLAIN, RC4_TEXT))
        s.decrypt(key, bytes(8), first[:8], last=0, dss=True)
        s.decrypt(key, b'', b'', dss=True)
        s.decrypt(key, bytes(8), first[:8], last=0, dss=True)
        for digest, error in ((s.create(other, MD5), BAD_HASH), (s.create(s.acquire(24), MD5), PARAMETER)):
            s.decrypt(key, bytes(8), b'', stored=8, last=0, flags=1, digest=digest, error=error)
        for flags in (0x20, 0x40):
            s.decrypt(key, bytes(8), b'', stored=8, last=0, flags=flags, error=BAD_FLAGS)
        s.decrypt(key, bytes(8), first[8:16], digest=s.create(provider, MD5), dss=True)
        key = s.derive(provider, DES)
        s.decrypt(key, bytes(8), bytes.fromhex('8b8a9ba4fa0f73f1'), last=0, dss=True)
        s.decrypt(key, bytes(7), b'', stored=7, error=BAD_DATA)
        return
    key = s.derive(provider, AES128)
    s.decrypt(key, AES_TEXT[:15], b'', stored=15, error=BAD_DATA)
    s.decrypt(key, AES_TEXT[:15], b'', stored=15, last=0, error=BAD_DATA)
    s.decrypt(key, b'', b'', error=BAD_LEN)
    s.decrypt(key, b'', b'', last=0)
    s.decrypt(key, AES_TEXT[:16], b'', stored=16, flags=1, error=BAD_FLAGS)
    # 'P' ends the first block, so its padding is bad: length 16 - 0x50, and no plaintext beyond the block.
    s.decrypt(key, AES_TEXT[:16], b'', stored=16 - 0x50, error=BAD_DATA)
    s.decrypt(key, AES_TEXT, PLAIN)
    size = s.length(16)
    s.done(export, [Slot(key), 0, 1, 0, 0, size])  # Without a buffer only the arguments are checked.
    s.same(size, struct.pack('<I', 16) + b'QQQQ', 'length without a buffer')
    region = s.output_region(16)
    s.done(export, [Slot(key), 0, 1, 0, region, 0], PARAMETER)
    s.done(export, [Slot(key), JUNK, 1, 0, region, size], PARAMETER)
    for handle in (0, JUNK, Slot(provider)):
        s.done(export, [handle, 0, 1, 0, region, size], PARAMETER)


def random_(s, export):
    context = [Slot(s.acquire(1))] if export == 'CryptGenRandom' else []

    def fill(buffer, size, error=None):
        # Only CryptGenRandom takes the length before the buffer.
        s.done(export, [*context, size, buffer] if context else [buffer, size], error)

    region = s.output_region(64)
    fill(region, 0)
    s.same(region, b'Q' * 64, 'no bytes requested')
    fill(region + 8, 16)
    s.same(region, b'Q' * 8, 'bytes before')
    s.same(region + 24, b'Q' * 40, 'bytes after')
    # Two draws differ from the fill, from zero and from each other.
    first, second = s.handle(), s.handle()
    fill(s.slot(first), s.width)
    fill(s.slot(second), s.width)
    s.compare(first, second, equal=False)
    s.slot_is(first, NONZERO)
    s.slot_is(second, NONZERO)
    if not context:
        fill(0, 0)
        return
    fill(0, 0, PARAMETER)
    fill(0, 4, PARAMETER)
    for handle in (0, JUNK):
        s.done(export, [handle, 4, region], PARAMETER)
    s.same(region, b'Q' * 8, 'refused request')


def build(case, header):
    s = CryptoScript(case, header)
    export, part = case['export'], case['part']
    if export.startswith('CryptAcquireContext'):
        acquire(s, export, part)
        return s
    if s.companions and export != 'CryptGenRandom':
        s.prime()
    if export in ('CryptGenRandom', 'SystemFunction036', 'ProcessPrng'):
        random_(s, export)
    elif export in ('CryptCreateHash', 'CryptHashData', 'CryptGetHashParam', 'CryptDeriveKey', 'CryptDecrypt'):
        dict(CryptCreateHash=create_hash, CryptHashData=hash_data, CryptGetHashParam=hash_param,
             CryptDeriveKey=derive_key, CryptDecrypt=decrypt)[export](s, part)
    else:
        dict(CryptReleaseContext=release, CryptDestroyHash=destroy_hash)[export](s)
    return s
