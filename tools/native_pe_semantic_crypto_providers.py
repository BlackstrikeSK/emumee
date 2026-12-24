"""Qualify the CryptoAPI providers and the bare random exports on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_crypto_provider_scripts as scripts

ACQUIRE = ('Find one of nine Microsoft providers by type and name, refuse unknown types, names, flags and missing '
           'containers with the Windows errors, and clear the last error on success.')
CHANGES = {
    'CryptAcquireContextA': ACQUIRE,
    'CryptAcquireContextW': ACQUIRE,
    'CryptReleaseContext': 'Release the provider with its hashes and keys, also when nonzero flags make the call fail.',
    'CryptCreateHash': ('Create a hash only for the algorithms of its provider, with the Windows errors for ciphers, '
                        'keys, flags and foreign handles.'),
    'CryptHashData': ('Refuse data for a finished hash, a NULL buffer and unknown flags, each with the error of the '
                      'provider library.'),
    'CryptGetHashParam': ('Return the algorithm, size or digest with its length; a short buffer reports '
                          'ERROR_MORE_DATA, and reading the digest ends the hash.'),
    'CryptDestroyHash': 'Destroy only a live hash; any other handle is ERROR_INVALID_PARAMETER.',
    'CryptDeriveKey': ('Derive RC2, RC4, DES, triple DES and AES keys with the provider\'s lengths and salts and the '
                       'expanded MD5 and SHA-1 material, and end the hash.'),
    'CryptDecrypt': ('Decrypt streams and CBC blocks across calls, check and remove the final padding, feed an '
                     'optional hash and report the Windows errors with the lengths left behind.'),
    'CryptGenRandom': 'Fill exactly the requested bytes; a NULL buffer or a foreign handle fails.',
    'SystemFunction036': 'Fill exactly the requested bytes, accept an empty request and leave the last error alone.',
}

FAMILY = ScriptFamily(
    slug='crypto-providers', module_file=__file__, scripts=scripts,
    review='docs/native-pe/crypto-provider-contracts.md', changes=CHANGES, models=('ProcessPrng',),
    decision='Use the installed Microsoft provider rules',
    oracle='Self-checking guests whose expected digests, plaintexts and errors come from the installed Windows.',
    negative='every handle, length, error and output byte, including foreign handles, bad padding and short buffers')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
