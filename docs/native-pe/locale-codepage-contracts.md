# Frozen locale and code-page queries

The locale queries use the submitted persona. The worker recognizes the
200 effective tags in the frozen UI-language table, including Japanese
and Brazilian Portuguese. The name normalization follows the frozen hook
for the supported tags. An unknown tag falls back to en-US. The evidence
checks every table row against the frozen Python data and exercise
seven personas through x86 and x64 public requests.

`GetUserDefaultUILanguage` uses the effective frozen hook for kernel32 and
the localization API-set spelling. The other LCID and language queries
normalize the system and user defaults to the configured persona. Their
frozen handlers return fixed values or sentinel locale identifiers.
`IsValidLocale` checks the persona locale and the invariant locale and
recognizes only the modeled supported and installed flags. The frozen
callback reports success for every request.

`GetACP` returns the same Windows-1252 identifier as the frozen callback.
The modeled OEM page is 437. `IsValidCodePage` reports the modeled page
set. For supported pages, `GetCPInfo` writes 20 bytes and leaves the
neighboring bytes untouched. Its controls cover OEM and ANSI selectors,
UTF-8, an unsupported code page and a null output pointer.

The persona-sensitive and code-page changes use the decision recorded in
[behavior-decisions.json](behavior-decisions.json).
