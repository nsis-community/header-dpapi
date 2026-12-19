# DPAPI.nsh

Encrypt a string with the Windows Data Protection API and get it back as
base64, then decrypt it again. Use it to keep a password out of an INI file,
the registry, or a log that someone else can read.

Only the same Windows user on the same machine can decrypt a blob. Copy the
file it lives in to another machine and the value decrypts to nothing instead
of to the plain text. That is the point of the encryption, and it is also the
cost: there is no password to lose and no key to ship, but there is also no
way to move a blob between users unless you opt into machine scope below.

Needs the System plugin, which ships with NSIS. Nothing else.

## Install

Copy the folders over your NSIS installation, so the header lands in
`Include\DPAPI\DPAPI.nsh`, or keep this repository anywhere and include the
file by path.

## Use

```nsis
!include "DPAPI\DPAPI.nsh"

Section
  ${DPAPI.Protect} $0 "s3cret"       ; $0 = "AQAAANCMnd8BFdER..."
  IfErrors done
  WriteINIStr "$INSTDIR\app.ini" "Settings" "Password" $0

  ${DPAPI.Unprotect} $1 $0           ; $1 = "s3cret"
done:
SectionEnd
```

| Macro | Takes | Gives |
| --- | --- | --- |
| `${DPAPI.Protect} out plain` | plain text | base64 blob |
| `${DPAPI.Unprotect} out blob` | base64 blob | plain text |

Both clear the error flag on entry and set it on failure, and both return an
empty string when they fail. A blob from another user, another machine, or a
blob someone has edited is a failure, not an error you need to handle
separately: check the error flag, treat the empty result as "no password
saved", and ask again.

Every register is preserved, including the one you name as the output. The
macros work in a section or a function, and one you never use adds nothing
to your installer.

## Defines

Set these before the `!include`. Protect and unprotect have to agree on all
of them, so a blob written with entropy or in machine scope only reads back
from a build that was compiled the same way.

| Define | Default | Does |
| --- | --- | --- |
| `DPAPI_FLAGS` | `${CRYPTPROTECT_UI_FORBIDDEN}` (1) | `dwFlags` for both calls. Add `${CRYPTPROTECT_LOCAL_MACHINE}` (4) for a blob any user on the machine can decrypt, which is what a service or an all-users install needs. |
| `DPAPI_ENTROPY` | none | Secondary entropy mixed into the key, as plain text without quotes. It ties a blob to your application as well as to the user, and it is only as secret as your installer. |
`${DPAPI_VERSION}` holds the header's version.

## Limits

The base64 blob has to fit in an NSIS string. DPAPI adds roughly 250 bytes of
its own, and base64 adds a third on top, so a default build
(`NSIS_MAX_STRLEN` 1024) holds secrets of about 250 characters and a large
strings build (8192) about 2900. Past that, protect fails with the error flag
rather than truncating, so a password is never half-saved.

Build with `Unicode true`. An ANSI build works, but the plain text makes a
round trip through the system code page on the way in, so characters it has
no room for are lost before they are ever encrypted.

A UTF-16LE blob from another program decrypts whether or not it ends in a
NUL terminator. You get the text up to its first NUL, or all of it when there
is none, clamped to `NSIS_MAX_STRLEN` characters.

## Interop

A blob is plain DPAPI output, so another program can read and write the same
values as long as it keeps this contract and the defines above:

- Payload: UTF-16LE, including the NUL terminator.
- Optional entropy: UTF-16LE, without a terminator.
- Encoding: standard-alphabet base64, padded, with no line breaks.

## Test

`Examples\DPAPI\DPAPITest.nsi` is a silent installer that round-trips a few
strings and exits non-zero when one does not survive. CI runs it on Windows;
Wine implements DPAPI against its own key store, so it round-trips there too:

```
makensis Examples/DPAPI/DPAPITest.nsi
./Examples/DPAPI/DPAPITest.exe ; echo $?
```

A round trip alone misses a mistake the header makes the same way in both
directions, so CI also crosses blobs with Go's `golang.org/x/sys/windows`
on every row. Go protects the secret, with and without its NUL terminator,
and the header unprotects both, then the header protects it and Go checks the
plain text byte for byte against the contract above. The `.github\interop`
folder in the repository holds both halves; its `Interop.nsi` lists the steps.
