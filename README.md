# DPAPI.nsh

![License](https://img.shields.io/github/license/nsis-community/header-dpapi?color=blue&style=for-the-badge)
![Release](https://img.shields.io/github/v/release/nsis-community/header-dpapi?style=for-the-badge)
![CI](https://img.shields.io/github/actions/workflow/status/nsis-community/header-dpapi/ci.yml?style=for-the-badge)

Windows DPAPI for NSIS: encrypt a string so that only the same user on the
same machine can read it back, and store the result as base64.

```nsis
!include "DPAPI\DPAPI.nsh"

${DPAPI.Protect}   $0 "s3cret"   ; $0 = base64 blob
${DPAPI.Unprotect} $1 $0         ; $1 = "s3cret"
```

Needs only the System plugin that ships with NSIS. Registers are preserved,
and failure sets the error flag.

The layout mirrors an NSIS installation, so installing is copying the folders
over yours:

```
Include/DPAPI/DPAPI.nsh       the header
Examples/DPAPI/DPAPITest.nsi  round-trip test, doubles as the example
Docs/DPAPI/Readme.md          the reference: macros, defines, limits
```

Read [Docs/DPAPI/Readme.md](Docs/DPAPI/Readme.md) for the compile-time defines
(machine scope, secondary entropy) and the length limits.

## Licence

[The MIT License](LICESNE) - Feel free to use, modify, and distribute this code.
