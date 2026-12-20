; DPAPI.nsh - Windows Data Protection API for NSIS
;
; Encrypts a string with CryptProtectData and returns it as base64, and back.
; Only the same Windows user on the same machine can decrypt the result (or any
; user on that machine with ${CRYPTPROTECT_LOCAL_MACHINE}), so a blob carried
; to another machine decrypts to nothing rather than to the plain text.
;
; Needs the System plugin, which ships with NSIS. No other dependency.
;
;   ${DPAPI.Protect}   "s3cret" $0   ; $0 = base64 blob, "" + error flag on failure
;   ${DPAPI.Unprotect} $0 $1         ; $1 = "s3cret",    "" + error flag on failure
;
; Both clear the error flag on entry and set it on failure. Every register is
; preserved. See Docs/DPAPI/Readme.md for the compile-time defines.

!ifndef DPAPI_INCLUDED
!define DPAPI_INCLUDED

!include "Util.nsh"

!define DPAPI_VERSION "0.2.0"

!define CRYPTPROTECT_UI_FORBIDDEN  0x1
!define CRYPTPROTECT_LOCAL_MACHINE 0x4

; Passed as dwFlags to both calls. Override before including this file.
!ifndef DPAPI_FLAGS
  !define DPAPI_FLAGS ${CRYPTPROTECT_UI_FORBIDDEN}
!endif

!define _DPAPI_BASE64 0x40000001 ; CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF

; Builds the optional-entropy DATA_BLOB into PTR, or sets PTR to 0 when no
; ${DPAPI_ENTROPY} was defined. LEN is a scratch register.
!macro _DPAPI_Entropy LEN PTR
  StrCpy ${PTR} 0
  !ifdef DPAPI_ENTROPY
    StrLen ${LEN} "${DPAPI_ENTROPY}"
    IntOp ${LEN} ${LEN} * 2
    System::Call '*(i ${LEN}, w "${DPAPI_ENTROPY}") p .s'
    Pop ${PTR}
  !endif
!macroend

!macro _DPAPI_FreeEntropy PTR
  !ifdef DPAPI_ENTROPY
    System::Free ${PTR}
  !endif
!macroend

; Bodies of the artificial functions behind ${DPAPI.Protect} and
; ${DPAPI.Unprotect}: Util.nsh emits each one at its first call site, once for
; the installer and once for the uninstaller, and adds the Return.

; Push plain text -> Call -> Pop base64 blob ("" and error flag on failure).
!macro _DPAPI_Protect
  Exch $0 ; $0 = plain text, caller's $0 onto the stack
  Push $1 ; byte length, then the base64 result
  Push $2 ; plain-text DATA_BLOB
  Push $3 ; encrypted DATA_BLOB
  Push $4 ; BOOL
  Push $5 ; blob cbData
  Push $6 ; blob pbData
  Push $7 ; entropy DATA_BLOB
  ClearErrors

  ; Encrypt the UTF-16 text together with its terminator, so the decrypted
  ; buffer can be copied straight back out as an ordinary string.
  StrLen $1 $0
  IntOp $1 $1 + 1
  IntOp $1 $1 * 2
  System::Call '*(i r1, w r0) p .r2'
  System::Call '*(i 0, p 0) p .r3'
  !insertmacro _DPAPI_Entropy $1 $7
  StrCpy $0 ""

  System::Call 'crypt32::CryptProtectData(p r2, w n, p r7, p 0, p 0, i ${DPAPI_FLAGS}, p r3) i .r4'
  StrCmp $4 0 DPAPI_Protect_done
  System::Call '*$3(i .r5, p .r6)'
  System::Call 'crypt32::CryptBinaryToStringW(p r6, i r5, i ${_DPAPI_BASE64}, w .r1, *i ${NSIS_MAX_STRLEN}) i .r4'
  System::Call 'kernel32::LocalFree(p r6)'
  StrCmp $4 0 DPAPI_Protect_done ; blob longer than NSIS_MAX_STRLEN in base64
  StrCpy $0 $1

DPAPI_Protect_done:
  System::Free $2
  System::Free $3
  !insertmacro _DPAPI_FreeEntropy $7
  StrCmp $4 0 0 +2
  SetErrors

  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0 ; caller's $0 back, result onto the stack
!macroend

; Push base64 blob -> Call -> Pop plain text ("" and error flag on failure,
; which is what a blob from another user or machine gives you).
!macro _DPAPI_Unprotect
  Exch $0 ; $0 = base64 blob, caller's $0 onto the stack
  Push $1 ; binary length, then the decrypted text
  Push $2 ; binary buffer
  Push $3 ; encrypted DATA_BLOB
  Push $4 ; BOOL
  Push $5 ; plain-text DATA_BLOB
  Push $6 ; cbData, then lstrcpynW length
  Push $7 ; pbData
  Push $8 ; entropy DATA_BLOB
  ClearErrors
  StrCpy $2 0
  StrCpy $3 0
  StrCpy $5 0
  StrCpy $8 0

  System::Call 'crypt32::CryptStringToBinaryW(w r0, i 0, i 1, p 0, *i .r1, p 0, p 0) i .r4'
  StrCmp $4 0 DPAPI_Unprotect_decoded
  System::Alloc $1
  Pop $2
  System::Call 'crypt32::CryptStringToBinaryW(w r0, i 0, i 1, p r2, *i r1, p 0, p 0) i .r4'

DPAPI_Unprotect_decoded:
  StrCpy $0 ""
  StrCmp $4 0 DPAPI_Unprotect_done ; not base64
  System::Call '*(i r1, p r2) p .r3'
  System::Call '*(i 0, p 0) p .r5'
  !insertmacro _DPAPI_Entropy $6 $8

  System::Call 'crypt32::CryptUnprotectData(p r3, p 0, p r8, p 0, p 0, i ${DPAPI_FLAGS}, p r5) i .r4'
  StrCmp $4 0 DPAPI_Unprotect_done ; wrong user, wrong machine, or tampered blob
  System::Call '*$5(i .r6, p .r7)'
  ; lstrcpynW stops at a NUL or after one character less than it is given,
  ; so one more than the character count also copies a blob from another
  ; program whole when it lacks the terminator, and reads nothing past it.
  IntOp $6 $6 / 2
  IntOp $6 $6 + 1
  IntCmp $6 ${NSIS_MAX_STRLEN} +2 +2 0
  StrCpy $6 ${NSIS_MAX_STRLEN} ; truncate rather than overrun the buffer
  System::Call 'kernel32::lstrcpynW(w .r1, p r7, i r6)'
  System::Call 'kernel32::LocalFree(p r7)'
  StrCpy $0 $1

DPAPI_Unprotect_done:
  StrCmp $2 0 +2
  System::Free $2
  StrCmp $3 0 +2
  System::Free $3
  StrCmp $5 0 +2
  System::Free $5
  !insertmacro _DPAPI_FreeEntropy $8
  StrCmp $4 0 0 +2
  SetErrors

  Pop $8
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0 ; caller's $0 back, result onto the stack
!macroend

!macro _DPAPI_Call BODY IN OUT
  Push `${IN}`
  ${CallArtificialFunction} ${BODY}
  Pop ${OUT}
!macroend

!define DPAPI.Protect   `!insertmacro _DPAPI_Call _DPAPI_Protect`
!define DPAPI.Unprotect `!insertmacro _DPAPI_Call _DPAPI_Unprotect`

!endif ; DPAPI_INCLUDED
