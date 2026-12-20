; Cross-checks DPAPI.nsh against golang.org/x/sys/windows, the Go half of this
; folder, so a mistake the header makes the same way in protect and unprotect
; still shows. CI runs it between the Go steps, in this folder:
;
;   go run . protect go.b64      ; Go protects the secret
;   go run . -unterminated protect go-unterminated.b64  ; again, without its NUL
;   Interop.exe                  ; header: unprotect both, protect into nsis.b64
;   go run . unprotect nsis.b64  ; Go checks the header's blob byte for byte
;
; Give the Go side the flags and entropy this was compiled with: -flags 5 for
; -DDPAPI_FLAGS=5, -entropy pepper for -DDPAPI_ENTROPY=pepper.
;
; Exit codes: 0 ok, 1 a Go blob unreadable, 2 go.b64 fails to unprotect,
; 3 it unprotects to another string, 4 protect fails, 5 nsis.b64 unwritable,
; 6 go-unterminated.b64 does not unprotect to the whole secret.
;
; Saved as UTF-8 with a BOM: without one, makensis on Windows reads the
; secret's umlauts in the system code page.

Unicode true

!include "..\..\Include\DPAPI\DPAPI.nsh"

!ifndef OUTFILE
  !define OUTFILE "Interop.exe"
!endif

Name "DPAPI interop ${DPAPI_VERSION}"
OutFile "${OUTFILE}"
RequestExecutionLevel user
SilentInstall silent

Function .onInit
  StrCpy $R0 "pässwörd:with spaces & ümlauts" ; as in main.go

  ClearErrors
  FileOpen $0 "$EXEDIR\go.b64" r
  FileRead $0 $1
  FileClose $0
  FileOpen $0 "$EXEDIR\go-unterminated.b64" r
  FileRead $0 $3
  FileClose $0
  IfErrors fail_read

  ${DPAPI.Unprotect} $1 $2
  IfErrors fail_unprotect
  StrCmpS $2 $R0 0 fail_mismatch

  ; Without a terminator the last character is the one at risk.
  ${DPAPI.Unprotect} $3 $2
  IfErrors fail_unterminated
  StrCmpS $2 $R0 0 fail_unterminated

  ${DPAPI.Protect} $R0 $1
  IfErrors fail_protect

  FileOpen $0 "$EXEDIR\nsis.b64" w
  FileWrite $0 $1
  FileClose $0
  IfErrors fail_write

  SetErrorLevel 0
  Quit

fail_read:
  SetErrorLevel 1
  Quit
fail_unprotect:
  SetErrorLevel 2
  Quit
fail_mismatch:
  SetErrorLevel 3
  Quit
fail_protect:
  SetErrorLevel 4
  Quit
fail_write:
  SetErrorLevel 5
  Quit
fail_unterminated:
  SetErrorLevel 6
  Quit
FunctionEnd

Section "-"
SectionEnd
