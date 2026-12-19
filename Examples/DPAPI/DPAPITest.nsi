; Round-trips a few strings through DPAPI.nsh and exits with 0 when they all
; survive. Doubles as the smoke test: see .github/workflows/smoke.yml.
;
;   makensis Examples/DPAPI/DPAPITest.nsi && ./Examples/DPAPI/DPAPITest.exe; echo $?
;
; Exit codes: 0 ok, 1 round trip, 2 empty string, 3 rejection of a bad blob.

Unicode true

; Installed into your NSIS folder, this is just: !include "DPAPI\DPAPI.nsh"
!include "..\..\Include\DPAPI\DPAPI.nsh"

!ifndef OUTFILE
  !define OUTFILE "DPAPITest.exe"
!endif

Name "DPAPI test ${DPAPI_VERSION}"
OutFile "${OUTFILE}"
RequestExecutionLevel user
SilentInstall silent

Var SECRET
Var BLOB

Function .onInit
  StrCpy $SECRET "pässwörd:with spaces & ümlauts"

  ; A secret survives the round trip.
  ${DPAPI.Protect} $BLOB $SECRET
  IfErrors fail_roundtrip
  StrCmpS $BLOB "" fail_roundtrip
  StrCmpS $BLOB $SECRET fail_roundtrip ; it is at least not the plain text
  ${DPAPI.Unprotect} $R0 $BLOB
  IfErrors fail_roundtrip
  StrCmpS $R0 $SECRET 0 fail_roundtrip

  ; Two blobs of the same secret differ: DPAPI salts.
  ${DPAPI.Protect} $R1 $SECRET
  IfErrors fail_roundtrip
  StrCmpS $R1 $BLOB fail_roundtrip

  ; An empty string is a value, not a failure.
  ${DPAPI.Protect} $BLOB ""
  IfErrors fail_empty
  StrCmpS $BLOB "" fail_empty
  ${DPAPI.Unprotect} $R0 $BLOB
  IfErrors fail_empty
  StrCmpS $R0 "" 0 fail_empty

  ; Valid base64 that is not a DPAPI blob.
  ${DPAPI.Unprotect} $R0 "bm9wZQ=="
  IfErrors 0 fail_reject
  StrCmpS $R0 "" 0 fail_reject

  ; Not base64 at all.
  ${DPAPI.Unprotect} $R0 "@@@ not base64 @@@"
  IfErrors 0 fail_reject
  StrCmpS $R0 "" 0 fail_reject

  ; The registers the functions work in are left as they were found.
  StrCpy $1 "keep me"
  StrCpy $4 "and me"
  ${DPAPI.Protect} $R0 "x"
  ${DPAPI.Unprotect} $R1 $R0
  StrCmpS $1 "keep me" 0 fail_roundtrip
  StrCmpS $4 "and me" 0 fail_roundtrip
  StrCmpS $R1 "x" 0 fail_roundtrip

  SetErrorLevel 0
  Quit

fail_roundtrip:
  SetErrorLevel 1
  Quit
fail_empty:
  SetErrorLevel 2
  Quit
fail_reject:
  SetErrorLevel 3
  Quit
FunctionEnd

Section "-"
SectionEnd
