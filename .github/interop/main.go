//go:build windows

// Command dpapi-interop is the independent half of the cross-check in this
// folder. It protects and unprotects with golang.org/x/sys/windows, so a
// mistake DPAPI.nsh makes the same way in both directions still shows:
//
//	go run . [-flags 1] [-entropy pepper] protect   go.b64    a blob for Interop.exe
//	go run . [-flags 1] [-entropy pepper] unprotect nsis.b64  check Interop.exe's blob
//
// -unterminated leaves the NUL off the payload, as another program might; CI
// protects go-unterminated.b64 that way.
//
// Both sides keep this wire contract: the payload is UTF-16LE with its NUL
// terminator, the entropy UTF-16LE without one, and the blob padded
// standard-alphabet base64 without line breaks. To check it from macOS or
// Linux: GOOS=windows go vet .
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"log"
	"os"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The secret DPAPITest.nsi and Interop.nsi use. The umlauts make a UTF-16 slip show.
const secret = "pässwörd:with spaces & ümlauts"

func main() {
	log.SetFlags(0)
	flags := flag.Uint("flags", windows.CRYPTPROTECT_UI_FORBIDDEN, "dwFlags for both calls, as DPAPI_FLAGS")
	entropy := flag.String("entropy", "", "secondary entropy, as DPAPI_ENTROPY (none when empty)")
	unterminated := flag.Bool("unterminated", false, "leave the NUL terminator off the payload")
	flag.Parse()
	if flag.NArg() != 2 {
		log.Fatal("usage: go run . [-flags n] [-entropy s] [-unterminated] protect|unprotect file")
	}
	file := flag.Arg(1)

	var ent *windows.DataBlob
	if *entropy != "" {
		ent = newBlob(utf16le(*entropy))
	}
	plain := utf16le(secret + "\x00")
	if *unterminated {
		plain = plain[:len(plain)-2]
	}
	var out windows.DataBlob

	switch flag.Arg(0) {
	case "protect":
		if err := windows.CryptProtectData(newBlob(plain), nil, ent, 0, nil, uint32(*flags), &out); err != nil {
			log.Fatal("CryptProtectData: ", err)
		}
		if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(blobBytes(out))), 0o644); err != nil {
			log.Fatal(err)
		}
	case "unprotect":
		b64, err := os.ReadFile(file)
		if err != nil {
			log.Fatal(err)
		}
		// Go's decoder skips CR and LF even in strict mode, so a blob that
		// lost CRYPT_STRING_NOCRLF has to be caught here.
		if bytes.ContainsAny(b64, "\r\n") {
			log.Fatalf("%s: line break in the base64", file)
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(string(b64))
		if err != nil {
			log.Fatalf("%s: %v", file, err)
		}
		if err := windows.CryptUnprotectData(newBlob(raw), nil, ent, 0, nil, uint32(*flags), &out); err != nil {
			log.Fatal("CryptUnprotectData: ", err)
		}
		if got := blobBytes(out); !bytes.Equal(got, plain) {
			log.Fatalf("%s: plain text differs\n got % x\nwant % x", file, got, plain)
		}
	default:
		log.Fatalf("unknown command %q, want protect or unprotect", flag.Arg(0))
	}
}

// utf16le encodes s as UTF-16 little-endian, with no terminator of its own.
func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func newBlob(b []byte) *windows.DataBlob {
	return &windows.DataBlob{Size: uint32(len(b)), Data: unsafe.SliceData(b)}
}

// blobBytes views a blob DPAPI allocated. The process exits next, so it is never
// handed to LocalFree.
func blobBytes(b windows.DataBlob) []byte {
	return unsafe.Slice(b.Data, b.Size)
}
