/*
 * © 2024 Snyk Limited All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package util

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
)

type bomKind int

const (
	bomNone bomKind = iota
	bomUTF8
	bomUTF16LE
	bomUTF16BE
	bomUnknown
)

func Hash(content []byte) (string, error) {
	utf8content, err := ConvertToUTF8(content)
	if err != nil {
		utf8content = content
	}
	b := sha256.Sum256(utf8content)
	sum256 := hex.EncodeToString(b[:])
	return sum256, err
}

// ConvertToUTF8 converts source file bytes to UTF-8 for the JSON bundle upload path.
// It mirrors deepcode's ReencodeToUtf8ReplacingInvalidBytes rule for UTF-16 files:
// files with a UTF-16 BOM, or without a BOM that are invalid UTF-8 and contain a NUL byte,
// are decoded from UTF-16 to UTF-8. Other inputs replace invalid UTF-8 sequences with U+FFFD.
func ConvertToUTF8(content []byte) ([]byte, error) {
	bom, payload := detectBOM(content)
	switch bom {
	case bomUTF16LE:
		if decoded, ok := decodeUTF16(payload, false); ok {
			return decoded, nil
		}
	case bomUTF16BE:
		if decoded, ok := decodeUTF16(payload, true); ok {
			return decoded, nil
		}
	case bomNone:
		if !utf8.Valid(content) && bytes.IndexByte(content, 0) >= 0 {
			if decoded, ok := decodeUTF16(content, false); ok {
				return decoded, nil
			}
		}
	case bomUTF8, bomUnknown:
	}

	return replaceInvalidUTF8(content)
}

var (
	utf32LEBOM = []byte{0xff, 0xfe, 0x00, 0x00}
	utf32BEBOM = []byte{0x00, 0x00, 0xfe, 0xff}
	utf16LEBOM = []byte{0xff, 0xfe}
	utf16BEBOM = []byte{0xfe, 0xff}
	utf8BOM    = []byte{0xef, 0xbb, 0xbf}
)

func detectBOM(content []byte) (bomKind, []byte) {
	switch {
	case bytes.HasPrefix(content, utf32LEBOM):
		return bomUnknown, content[len(utf32LEBOM):]
	case bytes.HasPrefix(content, utf32BEBOM):
		return bomUnknown, content[len(utf32BEBOM):]
	case bytes.HasPrefix(content, utf16LEBOM):
		return bomUTF16LE, content[len(utf16LEBOM):]
	case bytes.HasPrefix(content, utf16BEBOM):
		return bomUTF16BE, content[len(utf16BEBOM):]
	case bytes.HasPrefix(content, utf8BOM):
		return bomUTF8, content[len(utf8BOM):]
	default:
		return bomNone, content
	}
}

func decodeUTF16(data []byte, bigEndian bool) ([]byte, bool) {
	if len(data)%2 != 0 {
		return nil, false
	}

	out := make([]byte, 0, len(data)/2)
	for i := 0; i < len(data); {
		u0 := readUint16(data[i:], bigEndian)
		i += 2

		if u0 < 0xD800 || u0 >= 0xE000 {
			out = utf8.AppendRune(out, rune(u0))
			continue
		}
		if u0 >= 0xDC00 {
			return nil, false
		}
		if i+2 > len(data) {
			return nil, false
		}
		u1 := readUint16(data[i:], bigEndian)
		i += 2
		if u1 < 0xDC00 || u1 >= 0xE000 {
			return nil, false
		}
		out = utf8.AppendRune(out, utf16.DecodeRune(rune(u0), rune(u1)))
	}

	return out, true
}

func readUint16(b []byte, bigEndian bool) uint16 {
	if bigEndian {
		return uint16(b[0])<<8 | uint16(b[1])
	}
	return uint16(b[0]) | uint16(b[1])<<8
}

func replaceInvalidUTF8(content []byte) ([]byte, error) {
	byteReader := bytes.NewReader(content)
	reader, _ := charset.NewReaderLabel("UTF-8", byteReader)
	utf8content, err := io.ReadAll(reader)
	return utf8content, err
}
