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
package util_test

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/code-client-go/internal/util"
)

func encodeUTF16(s string, bigEndian bool, withBOM bool) []byte {
	codeUnits := utf16.Encode([]rune(s))
	buf := make([]byte, 0, len(codeUnits)*2+2)
	if withBOM {
		if bigEndian {
			buf = append(buf, 0xfe, 0xff)
		} else {
			buf = append(buf, 0xff, 0xfe)
		}
	}
	var b [2]byte
	for _, u := range codeUnits {
		if bigEndian {
			binary.BigEndian.PutUint16(b[:], u)
		} else {
			binary.LittleEndian.PutUint16(b[:], u)
		}
		buf = append(buf, b[0], b[1])
	}
	return buf
}

func TestHttp_Hash(t *testing.T) {
	hash, _ := util.Hash([]byte("test"))
	assert.Equal(t, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", hash)
}

func TestConvertToUTF8(t *testing.T) {
	sample := "class App { String s = \"ação 😀\"; }\r\n"

	t.Run("preserves valid UTF-8", func(t *testing.T) {
		got, err := util.ConvertToUTF8([]byte(sample))
		require.NoError(t, err)
		assert.Equal(t, sample, string(got))
	})

	t.Run("replaces invalid UTF-8 bytes in Latin-1 input", func(t *testing.T) {
		input := []byte{'c', 'a', 'f', 0xe9}
		got, err := util.ConvertToUTF8(input)
		require.NoError(t, err)
		assert.Equal(t, "caf\ufffd", string(got))
	})

	t.Run("decodes UTF-16LE with BOM", func(t *testing.T) {
		input := encodeUTF16(sample, false, true)
		got, err := util.ConvertToUTF8(input)
		require.NoError(t, err)
		assert.Equal(t, sample, string(got))

		gotHash, err := util.Hash(input)
		require.NoError(t, err)
		expectedSum := sha256.Sum256([]byte(sample))
		assert.Equal(t, hex.EncodeToString(expectedSum[:]), gotHash)
	})

	t.Run("decodes UTF-16BE with BOM", func(t *testing.T) {
		input := encodeUTF16(sample, true, true)
		got, err := util.ConvertToUTF8(input)
		require.NoError(t, err)
		assert.Equal(t, sample, string(got))

		gotHash, err := util.Hash(input)
		require.NoError(t, err)
		expectedSum := sha256.Sum256([]byte(sample))
		assert.Equal(t, hex.EncodeToString(expectedSum[:]), gotHash)
	})

	t.Run("decodes empty UTF-16 file with BOM", func(t *testing.T) {
		gotLE, err := util.ConvertToUTF8([]byte{0xff, 0xfe})
		require.NoError(t, err)
		assert.Empty(t, gotLE)

		gotBE, err := util.ConvertToUTF8([]byte{0xfe, 0xff})
		require.NoError(t, err)
		assert.Empty(t, gotBE)
	})

	t.Run("decodes UTF-16LE without BOM when invalid UTF-8 contains NUL", func(t *testing.T) {
		input := encodeUTF16(sample, false, false)
		got, err := util.ConvertToUTF8(input)
		require.NoError(t, err)
		assert.Equal(t, sample, string(got))
	})

	t.Run("does not decode valid UTF-8 containing NUL as UTF-16", func(t *testing.T) {
		// Pure ASCII UTF-16LE without BOM is structurally valid UTF-8; deepcode keeps it as-is.
		input := []byte{'a', 0x00, 'b', 0x00}
		got, err := util.ConvertToUTF8(input)
		require.NoError(t, err)
		assert.Equal(t, input, got)
	})

	t.Run("preserves UTF-8 BOM and replaces invalid bytes", func(t *testing.T) {
		input := []byte{0xef, 0xbb, 0xbf, 'a', 0xe9}
		got, err := util.ConvertToUTF8(input)
		require.NoError(t, err)
		assert.Equal(t, "\ufeffa\ufffd", string(got))
	})

	t.Run("does not misread UTF-32 BOM as UTF-16", func(t *testing.T) {
		input := []byte{0xff, 0xfe, 0x00, 0x00, 'a', 0x00, 0x00, 0x00}
		got, err := util.ConvertToUTF8(input)
		require.NoError(t, err)
		assert.Contains(t, string(got), "\x00")
	})

	t.Run("falls back to UTF-8 replacement on invalid UTF-16", func(t *testing.T) {
		cases := [][]byte{
			// Odd byte length after UTF-16LE BOM.
			{0xff, 0xfe, 'a', 0x00, 'b'},
			// Unpaired high surrogate after UTF-16LE BOM.
			{0xff, 0xfe, 0x00, 0xd8, 'a', 0x00},
			// Lone low surrogate after UTF-16BE BOM.
			{0xfe, 0xff, 0xdc, 0x00},
		}
		for _, tc := range cases {
			got, err := util.ConvertToUTF8(tc)
			require.NoError(t, err)
			assert.NotEmpty(t, got)
		}
	})
}
