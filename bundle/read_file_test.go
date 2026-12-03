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

package bundle

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_readFileWithoutFollowingSymlinks(t *testing.T) {
	t.Run("refuses a path swapped for a symlink after the Lstat", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "a.txt")
		require.NoError(t, os.WriteFile(path, []byte("original"), 0o600))
		secret := filepath.Join(dir, "secret.txt")
		require.NoError(t, os.WriteFile(secret, []byte("secret"), 0o600))
		swapped := filepath.Join(dir, "swapped.txt")
		if err := os.Symlink(secret, swapped); err != nil {
			t.Skipf("symlinks are not supported here: %v", err)
		}

		current, err := os.Lstat(path)
		require.NoError(t, err)
		require.NoError(t, os.Rename(swapped, path))

		content, err := readSameFile(path, current)

		require.ErrorIs(t, err, errFileChanged)
		assert.Empty(t, content)
	})
}
