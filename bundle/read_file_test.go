package bundle

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_readFileWithoutFollowingSymlinks(t *testing.T) {
	t.Run("reads a regular file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a.txt")
		require.NoError(t, os.WriteFile(path, []byte("content"), 0o600))

		content, err := readFileWithoutFollowingSymlinks(path)

		require.NoError(t, err)
		assert.Equal(t, "content", string(content))
	})

	t.Run("refuses a symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.txt")
		require.NoError(t, os.WriteFile(target, []byte("secret"), 0o600))
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks are not supported here: %v", err)
		}

		content, err := readFileWithoutFollowingSymlinks(link)

		require.ErrorIs(t, err, errSymlink)
		assert.Empty(t, content)
	})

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
