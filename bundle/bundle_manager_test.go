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

package bundle_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/code-client-go/bundle"
	"github.com/snyk/code-client-go/internal/deepcode"
	deepcodeMocks "github.com/snyk/code-client-go/internal/deepcode/mocks"
	"github.com/snyk/code-client-go/internal/util"
	"github.com/snyk/code-client-go/observability/mocks"
	trackerMocks "github.com/snyk/code-client-go/scan/mocks"
)

// recordedExtensions returns the analytics extension values the bundle manager recorded.
// Integers come back as float64 because the collector round-trips the extension map through JSON.
func recordedExtensions(t *testing.T, a analytics.Analytics) map[string]interface{} {
	t.Helper()

	body, err := analytics.GetV2InstrumentationObject(a.GetInstrumentation())
	require.NoError(t, err)

	if body.Data.Attributes.Interaction.Extension == nil {
		return map[string]interface{}{}
	}
	return *body.Data.Attributes.Interaction.Extension
}

func Test_Create(t *testing.T) {
	t.Run(
		"when < maxFileSize creates deepCodeBundle", func(t *testing.T) {
			testBundleHash := "test-bundle-hash-123"
			ctrl := gomock.NewController(t)
			mockSpan := mocks.NewMockSpan(ctrl)
			mockSpan.EXPECT().Context().AnyTimes()
			mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
			mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
				ConfigFiles: []string{},
				Extensions:  []string{".java"},
			}, nil)
			mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), map[string]string{
				"file.java": "386f1997f6da5133a0f75c347d5cdff15a428b817231278e2509832c1a80b3ea",
			}).Return(testBundleHash, []string{}, nil).Times(1)
			mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
			mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
			mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
			mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
			mockTracker := trackerMocks.NewMockTracker(ctrl)
			mockTracker.EXPECT().Begin(gomock.Eq("Creating file bundle"), gomock.Eq("Checking and adding files for analysis")).Return()
			mockTracker.EXPECT().End(gomock.Eq("")).Return()
			mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
			mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

			dir := t.TempDir()
			file := filepath.Join(dir, "file.java")
			data := strings.Repeat("a", 1024*1024-10)
			err := os.WriteFile(file, []byte(data), 0600)
			require.NoError(t, err)

			var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
			bundle, err := bundleManager.Create(t.Context(),
				"testRequestId",
				dir,
				sliceToChannel([]string{file}),
				map[string]bool{})
			require.NoError(t, err)
			assert.Len(t, bundle.GetFiles(), 1, "deepCodeBundle should have 1 deepCodeBundle files")
			assert.Equal(t, testBundleHash, bundle.GetBundleHash(), "Bundle should have valid hash")
		},
	)

	t.Run(
		"when too big ignores file", func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockSpan := mocks.NewMockSpan(ctrl)
			mockSpan.EXPECT().Context().AnyTimes()
			mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
			mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
				ConfigFiles: []string{},
				Extensions:  []string{".java"},
			}, nil)
			// Bundle creation should only occur if we have candidate files. If all files are too big, we skip creation.
			mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), gomock.Any()).Times(0)
			mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
			mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
			mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
			mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
			mockTracker := trackerMocks.NewMockTracker(ctrl)
			mockTracker.EXPECT().Begin(gomock.Eq("Creating file bundle"), gomock.Eq("Checking and adding files for analysis")).Return()
			mockTracker.EXPECT().End(gomock.Eq("")).Return()
			mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
			mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

			dir := t.TempDir()
			file := filepath.Join(dir, "file.java")
			data := strings.Repeat("a", 1024*1024+1)
			err := os.WriteFile(file, []byte(data), 0600)
			require.NoError(t, err)

			var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
			bundle, err := bundleManager.Create(t.Context(),
				"testRequestId",
				dir,
				sliceToChannel([]string{file}),
				map[string]bool{})
			require.NoError(t, err)
			assert.Len(t, bundle.GetFiles(), 0, "deepCodeBundle should not have deepCodeBundle files")
		},
	)

	//nolint:dupl // test cases differ by a boolean
	t.Run(
		"when empty file ignores file", func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockSpan := mocks.NewMockSpan(ctrl)
			mockSpan.EXPECT().Context().AnyTimes()
			mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
			mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
				ConfigFiles: []string{},
				Extensions:  []string{".java"},
			}, nil)
			// Bundle creation should only occur if we have candidate files. If all files are skipped we skip creation.
			mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), gomock.Any()).Times(0)
			mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
			mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
			mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
			mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
			mockTracker := trackerMocks.NewMockTracker(ctrl)
			mockTracker.EXPECT().Begin(gomock.Eq("Creating file bundle"), gomock.Eq("Checking and adding files for analysis")).Return()
			mockTracker.EXPECT().End(gomock.Eq("")).Return()
			mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
			mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

			dir := t.TempDir()
			file := filepath.Join(dir, "file.java")
			fd, err := os.Create(file)
			t.Cleanup(
				func() {
					_ = fd.Close()
				},
			)
			require.NoError(t, err)

			var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
			bundle, err := bundleManager.Create(t.Context(),
				"testRequestId",
				dir,
				sliceToChannel([]string{file}),
				map[string]bool{})
			require.NoError(t, err)
			assert.Len(t, bundle.GetFiles(), 0, "deepCodeBundle should not have deepCodeBundle files")
		},
	)

	//nolint:dupl // test cases differ by the extension of the file
	t.Run(
		"when unsupported ignores file", func(t *testing.T) {
			ctrl := gomock.NewController(t)
			mockSpan := mocks.NewMockSpan(ctrl)
			mockSpan.EXPECT().Context().AnyTimes()
			mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
			mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
				ConfigFiles: []string{},
				Extensions:  []string{".java"},
			}, nil)
			// Bundle creation should only occur if we have candidate files. If all files are ignored, we skip creation.
			mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), gomock.Any()).Times(0)
			mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
			mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
			mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
			mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
			mockTracker := trackerMocks.NewMockTracker(ctrl)
			mockTracker.EXPECT().Begin(gomock.Eq("Creating file bundle"), gomock.Eq("Checking and adding files for analysis")).Return()
			mockTracker.EXPECT().End(gomock.Eq("")).Return()
			mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
			mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

			dir := t.TempDir()
			file := filepath.Join(dir, "file.rb")
			fd, err := os.Create(file)
			t.Cleanup(
				func() {
					_ = fd.Close()
				},
			)
			require.NoError(t, err)
			var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
			bundle, err := bundleManager.Create(t.Context(),
				"testRequestId",
				dir,
				sliceToChannel([]string{file}),
				map[string]bool{})
			require.NoError(t, err)
			assert.Len(t, bundle.GetFiles(), 0, "deepCodeBundle should not have deepCodeBundle files")
		},
	)

	t.Run("excludes symlinked files and directories but keeps regular files", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
		mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
		mockTracker := trackerMocks.NewMockTracker(ctrl)
		mockTracker.EXPECT().Begin(gomock.Any(), gomock.Any()).Return()
		mockTracker.EXPECT().End(gomock.Any()).Return()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

		outsideDir := t.TempDir()
		secretFile := filepath.Join(outsideDir, "secret.java")
		require.NoError(t, os.WriteFile(secretFile, []byte("class Secret {}"), 0600))

		rootDir := t.TempDir()
		regularFile := filepath.Join(rootDir, "regular.java")
		regularContent := []byte("class Regular {}")
		require.NoError(t, os.WriteFile(regularFile, regularContent, 0600))

		symlinkedFile := filepath.Join(rootDir, "linked.java")
		symlinkedDir := filepath.Join(rootDir, "linkeddir.java")
		if err := os.Symlink(secretFile, symlinkedFile); err != nil {
			t.Skipf("symlinks are not supported here: %v", err)
		}
		if err := os.Symlink(outsideDir, symlinkedDir); err != nil {
			t.Skipf("symlinks are not supported here: %v", err)
		}

		regularHash, err := util.Hash(regularContent)
		require.NoError(t, err)

		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
			ConfigFiles: []string{},
			Extensions:  []string{".java"},
		}, nil)
		mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), map[string]string{
			"regular.java": regularHash,
		}).Return("test-bundle-hash", []string{}, nil).Times(1)

		bundleManager := bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mocks.NewMockErrorReporter(ctrl), mockTrackerFactory, analytics.New())
		createdBundle, err := bundleManager.Create(t.Context(),
			"testRequestId",
			rootDir,
			sliceToChannel([]string{regularFile, symlinkedFile, symlinkedDir}),
			map[string]bool{})

		require.NoError(t, err)
		assert.Len(t, createdBundle.GetFiles(), 1)
		assert.Contains(t, createdBundle.GetFiles(), "regular.java")
	})

	t.Run("records the file counts before and after filtering", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
			ConfigFiles: []string{},
			Extensions:  []string{".java"},
		}, nil)
		mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), gomock.Any()).Return("test-bundle-hash-789", []string{}, nil).Times(1)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
		mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
		mockTracker := trackerMocks.NewMockTracker(ctrl)
		mockTracker.EXPECT().Begin(gomock.Eq("Creating file bundle"), gomock.Eq("Checking and adding files for analysis")).Return()
		mockTracker.EXPECT().End(gomock.Eq("")).Return()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

		dir := t.TempDir()
		supportedFile := filepath.Join(dir, "supported.java")
		require.NoError(t, os.WriteFile(supportedFile, []byte("supported"), 0600))
		unsupportedFile := filepath.Join(dir, "unsupported.rb")
		require.NoError(t, os.WriteFile(unsupportedFile, []byte("unsupported"), 0600))
		tooBigFile := filepath.Join(dir, "too-big.java")
		require.NoError(t, os.WriteFile(tooBigFile, []byte(strings.Repeat("a", 1024*1024+1)), 0600))

		analyticsClient := analytics.New()
		var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analyticsClient)
		_, err := bundleManager.Create(t.Context(),
			"testRequestId",
			dir,
			sliceToChannel([]string{supportedFile, unsupportedFile, tooBigFile}),
			map[string]bool{})
		require.NoError(t, err)

		extensions := recordedExtensions(t, analyticsClient)
		assert.Equal(t, float64(3), extensions["files_to_upload_before_filtering"])
		assert.Equal(t, float64(1), extensions["files_to_upload_after_filtering"])
	})

	t.Run("includes config files", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
			ConfigFiles: []string{".test"},
			Extensions:  []string{},
		}, nil)
		mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), map[string]string{
			".test": "9c05690c5b8e22df259431c95df33d01267f799de6810382ada1a9ff1b89710e",
		}).Return("test-bundle-hash-456", []string{}, nil).Times(1)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
		mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
		mockTracker := trackerMocks.NewMockTracker(ctrl)
		mockTracker.EXPECT().Begin(gomock.Eq("Creating file bundle"), gomock.Eq("Checking and adding files for analysis")).Return()
		mockTracker.EXPECT().End(gomock.Eq("")).Return()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

		tempDir := t.TempDir()
		file := filepath.Join(tempDir, ".test")
		err := os.WriteFile(file, []byte("some content so the file won't be skipped"), 0600)
		assert.Nil(t, err)

		var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
		bundle, err := bundleManager.Create(t.Context(),
			"testRequestId",
			tempDir,
			sliceToChannel([]string{file}),
			map[string]bool{})
		require.NoError(t, err)
		relativePath, _ := util.ToRelativeUnixPath(tempDir, file)
		assert.Contains(t, bundle.GetFiles(), relativePath)
	})

	t.Run("url-encoded files", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
			ConfigFiles: []string{},
			Extensions:  []string{".java"},
		}, nil)
		mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), map[string]string{
			"path/to/file1.java":            "9c05690c5b8e22df259431c95df33d01267f799de6810382ada1a9ff1b89710e",
			"path/with%20spaces/file2.java": "9c05690c5b8e22df259431c95df33d01267f799de6810382ada1a9ff1b89710e",
		}).Return("test-bundle-hash-789", []string{}, nil).Times(1)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
		mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
		mockTracker := trackerMocks.NewMockTracker(ctrl)
		mockTracker.EXPECT().Begin(gomock.Eq("Creating file bundle"), gomock.Eq("Checking and adding files for analysis")).Return()
		mockTracker.EXPECT().End(gomock.Eq("")).Return()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

		filesRelPaths := []string{
			"path/to/file1.java",
			"path/with spaces/file2.java",
		}
		expectedPaths := []string{
			"path/to/file1.java",
			"path/with%20spaces/file2.java",
		}

		tempDir := t.TempDir()
		var filesFullPaths []string
		for _, fileRelPath := range filesRelPaths {
			file := filepath.Join(tempDir, fileRelPath)
			filesFullPaths = append(filesFullPaths, file)
			_ = os.MkdirAll(filepath.Dir(file), 0700)
			err := os.WriteFile(file, []byte("some content so the file won't be skipped"), 0600)
			require.NoError(t, err)
		}

		var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
		bundle, err := bundleManager.Create(t.Context(),
			"testRequestId",
			tempDir,
			sliceToChannel(filesFullPaths),
			map[string]bool{})
		require.NoError(t, err)
		for _, expectedPath := range expectedPaths {
			assert.Contains(t, bundle.GetFiles(), expectedPath)
		}
	})

	t.Run("includes changed files into limit to files", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
			ConfigFiles: []string{},
			Extensions:  []string{".java"},
		}, nil)
		mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), map[string]string{
			"path/to/file1.java":            "9c05690c5b8e22df259431c95df33d01267f799de6810382ada1a9ff1b89710e",
			"path/with%20spaces/file2.java": "9c05690c5b8e22df259431c95df33d01267f799de6810382ada1a9ff1b89710e",
		}).Return("test-bundle-hash-abc", []string{}, nil).Times(1)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
		mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
		mockTracker := trackerMocks.NewMockTracker(ctrl)
		mockTracker.EXPECT().Begin(gomock.Eq("Creating file bundle"), gomock.Eq("Checking and adding files for analysis")).Return()
		mockTracker.EXPECT().End(gomock.Eq("")).Return()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker)

		filesRelPaths := []string{
			"path/to/file1.java",
			"path/with spaces/file2.java",
		}
		expectedPaths := []string{
			"path/to/file1.java",
		}

		tempDir := t.TempDir()
		var filesFullPaths []string
		for _, fileRelPath := range filesRelPaths {
			file := filepath.Join(tempDir, fileRelPath)
			filesFullPaths = append(filesFullPaths, file)
			_ = os.MkdirAll(filepath.Dir(file), 0700)
			err := os.WriteFile(file, []byte("some content so the file won't be skipped"), 0600)
			require.NoError(t, err)
		}

		var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
		bundle, err := bundleManager.Create(t.Context(),
			"testRequestId",
			tempDir,
			sliceToChannel(filesFullPaths),
			map[string]bool{
				filesFullPaths[0]: true,
			})
		require.NoError(t, err)
		for _, expectedPath := range expectedPaths {
			assert.Contains(t, bundle.GetFiles(), expectedPath)
		}
		for _, expectedPath := range expectedPaths {
			assert.Contains(t, bundle.GetLimitToFiles(), expectedPath)
		}
	})
}

func Test_Upload(t *testing.T) {
	temporaryDir := setup(t)
	t.Cleanup(func() {
		_ = os.RemoveAll(temporaryDir)
	})

	logger := zerolog.Nop()

	t.Run("adds files to deepCodeBundle", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().ExtendBundle(gomock.Any(), "bundleHash", gomock.Len(1), []string{}).Times(1)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).Times(2)
		mockInstrumentor.EXPECT().Finish(gomock.Any()).Times(2)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
		mockTracker1 := trackerMocks.NewMockTracker(ctrl)
		mockTracker1.EXPECT().Begin(gomock.Eq("Snyk Code analysis for rootPath"), gomock.Eq("Uploading batches...")).Return()
		mockTracker1.EXPECT().End(gomock.Eq("Upload done.")).Return()
		mockTracker2 := trackerMocks.NewMockTracker(ctrl)
		mockTracker2.EXPECT().Begin(gomock.Eq("Snyk Code analysis for rootPath"), gomock.Eq("Creating batches...")).Return()
		mockTracker2.EXPECT().End(gomock.Eq("Batches created.")).Return()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Times(1).Return(mockTracker1)
		mockTrackerFactory.EXPECT().GenerateTracker().Times(1).Return(mockTracker2)

		var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
		documentURI, bundleFile := createTempFileInDir(t, "bundleDoc.java", 10, temporaryDir)
		bundleFileMap := map[string]deepcode.BundleFile{}
		bundleFileMap[documentURI] = bundleFile

		_, err := bundleManager.Upload(
			t.Context(),
			"testRequestId",
			bundle.NewBundle(mockSnykCodeClient, mockInstrumentor, mockErrorReporter, &logger, "rootPath", "bundleHash", bundleFileMap, []string{}, []string{documentURI}),
			bundleFileMap)
		assert.NoError(t, err)
	})

	t.Run("does not upload a symlink", func(t *testing.T) {
		outsideDir := t.TempDir()
		secretPath, _ := createFileOfSize(t, "secret.java", 10, outsideDir)
		linkPath := filepath.Join(temporaryDir, "link.java")
		if err := os.Symlink(secretPath, linkPath); err != nil {
			t.Skipf("symlinks are not supported here: %v", err)
		}
		_, regularFile := createTempFileInDir(t, "regular.java", 10, temporaryDir)

		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		var uploaded map[string]deepcode.BundleFile
		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().ExtendBundle(gomock.Any(), "bundleHash", gomock.Any(), []string{}).
			DoAndReturn(func(_ context.Context, _ string, files map[string]deepcode.BundleFile, _ []string) (string, []string, error) {
				uploaded = make(map[string]deepcode.BundleFile, len(files))
				for path, file := range files {
					uploaded[path] = file
				}
				return "newBundleHash", []string{"link.java"}, nil
			}).Times(1)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
		mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
		mockTracker := trackerMocks.NewMockTracker(ctrl)
		mockTracker.EXPECT().Begin(gomock.Any(), gomock.Any()).AnyTimes()
		mockTracker.EXPECT().End(gomock.Any()).AnyTimes()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker).AnyTimes()

		linkFile := deepcode.BundleFile{Hash: regularFile.Hash, ContentSize: regularFile.ContentSize}
		bundleFileMap := map[string]deepcode.BundleFile{"link.java": linkFile, "regular.java": regularFile}
		bundleManager := bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mocks.NewMockErrorReporter(ctrl), mockTrackerFactory, analytics.New())

		_, err := bundleManager.Upload(
			t.Context(),
			"testRequestId",
			bundle.NewBundle(mockSnykCodeClient, mockInstrumentor, mocks.NewMockErrorReporter(ctrl), &logger, temporaryDir, "bundleHash", bundleFileMap, []string{}, []string{"link.java", "regular.java"}),
			bundleFileMap)

		require.NoError(t, err)
		assert.NotContains(t, uploaded, "link.java")
		assert.NotEmpty(t, uploaded["regular.java"].Content, "regular file content must still be uploaded")
	})

	t.Run("ends without an upload when every missing file is a symlink", func(t *testing.T) {
		outsideDir := t.TempDir()
		secretPath, secretFile := createTempFileInDir(t, "secret.java", 10, outsideDir)
		linkPath := filepath.Join(temporaryDir, "onlylink.java")
		if err := os.Symlink(secretPath, linkPath); err != nil {
			t.Skipf("symlinks are not supported here: %v", err)
		}

		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
		mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
		mockTracker := trackerMocks.NewMockTracker(ctrl)
		mockTracker.EXPECT().Begin(gomock.Any(), gomock.Any()).AnyTimes()
		mockTracker.EXPECT().End(gomock.Any()).AnyTimes()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker).AnyTimes()

		linkFile := deepcode.BundleFile{Hash: secretFile.Hash, ContentSize: secretFile.ContentSize}
		bundleFileMap := map[string]deepcode.BundleFile{"onlylink.java": linkFile}
		bundleManager := bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mocks.NewMockErrorReporter(ctrl), mockTrackerFactory, analytics.New())

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := bundleManager.Upload(
			ctx,
			"testRequestId",
			bundle.NewBundle(mockSnykCodeClient, mockInstrumentor, mocks.NewMockErrorReporter(ctrl), &logger, temporaryDir, "bundleHash", bundleFileMap, []string{}, []string{"onlylink.java"}),
			bundleFileMap)

		require.NoError(t, err)
	})

	t.Run("when loads of files breaks down in 4MB bundles", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()
		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().ExtendBundle(gomock.Any(), "bundleHash", gomock.Len(3), []string{}).Return("newBundleHash", []string{}, nil).Times(1)
		mockSnykCodeClient.EXPECT().ExtendBundle(gomock.Any(), "newBundleHash", gomock.Len(2), []string{}).Return("newerBundleHash", []string{}, nil).Times(1)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).Times(2)
		mockInstrumentor.EXPECT().Finish(gomock.Any()).Times(2)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
		mockTracker1 := trackerMocks.NewMockTracker(ctrl)
		mockTracker1.EXPECT().Begin(gomock.Eq("Snyk Code analysis for rootPath"), gomock.Eq("Uploading batches...")).Return()
		mockTracker1.EXPECT().End(gomock.Eq("Upload done.")).Return()
		mockTracker2 := trackerMocks.NewMockTracker(ctrl)
		mockTracker2.EXPECT().Begin(gomock.Eq("Snyk Code analysis for rootPath"), gomock.Eq("Creating batches...")).Return()
		mockTracker2.EXPECT().End(gomock.Eq("Batches created.")).Return()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Times(1).Return(mockTracker1)
		mockTrackerFactory.EXPECT().GenerateTracker().Times(1).Return(mockTracker2)

		var bundleManager = bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())

		bundleFileMap := map[string]deepcode.BundleFile{}
		var missingFiles []string
		path, bundleFile := createTempFileInDir(t, "bundleDoc1.java", (1024*1024)-1, temporaryDir)
		bundleFileMap[path] = bundleFile
		missingFiles = append(missingFiles, path)
		path, bundleFile = createTempFileInDir(t, "bundleDoc2.java", (1024*1024)-1, temporaryDir)
		bundleFileMap[path] = bundleFile
		missingFiles = append(missingFiles, path)
		path, bundleFile = createTempFileInDir(t, "bundleDoc3.java", (1024*1024)-1, temporaryDir)
		bundleFileMap[path] = bundleFile
		missingFiles = append(missingFiles, path)
		path, bundleFile = createTempFileInDir(t, "bundleDoc4.java", (1024*1024)-1, temporaryDir)
		bundleFileMap[path] = bundleFile
		missingFiles = append(missingFiles, path)
		path, bundleFile = createTempFileInDir(t, "bundleDoc5.java", 100, temporaryDir)
		bundleFileMap[path] = bundleFile
		missingFiles = append(missingFiles, path)

		_, err := bundleManager.Upload(
			t.Context(),
			"testRequestId",
			bundle.NewBundle(mockSnykCodeClient, mockInstrumentor, mockErrorReporter, &logger, "rootPath", "bundleHash", bundleFileMap, []string{}, missingFiles),
			bundleFileMap)
		assert.Nil(t, err)
	})
}

func createTempFileInDir(t *testing.T, name string, size int, temporaryDir string) (string, deepcode.BundleFile) {
	t.Helper()

	documentURI, fileContent := createFileOfSize(t, name, size, temporaryDir)
	hash, _ := util.Hash(fileContent)
	return documentURI, deepcode.BundleFile{Hash: hash, ContentSize: size}
}

func setup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return dir
}

func createFileOfSize(t *testing.T, filename string, contentSize int, dir string) (string, []byte) {
	t.Helper()

	buf := new(bytes.Buffer)
	buf.Grow(contentSize)
	for i := 0; i < contentSize; i++ {
		buf.WriteByte('a')
	}

	filePath := dir + string(os.PathSeparator) + filename
	err := os.WriteFile(filePath, buf.Bytes(), 0660)
	if err != nil {
		t.Fatal(err, "Couldn't write test file")
	}
	return filePath, buf.Bytes()
}

func sliceToChannel(slice []string) <-chan string {
	ch := make(chan string)
	go func() {
		defer close(ch)
		for _, s := range slice {
			ch <- s
		}
	}()

	return ch
}

func newLogger(t *testing.T) *zerolog.Logger {
	t.Helper()
	logger := zerolog.New(zerolog.NewTestWriter(t))
	return &logger
}
