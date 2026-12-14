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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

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

	t.Run("decodes UTF-16 files to UTF-8 with matching hash on bundle upload", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockSpan := mocks.NewMockSpan(ctrl)
		mockSpan.EXPECT().Context().AnyTimes()

		const expectedSource = "class Sqli { String s = \"ação\"; }\n"
		expectedSum := sha256.Sum256([]byte(expectedSource))
		expectedHash := hex.EncodeToString(expectedSum[:])

		utf16Dir := t.TempDir()
		leBOMPath := filepath.Join(utf16Dir, "le_bom.java")
		beBOMPath := filepath.Join(utf16Dir, "be_bom.java")
		leNoBOMPath := filepath.Join(utf16Dir, "le_nobom.java")

		require.NoError(t, os.WriteFile(leBOMPath, encodeUTF16Test(expectedSource, false, true), 0o600))
		require.NoError(t, os.WriteFile(beBOMPath, encodeUTF16Test(expectedSource, true, true), 0o600))
		require.NoError(t, os.WriteFile(leNoBOMPath, encodeUTF16Test(expectedSource, false, false), 0o600))

		mockSnykCodeClient := deepcodeMocks.NewMockDeepcodeClient(ctrl)
		mockSnykCodeClient.EXPECT().GetFilters(gomock.Any()).Return(deepcode.FiltersResponse{
			ConfigFiles: []string{},
			Extensions:  []string{".java"},
		}, nil)
		mockSnykCodeClient.EXPECT().CreateBundle(gomock.Any(), map[string]string{
			"le_bom.java":   expectedHash,
			"be_bom.java":   expectedHash,
			"le_nobom.java": expectedHash,
		}).Return("bundleHash", []string{"le_bom.java", "be_bom.java", "le_nobom.java"}, nil)

		var uploaded map[string]deepcode.BundleFile
		mockSnykCodeClient.EXPECT().ExtendBundle(gomock.Any(), "bundleHash", gomock.Any(), []string{}).
			DoAndReturn(func(_ context.Context, _ string, files map[string]deepcode.BundleFile, _ []string) (string, []string, error) {
				uploaded = files
				return "extendedHash", []string{}, nil
			})

		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).AnyTimes()
		mockInstrumentor.EXPECT().Finish(gomock.Any()).AnyTimes()
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)
		mockTracker := trackerMocks.NewMockTracker(ctrl)
		mockTracker.EXPECT().Begin(gomock.Any(), gomock.Any()).AnyTimes()
		mockTracker.EXPECT().End(gomock.Any()).AnyTimes()
		mockTrackerFactory := trackerMocks.NewMockTrackerFactory(ctrl)
		mockTrackerFactory.EXPECT().GenerateTracker().Return(mockTracker).AnyTimes()

		bm := bundle.NewBundleManager(mockSnykCodeClient, newLogger(t), mockInstrumentor, mockErrorReporter, mockTrackerFactory, analytics.New())
		created, err := bm.CreateEmpty(t.Context(), utf16Dir, sliceToChannel([]string{leBOMPath, beBOMPath, leNoBOMPath}), map[string]bool{})
		require.NoError(t, err)

		_, err = bm.Upload(t.Context(), "testRequestId", created, created.GetFiles())
		require.NoError(t, err)

		require.Len(t, uploaded, 3)
		for _, name := range []string{"le_bom.java", "be_bom.java", "le_nobom.java"} {
			assert.Equal(t, expectedSource, uploaded[name].Content)
			assert.Equal(t, expectedHash, uploaded[name].Hash)
		}
	})
}

func encodeUTF16Test(s string, bigEndian bool, withBOM bool) []byte {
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
