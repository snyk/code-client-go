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
package deepcode_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	confMocks "github.com/snyk/code-client-go/config/mocks"
	httpmocks "github.com/snyk/code-client-go/http/mocks"
	"github.com/snyk/code-client-go/internal/deepcode"
	"github.com/snyk/code-client-go/internal/util"
	"github.com/snyk/code-client-go/observability/mocks"
)

const (
	path1   = "/AnnotatorTest.java"
	path2   = "/AnnotatorTest2.java"
	content = `public class AnnotatorTest {
  public static void delay(long millis) {
    try {
      Thread.sleep(millis);
    } catch (InterruptedException e) {
      e.printStackTrace();
    }
  }
}`
	content2 = `public class AnnotatorTest2 {
  public static void delay(long millis) {
    try {
      Thread.sleep(millis);
    } catch (InterruptedException e) {
      e.printStackTrace();
    }
  }
}`
)

func TestSnykCodeBackendService_GetFilters(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockSpan := mocks.NewMockSpan(ctrl)
	mockSpan.EXPECT().GetTraceId().AnyTimes()
	mockSpan.EXPECT().Context().AnyTimes()
	mockConfig := confMocks.NewMockConfig(ctrl)
	mockConfig.EXPECT().Organization().AnyTimes().Return("")
	mockConfig.EXPECT().IsFedramp().AnyTimes().Return(false)
	mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("http://localhost")

	mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
	mockHTTPClient.EXPECT().Do(
		mock.MatchedBy(func(i interface{}) bool {
			req := i.(*http.Request)
			return req.URL.String() == "http://localhost/filters" &&
				req.Method == http.MethodGet &&
				req.Header.Get("Cache-Control") == "private, max-age=0, no-cache" &&
				req.Header.Get("Content-Type") == "application/json"
		}),
	).Return(&http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader([]byte(`{"configFiles": ["test"], "extensions": ["test"]}`))),
	}, nil).Times(1)

	mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
	mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).Times(1)
	mockInstrumentor.EXPECT().Finish(gomock.Any()).Times(1)
	mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

	s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)
	filters, err := s.GetFilters(t.Context())
	assert.Nil(t, err)
	assert.Equal(t, 1, len(filters.ConfigFiles))
	assert.Equal(t, 1, len(filters.ConfigFiles))
}

func TestFiltersResponse_ConfigFileGlobs(t *testing.T) {
	t.Run("reads configFileGlobs when the server sends it", func(t *testing.T) {
		var filters deepcode.FiltersResponse
		err := json.Unmarshal([]byte(`{"configFiles": ["tsconfig.json"], "extensions": [".ts"], "configFileGlobs": ["tsconfig*.json"]}`), &filters)
		require.NoError(t, err)
		assert.Equal(t, []string{"tsconfig*.json"}, filters.ConfigFileGlobs)
	})

	t.Run("leaves configFileGlobs empty for older servers", func(t *testing.T) {
		var filters deepcode.FiltersResponse
		err := json.Unmarshal([]byte(`{"configFiles": ["tsconfig.json"], "extensions": [".ts"]}`), &filters)
		require.NoError(t, err)
		assert.Empty(t, filters.ConfigFileGlobs)
	})
}

func TestSnykCodeBackendService_GetFilters_Failure(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockSpan := mocks.NewMockSpan(ctrl)
	mockSpan.EXPECT().GetTraceId().AnyTimes()
	mockSpan.EXPECT().Context().AnyTimes()
	mockConfig := confMocks.NewMockConfig(ctrl)
	mockConfig.EXPECT().Organization().AnyTimes().Return("")
	mockConfig.EXPECT().IsFedramp().AnyTimes().Return(false)
	mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("http://localhost")

	mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
	mockHTTPClient.EXPECT().Do(
		mock.MatchedBy(func(i interface{}) bool {
			req := i.(*http.Request)
			return req.URL.String() == "http://localhost/filters" &&
				req.Method == http.MethodGet &&
				req.Header.Get("Cache-Control") == "private, max-age=0, no-cache" &&
				req.Header.Get("Content-Type") == "application/json"
		}),
	).Return(&http.Response{
		StatusCode: http.StatusBadRequest,
	}, nil).Times(1)

	mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
	mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).Times(1)
	mockInstrumentor.EXPECT().Finish(gomock.Any()).Times(1)
	mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

	s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)
	_, err := s.GetFilters(t.Context())
	assert.Error(t, err)
}

func TestSnykCodeBackendService_CreateBundle(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockSpan := mocks.NewMockSpan(ctrl)
	mockSpan.EXPECT().GetTraceId().AnyTimes()
	mockSpan.EXPECT().Context().AnyTimes()
	mockConfig := confMocks.NewMockConfig(ctrl)
	mockConfig.EXPECT().Organization().AnyTimes().Return("")
	mockConfig.EXPECT().IsFedramp().AnyTimes().Return(false)
	mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("http://localhost")
	mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
	mockHTTPClient.EXPECT().Do(
		mock.MatchedBy(func(i interface{}) bool {
			req := i.(*http.Request)
			return req.URL.String() == "http://localhost/bundle" &&
				req.Method == http.MethodPost &&
				req.Header.Get("Cache-Control") == "private, max-age=0, no-cache" &&
				req.Header.Get("Content-Encoding") == "gzip" &&
				req.Header.Get("Content-Type") == "application/octet-stream"
		}),
	).Return(&http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader([]byte(`{"bundleHash":   "bundleHash", "missingFiles": ["test"]}`))),
	}, nil).Times(1)

	mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
	mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).Times(1)
	mockInstrumentor.EXPECT().Finish(gomock.Any()).Times(1)
	mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

	s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

	files := map[string]string{}
	randomAddition := fmt.Sprintf("\n public void random() { System.out.println(\"%d\") }", time.Now().UnixMicro())
	files[path1], _ = util.Hash([]byte(content + randomAddition))
	bundleHash, missingFiles, err := s.CreateBundle(t.Context(), files)
	assert.Nil(t, err)
	assert.NotNil(t, bundleHash)
	assert.Equal(t, "bundleHash", bundleHash)
	assert.Equal(t, 1, len(missingFiles))
}

func TestSnykCodeBackendService_CreateBundle_Failure(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockSpan := mocks.NewMockSpan(ctrl)
	mockSpan.EXPECT().GetTraceId().AnyTimes()
	mockSpan.EXPECT().Context().AnyTimes()
	mockConfig := confMocks.NewMockConfig(ctrl)
	mockConfig.EXPECT().Organization().AnyTimes().Return("")
	mockConfig.EXPECT().IsFedramp().AnyTimes().Return(false)
	mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("http://localhost")
	mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
	mockHTTPClient.EXPECT().Do(
		mock.MatchedBy(func(i interface{}) bool {
			req := i.(*http.Request)
			return req.URL.String() == "http://localhost/bundle" &&
				req.Method == http.MethodPost &&
				req.Header.Get("Cache-Control") == "private, max-age=0, no-cache" &&
				req.Header.Get("Content-Encoding") == "gzip" &&
				req.Header.Get("Content-Type") == "application/octet-stream"
		}),
	).Return(&http.Response{
		StatusCode: http.StatusBadRequest,
	}, nil).Times(1)

	mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
	mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).Times(1)
	mockInstrumentor.EXPECT().Finish(gomock.Any()).Times(1)
	mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

	s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

	files := map[string]string{}
	randomAddition := fmt.Sprintf("\n public void random() { System.out.println(\"%d\") }", time.Now().UnixMicro())
	files[path1], _ = util.Hash([]byte(content + randomAddition))
	_, _, err := s.CreateBundle(t.Context(), files)
	assert.Error(t, err)
}

func TestSnykCodeBackendService_ExtendBundle(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockSpan := mocks.NewMockSpan(ctrl)
	mockSpan.EXPECT().GetTraceId().AnyTimes()
	mockSpan.EXPECT().Context().AnyTimes()
	mockConfig := confMocks.NewMockConfig(ctrl)
	mockConfig.EXPECT().Organization().AnyTimes().Return("")
	mockConfig.EXPECT().IsFedramp().AnyTimes().Return(false)
	mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("http://localhost")
	mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
	mockHTTPClient.EXPECT().Do(
		mock.MatchedBy(func(i interface{}) bool {
			req := i.(*http.Request)
			return req.URL.String() == "http://localhost/bundle" &&
				req.Method == http.MethodPost &&
				req.Header.Get("Cache-Control") == "private, max-age=0, no-cache" &&
				req.Header.Get("Content-Encoding") == "gzip" &&
				req.Header.Get("Content-Type") == "application/octet-stream"
		}),
	).Return(&http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader([]byte(`{"bundleHash":   "bundleHash", "missingFiles": []}`))),
	}, nil).Times(1)
	mockHTTPClient.EXPECT().Do(
		mock.MatchedBy(func(i interface{}) bool {
			req := i.(*http.Request)
			return req.URL.String() == "http://localhost/bundle/bundleHash" &&
				req.Method == http.MethodPut &&
				req.Header.Get("Cache-Control") == "private, max-age=0, no-cache" &&
				req.Header.Get("Content-Encoding") == "gzip" &&
				req.Header.Get("Content-Type") == "application/octet-stream"
		}),
	).Return(&http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader([]byte(`{"bundleHash":   "bundleHash", "missingFiles": []}`))),
	}, nil).Times(1)
	mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
	mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).Times(2)
	mockInstrumentor.EXPECT().Finish(gomock.Any()).Times(2)
	mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

	s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)
	var removedFiles []string
	files := map[string]string{}
	files[path1], _ = util.Hash([]byte(content))
	bundleHash, _, _ := s.CreateBundle(t.Context(), files)
	filesExtend := createTestExtendMap()

	bundleHash, missingFiles, err := s.ExtendBundle(t.Context(), bundleHash, filesExtend, removedFiles)
	assert.Nil(t, err)
	assert.Equal(t, 0, len(missingFiles))
	assert.NotEmpty(t, bundleHash)
}

func TestSnykCodeBackendService_ExtendBundle_Failure(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockSpan := mocks.NewMockSpan(ctrl)
	mockSpan.EXPECT().GetTraceId().AnyTimes()
	mockSpan.EXPECT().Context().AnyTimes()
	mockConfig := confMocks.NewMockConfig(ctrl)
	mockConfig.EXPECT().Organization().AnyTimes().Return("")
	mockConfig.EXPECT().IsFedramp().AnyTimes().Return(false)
	mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("http://localhost")
	mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
	mockHTTPClient.EXPECT().Do(
		mock.MatchedBy(func(i interface{}) bool {
			req := i.(*http.Request)
			return req.URL.String() == "http://localhost/bundle" &&
				req.Method == http.MethodPost &&
				req.Header.Get("Cache-Control") == "private, max-age=0, no-cache" &&
				req.Header.Get("Content-Encoding") == "gzip" &&
				req.Header.Get("Content-Type") == "application/octet-stream"
		}),
	).Return(&http.Response{
		StatusCode: http.StatusCreated,
		Body:       io.NopCloser(bytes.NewReader([]byte(`{"bundleHash":   "bundleHash", "missingFiles": ["test"]}`))),
	}, nil).Times(1)
	mockHTTPClient.EXPECT().Do(
		mock.MatchedBy(func(i interface{}) bool {
			req := i.(*http.Request)
			return req.URL.String() == "http://localhost/bundle/bundleHash" &&
				req.Method == http.MethodPut &&
				req.Header.Get("Cache-Control") == "private, max-age=0, no-cache" &&
				req.Header.Get("Content-Encoding") == "gzip" &&
				req.Header.Get("Content-Type") == "application/octet-stream"
		}),
	).Return(&http.Response{
		StatusCode: http.StatusBadRequest,
	}, nil).Times(1)
	mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
	mockInstrumentor.EXPECT().StartSpan(gomock.Any(), gomock.Any()).Return(mockSpan).Times(2)
	mockInstrumentor.EXPECT().Finish(gomock.Any()).Times(2)
	mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

	s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)
	var removedFiles []string
	files := map[string]string{}
	files[path1], _ = util.Hash([]byte(content))
	bundleHash, _, _ := s.CreateBundle(t.Context(), files)
	filesExtend := createTestExtendMap()

	_, _, err := s.ExtendBundle(t.Context(), bundleHash, filesExtend, removedFiles)
	assert.Error(t, err)
}

func Test_Host(t *testing.T) {
	t.Run("FedRamp URL", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://api.snykgov.io")
		mockConfig.EXPECT().Organization().AnyTimes().Return("00000000-0000-0000-0000-000000000023")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		actual, err := s.Host()
		assert.Nil(t, err)
		assert.Equal(t, "https://api.snykgov.io/hidden/orgs/00000000-0000-0000-0000-000000000023/code", actual)
		assert.NotContains(t, actual, "api.api.")
	})

	t.Run("FedRAMP supports bare snykgov.io by prepending api", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://snykgov.io")
		mockConfig.EXPECT().Organization().AnyTimes().Return("00000000-0000-0000-0000-000000000023")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		actual, err := s.Host()
		assert.Nil(t, err)
		assert.Equal(t, "https://api.snykgov.io/hidden/orgs/00000000-0000-0000-0000-000000000023/code", actual)
	})

	t.Run("FedRAMP supports non-deeproxy/non-api regional hosts by prepending api", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://eu.snykgov.io")
		mockConfig.EXPECT().Organization().AnyTimes().Return("00000000-0000-0000-0000-000000000023")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		actual, err := s.Host()
		assert.Nil(t, err)
		assert.Equal(t, "https://api.eu.snykgov.io/hidden/orgs/00000000-0000-0000-0000-000000000023/code", actual)
	})

	t.Run("FedRAMP returns error when configured URL is invalid", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("http://[::1")
		mockConfig.EXPECT().Organization().AnyTimes().Return("00000000-0000-0000-0000-000000000023")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		_, err := s.Host()
		assert.Error(t, err)
	})

	t.Run("FedRAMP ignores any existing path/query/fragment in configured URL", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://deeproxy.snykgov.io:8443/some/path?x=1#frag")
		mockConfig.EXPECT().Organization().AnyTimes().Return("00000000-0000-0000-0000-000000000023")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		actual, err := s.Host()
		assert.Nil(t, err)
		assert.Equal(t, "https://api.snykgov.io:8443/hidden/orgs/00000000-0000-0000-0000-000000000023/code", actual)
		assert.NotContains(t, actual, "?")
		assert.NotContains(t, actual, "#")
		assert.NotContains(t, actual, "/some/path")
	})

	t.Run("Does not change the URL if it's not FedRAMP", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://api.snyk.io")
		mockConfig.EXPECT().Organization().AnyTimes().Return("")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(false)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		actual, err := s.Host()
		assert.Nil(t, err)
		assert.Equal(t, "https://api.snyk.io", actual)
	})

	t.Run("FedRAMP replaces deeproxy prefix with api for snykgov.io", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://deeproxy.snykgov.io")
		mockConfig.EXPECT().Organization().AnyTimes().Return("00000000-0000-0000-0000-000000000023")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		actual, err := s.Host()
		assert.Nil(t, err)
		assert.Equal(t, "https://api.snykgov.io/hidden/orgs/00000000-0000-0000-0000-000000000023/code", actual)
		assert.NotContains(t, actual, "deeproxy")
	})

	t.Run("replaces deeproxy prefix with api for snyk.io", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://deeproxy.snyk.io")
		mockConfig.EXPECT().Organization().AnyTimes().Return("00000000-0000-0000-0000-000000000023")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		actual, err := s.Host()
		assert.Nil(t, err)
		assert.Equal(t, "https://api.snyk.io/hidden/orgs/00000000-0000-0000-0000-000000000023/code", actual)
		assert.NotContains(t, actual, "deeproxy")
	})

	t.Run("replaces deeproxy prefix with api for eu.snyk.io", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://deeproxy.eu.snyk.io")
		mockConfig.EXPECT().Organization().AnyTimes().Return("00000000-0000-0000-0000-000000000023")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		actual, err := s.Host()
		assert.Nil(t, err)
		assert.Equal(t, "https://api.eu.snyk.io/hidden/orgs/00000000-0000-0000-0000-000000000023/code", actual)
		assert.NotContains(t, actual, "deeproxy")
	})

	t.Run("FedRAMP returns error when organization is empty", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockConfig := confMocks.NewMockConfig(ctrl)
		mockConfig.EXPECT().SnykCodeApi().AnyTimes().Return("https://api.snykgov.io")
		mockConfig.EXPECT().Organization().AnyTimes().Return("")
		mockConfig.EXPECT().IsFedramp().Times(1).Return(true)
		mockHTTPClient := httpmocks.NewMockHTTPClient(ctrl)
		mockInstrumentor := mocks.NewMockInstrumentor(ctrl)
		mockErrorReporter := mocks.NewMockErrorReporter(ctrl)

		s := deepcode.NewDeepcodeClient(mockConfig, mockHTTPClient, newLogger(t), mockInstrumentor, mockErrorReporter)

		_, err := s.Host()
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "Organization is required")
	})
}

func createTestExtendMap() map[string]deepcode.BundleFile {
	filesExtend := map[string]deepcode.BundleFile{}

	hash, _ := util.Hash([]byte(content))
	hash2, _ := util.Hash([]byte(content2))
	filesExtend[path1] = deepcode.BundleFile{
		Hash:    hash,
		Content: content,
	}
	filesExtend[path2] = deepcode.BundleFile{
		Hash:    hash2,
		Content: content2,
	}
	return filesExtend
}

func newLogger(t *testing.T) *zerolog.Logger {
	t.Helper()
	logger := zerolog.New(zerolog.NewTestWriter(t))
	return &logger
}
