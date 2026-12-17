package code_workflow

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	codeclient "github.com/snyk/code-client-go"
	"github.com/snyk/code-client-go/bundle"
	"github.com/snyk/code-client-go/pkg/code/sast_contract"
	"github.com/snyk/code-client-go/sarif"
	"github.com/snyk/code-client-go/scan"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/local_workflows/json_schemas"
	gafmocks "github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

// testInvocationContext builds the InvocationContext the analyze function pulls its dependencies
// out of. GetFileFilter mirrors the framework implementation, so file filtering is exercised for
// real rather than stubbed.
func testInvocationContext(
	t *testing.T,
	config configuration.Configuration,
	logger *zerolog.Logger,
	httpClientFunc func() *http.Client,
	userInterface ui.UserInterface,
	analyticsClient analytics.Analytics,
) workflow.InvocationContext {
	t.Helper()
	ctrl := gomock.NewController(t)

	networkAccess := gafmocks.NewMockNetworkAccess(ctrl)
	networkAccess.EXPECT().GetHttpClient().DoAndReturn(func() *http.Client {
		if httpClientFunc == nil {
			return nil
		}
		return httpClientFunc()
	}).AnyTimes()

	ictx := gafmocks.NewMockInvocationContext(ctrl)
	ictx.EXPECT().Context().Return(context.Background()).AnyTimes()
	ictx.EXPECT().GetConfiguration().Return(config).AnyTimes()
	ictx.EXPECT().GetEnhancedLogger().Return(logger).AnyTimes()
	ictx.EXPECT().GetNetworkAccess().Return(networkAccess).AnyTimes()
	ictx.EXPECT().GetUserInterface().Return(userInterface).AnyTimes()
	ictx.EXPECT().GetAnalytics().Return(analyticsClient).AnyTimes()
	ictx.EXPECT().GetFileFilter(gomock.Any(), gomock.Any()).DoAndReturn(
		func(path string, options ...utils.FileFilterOption) *utils.FileFilter {
			return utils.NewFileFilter(path, logger, append([]utils.FileFilterOption{utils.WithConfig(config)}, options...)...)
		}).AnyTimes()

	return ictx
}

func Test_defaultAnalyzeFunction_reportNotSupportedWithSCLE(t *testing.T) {
	logger := zerolog.Nop()

	t.Run("errors when --report is requested for an SCLE org", func(t *testing.T) {
		config := configuration.NewWithOpts()
		config.Set(ConfigurationReportFlag, true)
		config.Set(ConfigurationProjectName, "my-project") // makes report mode localCode
		config.Set(ConfigurationSlceEnabled, true)

		ictx := testInvocationContext(t, config, &logger, nil, nil, analytics.New())

		_, _, _, err := defaultAnalyzeFunction(ictx, t.TempDir())

		assert.Error(t, err)
		assert.Contains(t, err.Error(), "Snyk Code Local Engine")
	})
}

// recordedExtensions returns the analytics extension values the analysis recorded. Integers
// come back as float64 because the collector round-trips the extension map through JSON.
func recordedExtensions(t *testing.T, a analytics.Analytics) map[string]interface{} {
	t.Helper()

	body, err := analytics.GetV2InstrumentationObject(a.GetInstrumentation())
	require.NoError(t, err)

	if body.Data.Attributes.Interaction.Extension == nil {
		return map[string]interface{}{}
	}
	return *body.Data.Attributes.Interaction.Extension
}

func Test_defaultAnalyzeFunction_usesLocalEngineLegacyEndpoints(t *testing.T) {
	logger := zerolog.Nop()
	const bundleHash = "legacy-bundle-hash"

	var (
		mu       sync.Mutex
		requests []string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()

		assert.Equal(t, "4a72d1db-b465-4764-99e1-ecedad03b06a", r.Header.Get("snyk-org-name"))

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/filters":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"configFiles":[],"extensions":[".js"]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/bundle":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"bundleHash":"` + bundleHash + `","missingFiles":["app.js"]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/bundle/"+bundleHash:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"bundleHash":"` + bundleHash + `","missingFiles":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/analysis":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"type":"sarif",
				"progress":1.0,
				"status":"COMPLETE",
				"timing":{"fetchingCode":1,"queue":1,"analysis":1},
				"coverage":[],
				"sarif":{"version":"2.1.0","runs":[]}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	path := t.TempDir()
	writeFile(t, filepath.Join(path, "app.js"))

	config := configuration.NewWithOpts()
	config.Set(configuration.API_URL, "https://api.snyk.io")
	config.Set(configuration.ORGANIZATION, "4a72d1db-b465-4764-99e1-ecedad03b06a")
	config.Set(configuration.MAX_THREADS, 1)
	config.Set(configuration.FLAG_REMOTE_REPO_URL, "https://github.com/snyk/nodejs-goof")
	config.Set(ConfigurationSlceEnabled, true)
	config.Set(ConfigurationSastSettings, &sast_contract.SastResponse{
		SastEnabled: true,
		LocalCodeEngine: sast_contract.LocalCodeEngine{
			Enabled: true,
			Url:     server.URL,
		},
	})

	analyticsClient := analytics.New()

	ictx := testInvocationContext(t, config, &logger, func() *http.Client { return server.Client() }, ui.DefaultUi(), analyticsClient)

	result, actualBundleHash, resultMetaData, err := defaultAnalyzeFunction(ictx, path)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "COMPLETE", result.Status)
	assert.Equal(t, bundleHash, actualBundleHash)
	assert.Nil(t, resultMetaData)

	// SCLE returns before the file upload backend is chosen, so nothing is recorded.
	assert.NotContains(t, recordedExtensions(t, analyticsClient), AnalyticsFileUploadBackend)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{
		"GET /filters",
		"POST /bundle",
		"PUT /bundle/" + bundleHash,
		"POST /analysis",
	}, requests)
}

func Test_defaultAnalyzeFunction_usesFileUploadApi(t *testing.T) {
	logs := &bytes.Buffer{}
	logger := zerolog.New(logs)
	revID := uuid.NewString()

	var (
		mu                                                 sync.Mutex
		filtersHit, createHit, uploadHit, sealHit, testHit bool
		uploadRequestIds                                   []string
		testRequestId                                      string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/filters":
			filtersHit = true
			_, _ = w.Write([]byte(`{"configFiles":[],"extensions":[".js"]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/files"):
			uploadHit = true
			uploadRequestIds = append(uploadRequestIds, r.Header.Get("snyk-request-id"))
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/upload_revisions"):
			createHit = true
			uploadRequestIds = append(uploadRequestIds, r.Header.Get("snyk-request-id"))
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"data":{"id":%q,"type":"upload_revision","attributes":{"revision_type":"snapshot","sealed":false}}}`, revID)
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/upload_revisions/"):
			sealHit = true
			uploadRequestIds = append(uploadRequestIds, r.Header.Get("snyk-request-id"))
			_, _ = fmt.Fprintf(w, `{"data":{"id":%q,"type":"upload_revision","attributes":{"revision_type":"snapshot","sealed":true}}}`, revID)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tests"):
			// The test service is invoked against the uploaded revision; its happy
			// path is covered by the analysis package tests, so it is stubbed here.
			testHit = true
			testRequestId = r.Header.Get("snyk-request-id")
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	path := t.TempDir()
	writeFile(t, filepath.Join(path, "app.js"))

	config := configuration.NewWithOpts()
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.ORGANIZATION, uuid.NewString())
	config.Set(configuration.MAX_THREADS, 1)
	config.Set(configuration.FLAG_REMOTE_REPO_URL, "https://github.com/snyk/nodejs-goof")
	config.Set(ConfigurationUploadToFileUploadApi, true)

	analyticsClient := analytics.New()

	ictx := testInvocationContext(t, config, &logger, func() *http.Client { return server.Client() }, ui.DefaultUi(), analyticsClient)

	result, _, _, err := defaultAnalyzeFunction(ictx, path)

	require.NoError(t, err)
	assert.Nil(t, result)

	extensions := recordedExtensions(t, analyticsClient)
	assert.Equal(t, codeclient.BackendFileUploadApi, extensions[AnalyticsFileUploadBackend])
	assert.Equal(t, true, extensions["upload_success"])
	assert.Contains(t, extensions, "upload_duration_ms")

	// The revision id is the only identifier tying a scan to the content that was uploaded for it.
	assert.Contains(t, logs.String(), "Snyk Code upload revision created")
	assert.Contains(t, logs.String(), revID)

	mu.Lock()
	defer mu.Unlock()
	assert.True(t, filtersHit)
	assert.True(t, createHit)
	assert.True(t, uploadHit)
	assert.True(t, sealHit)
	assert.True(t, testHit)

	// The scan's request id is generated inside defaultAnalyzeFunction, so assert the property
	// that was broken instead: every upload call correlates to the same scan.
	require.Len(t, uploadRequestIds, 3)
	assert.NotEmpty(t, uploadRequestIds[0])
	for _, requestId := range uploadRequestIds[1:] {
		assert.Equal(t, uploadRequestIds[0], requestId)
	}
	assert.Equal(t, uploadRequestIds[0], testRequestId)
}

func Test_defaultAnalyzeFunction_recordsFailedFileUploadApiUpload(t *testing.T) {
	logger := zerolog.Nop()

	var (
		mu                 sync.Mutex
		createHit, testHit bool
		createRequestId    string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/filters":
			_, _ = w.Write([]byte(`{"configFiles":[],"extensions":[".js"]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/upload_revisions"):
			// Creating the revision fails, so nothing is ever uploaded or sealed.
			// 403 rather than 500 because the http client retries 5xx (see retryErrorCodes).
			createHit = true
			createRequestId = r.Header.Get("snyk-request-id")
			w.WriteHeader(http.StatusForbidden)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tests"):
			testHit = true
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	path := t.TempDir()
	writeFile(t, filepath.Join(path, "app.js"))

	config := configuration.NewWithOpts()
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.ORGANIZATION, uuid.NewString())
	config.Set(configuration.MAX_THREADS, 1)
	config.Set(configuration.FLAG_REMOTE_REPO_URL, "https://github.com/snyk/nodejs-goof")
	config.Set(ConfigurationUploadToFileUploadApi, true)

	analyticsClient := analytics.New()

	ictx := testInvocationContext(t, config, &logger, func() *http.Client { return server.Client() }, ui.DefaultUi(), analyticsClient)

	result, _, _, err := defaultAnalyzeFunction(ictx, path)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "error uploading files")
	assert.Nil(t, result)

	extensions := recordedExtensions(t, analyticsClient)
	assert.Equal(t, codeclient.BackendFileUploadApi, extensions[AnalyticsFileUploadBackend])
	assert.Equal(t, false, extensions["upload_success"])
	assert.Contains(t, extensions, "upload_duration_ms")

	mu.Lock()
	defer mu.Unlock()
	assert.True(t, createHit)
	assert.NotEmpty(t, createRequestId)
	assert.False(t, testHit, "the analysis must not run when the upload failed")
}

type fakeLegacyCodeScanner struct {
	called        bool
	shardKey      string
	statusMessage string
	response      *sarif.SarifResponse
	bundleHash    string
}

type fakeTarget struct {
	path string
}

func (f fakeTarget) GetPath() string {
	return f.path
}

func (f *fakeLegacyCodeScanner) Upload(context.Context, string, scan.Target, <-chan string, map[string]bool) (bundle.Bundle, error) {
	panic("Upload should not be called by analyzeWithLegacyEngine")
}

func (f *fakeLegacyCodeScanner) UploadAndAnalyze(context.Context, string, scan.Target, <-chan string, map[string]bool) (*sarif.SarifResponse, string, error) {
	panic("UploadAndAnalyze should not be called by analyzeWithLegacyEngine")
}

func (f *fakeLegacyCodeScanner) UploadAndAnalyzeLegacy(
	_ context.Context,
	_ string,
	_ scan.Target,
	shardKey string,
	_ <-chan string,
	_ map[string]bool,
	statusChannel chan<- scan.LegacyScanStatus,
) (*sarif.SarifResponse, string, error) {
	f.called = true
	f.shardKey = shardKey
	statusChannel <- scan.LegacyScanStatus{Message: f.statusMessage}
	close(statusChannel)
	return f.response, f.bundleHash, nil
}

func Test_analyzeWithLegacyEngine(t *testing.T) {
	logger := zerolog.Nop()
	response := &sarif.SarifResponse{Status: "COMPLETE"}
	scanner := &fakeLegacyCodeScanner{
		response:      response,
		bundleHash:    "legacy-bundle-hash",
		statusMessage: "analysis complete",
	}

	files := make(chan string)
	close(files)

	actualResponse, actualBundleHash, actualMetaData, err := analyzeWithLegacyEngine(
		context.Background(),
		scanner,
		"request-id",
		fakeTarget{path: t.TempDir()},
		files,
		map[string]bool{},
		&logger,
	)

	assert.NoError(t, err)
	assert.True(t, scanner.called)
	assert.Empty(t, scanner.shardKey)
	assert.Same(t, response, actualResponse)
	assert.Equal(t, "legacy-bundle-hash", actualBundleHash)
	assert.Nil(t, actualMetaData)
}

func writeFile(t *testing.T, filename string) {
	t.Helper()
	err := os.WriteFile(filename, []byte("hello"), 0644)
	assert.NoError(t, err)
}

func Test_determineAnalyzeInput(t *testing.T) {
	logger := zerolog.Nop()
	config := configuration.NewWithOpts()
	config.Set(configuration.FLAG_REMOTE_REPO_URL, "hello")
	config.Set(configuration.MAX_THREADS, 1)

	path := t.TempDir()
	filenames := []string{
		filepath.Join(path, "hello.txt"),
		filepath.Join(path, "world.txt"),
	}
	writeFile(t, filenames[0])
	writeFile(t, filenames[1])

	t.Run("given a folder", func(t *testing.T) {
		count := 0

		ictx := testInvocationContext(t, config, &logger, nil, nil, analytics.New())

		target, files, err := determineAnalyzeInput(ictx, path)
		assert.NoError(t, err)
		assert.NotNil(t, target)
		assert.NotNil(t, files)
		assert.Equal(t, path, target.GetPath())

		for file := range files {
			t.Log(file)
			count++
		}

		assert.Equal(t, 2, count)
	})

	t.Run("given a file", func(t *testing.T) {
		count := 0

		ictx := testInvocationContext(t, config, &logger, nil, nil, analytics.New())

		target, files, err := determineAnalyzeInput(ictx, filenames[1])
		assert.NoError(t, err)
		assert.NotNil(t, target)
		assert.NotNil(t, files)
		assert.Equal(t, path, target.GetPath())

		for file := range files {
			t.Log(file)
			count++
		}

		assert.Equal(t, 1, count)
	})
}

func Test_TrackUsage(t *testing.T) {
	trackUsageCalled := false
	org := "something"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.String(), "/v1/track-sast-usage/cli?org="+org) {
			trackUsageCalled = true
		}

		assert.Equal(t, http.MethodPost, r.Method)
		w.WriteHeader(http.StatusOK)
	}))

	config := configuration.NewWithOpts()
	config.Set(configuration.ORGANIZATION, org)
	config.Set(configuration.API_URL, server.URL)
	networkAccess := networking.NewNetworkAccess(config)

	// call method under test
	trackUsage(networkAccess, config)

	assert.True(t, trackUsageCalled)
}

// Test_determineAnalyzeInput_usesInvocationContextFileFilter pins that filtering is obtained from
// the invocation context. Constructing a FileFilter directly would still compile and still filter,
// but would silently drop every configuration-gated behavior (the ignore-rule metacharacter fix,
// tracked-file handling), so nothing else in the suite would fail.
func Test_determineAnalyzeInput_usesInvocationContextFileFilter(t *testing.T) {
	logger := zerolog.Nop()
	config := configuration.NewWithOpts()
	config.Set(configuration.MAX_THREADS, 1)

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.js"))

	ctrl := gomock.NewController(t)
	ictx := gafmocks.NewMockInvocationContext(ctrl)
	ictx.EXPECT().Context().Return(context.Background()).AnyTimes()
	ictx.EXPECT().GetConfiguration().Return(config).AnyTimes()
	ictx.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()

	// exactly once, rooted at the scanned directory
	ictx.EXPECT().GetFileFilter(dir, gomock.Any()).Times(1).DoAndReturn(
		func(path string, options ...utils.FileFilterOption) *utils.FileFilter {
			return utils.NewFileFilter(path, &logger, options...)
		})

	_, files, err := determineAnalyzeInput(ictx, dir)
	require.NoError(t, err)

	var found []string
	for f := range files {
		found = append(found, filepath.Base(f))
	}
	assert.Equal(t, []string{"app.js"}, found)
}

// Test_defaultAnalyzeFunction_readsDependenciesFromInvocationContext pins that the analysis pulls
// each dependency from the invocation context. EntryPointNative used to extract these and pass them
// in, so this assertion lives here now that the analysis does it itself.
func Test_defaultAnalyzeFunction_readsDependenciesFromInvocationContext(t *testing.T) {
	logger := zerolog.Nop()
	config := configuration.NewWithOpts()
	config.Set(ConfigurationReportFlag, true)
	config.Set(ConfigurationProjectName, "my-project")
	config.Set(ConfigurationSlceEnabled, true) // errors out after the dependencies are read

	ctrl := gomock.NewController(t)
	networkAccess := gafmocks.NewMockNetworkAccess(ctrl)
	networkAccess.EXPECT().GetHttpClient().Return(nil).AnyTimes()

	ictx := gafmocks.NewMockInvocationContext(ctrl)
	ictx.EXPECT().Context().Return(context.Background()).Times(1)
	ictx.EXPECT().GetNetworkAccess().Return(networkAccess).Times(1)
	ictx.EXPECT().GetUserInterface().Return(ui.DefaultUi()).Times(1)
	ictx.EXPECT().GetAnalytics().Return(analytics.New()).Times(1)
	ictx.EXPECT().GetConfiguration().Return(config).AnyTimes()
	ictx.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()

	result, bundleHash, _, err := defaultAnalyzeFunction(ictx, t.TempDir())
	require.Error(t, err)
	assert.Nil(t, result)
	assert.Empty(t, bundleHash)
}

func newTestUFMResult(t *testing.T) testapi.TestResult {
	t.Helper()

	sarifDoc := &sarif.SarifDocument{Runs: []sarif.Run{}}
	result, err := ufm.TransformToUFMFromSarif(sarifDoc, nil)
	require.NoError(t, err)
	return result
}

func Test_translateMetadataToTestResult(t *testing.T) {
	result := newTestUFMResult(t)

	config := configuration.NewWithOpts()
	config.Set(configuration.WEB_APP_URL, "https://app.snyk.io")

	meta := &scan.ResultMetaData{
		WebUiUrl:   "/org/test-org/project/abc-123",
		ProjectId:  "abc-123",
		SnapshotId: "snap-456",
	}

	translateMetadataToTestResult(meta, result, config)

	assert.Equal(t, "https://app.snyk.io/org/test-org/project/abc-123", result.GetMetadataValue(metadataKeyReportURL))
	assert.Equal(t, "abc-123", result.GetMetadataValue(metadataKeyProjectID))
	assert.Equal(t, "snap-456", result.GetMetadataValue(metadataKeySnapshotID))
}

func Test_translateMetadataToTestResult_NilMetadata(t *testing.T) {
	result := newTestUFMResult(t)

	config := configuration.NewWithOpts()

	translateMetadataToTestResult(nil, result, config)

	assert.Nil(t, result.GetMetadataValue(metadataKeyReportURL))
	assert.Nil(t, result.GetMetadataValue(metadataKeyProjectID))
	assert.Nil(t, result.GetMetadataValue(metadataKeySnapshotID))
}

func Test_translateMetadataToTestResult_EmptyFields(t *testing.T) {
	result := newTestUFMResult(t)

	config := configuration.NewWithOpts()
	config.Set(configuration.WEB_APP_URL, "https://app.snyk.io")

	meta := &scan.ResultMetaData{
		WebUiUrl: "/org/my-org/project/xyz",
	}

	translateMetadataToTestResult(meta, result, config)

	assert.Equal(t, "https://app.snyk.io/org/my-org/project/xyz", result.GetMetadataValue(metadataKeyReportURL))
	assert.Nil(t, result.GetMetadataValue(metadataKeyProjectID))
	assert.Nil(t, result.GetMetadataValue(metadataKeySnapshotID))
}

func Test_translateMetadataToTestResult_PreservesExistingMetadata(t *testing.T) {
	result := newTestUFMResult(t)
	result.SetMetadata("existing", "value")

	config := configuration.NewWithOpts()
	config.Set(configuration.WEB_APP_URL, "https://app.snyk.io")

	meta := &scan.ResultMetaData{
		WebUiUrl:  "/org/test/project/123",
		ProjectId: "proj-id",
	}

	translateMetadataToTestResult(meta, result, config)

	assert.Equal(t, "value", result.GetMetadataValue("existing"))
	assert.Equal(t, "https://app.snyk.io/org/test/project/123", result.GetMetadataValue(metadataKeyReportURL))
	assert.Equal(t, "proj-id", result.GetMetadataValue(metadataKeyProjectID))
}

func Test_filterSummaryBySeverity(t *testing.T) {
	newSummary := func() *json_schemas.TestSummary {
		return &json_schemas.TestSummary{Results: []json_schemas.TestSummaryResult{
			{Severity: "low", Total: 1, Open: 1},
			{Severity: "medium", Total: 2, Open: 2},
			{Severity: "high", Total: 3, Open: 3},
		}}
	}
	severities := func(s *json_schemas.TestSummary) []string {
		var out []string
		for _, r := range s.Results {
			out = append(out, r.Severity)
		}
		return out
	}

	tests := []struct {
		threshold string
		expected  []string
	}{
		{threshold: "", expected: []string{"low", "medium", "high"}},
		{threshold: "low", expected: []string{"low", "medium", "high"}},
		{threshold: "medium", expected: []string{"medium", "high"}},
		{threshold: "high", expected: []string{"high"}},
		{threshold: "critical", expected: nil},
		{threshold: "unknown", expected: []string{"low", "medium", "high"}},
	}
	for _, tc := range tests {
		t.Run(tc.threshold, func(t *testing.T) {
			summary := newSummary()
			filterSummaryBySeverity(summary, tc.threshold)
			assert.Equal(t, tc.expected, severities(summary))
		})
	}

	t.Run("nil summary", func(t *testing.T) {
		assert.NotPanics(t, func() { filterSummaryBySeverity(nil, "high") })
	})
}

func Test_getFilesForPath_dotSnykFileExcludes(t *testing.T) {
	enabled, disabled := true, false
	tests := []struct {
		name               string
		settings           any
		setSettings        bool
		expectFileExcludes bool
	}{
		{name: "settings absent", setSettings: false, expectFileExcludes: true},
		{name: "settings nil pointer", settings: (*sast_contract.SastResponse)(nil), setSettings: true, expectFileExcludes: true},
		{name: "settings wrong type", settings: "unexpected", setSettings: true, expectFileExcludes: true},
		{name: "field nil", settings: &sast_contract.SastResponse{SastEnabled: true}, setSettings: true, expectFileExcludes: true},
		{name: "field true", settings: &sast_contract.SastResponse{SastEnabled: true, DotSnykFileExcludesEnabled: &enabled}, setSettings: true, expectFileExcludes: true},
		{name: "field false", settings: &sast_contract.SastResponse{SastEnabled: true, DotSnykFileExcludesEnabled: &disabled}, setSettings: true, expectFileExcludes: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := zerolog.Nop()
			config := configuration.NewWithOpts()
			config.Set(configuration.MAX_THREADS, 1)
			if tt.setSettings {
				config.Set(ConfigurationSastSettings, tt.settings)
			}

			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "app.js"))
			writeFile(t, filepath.Join(dir, "snyk_excluded.js"))
			writeFile(t, filepath.Join(dir, "git_ignored.js"))
			writeFile(t, filepath.Join(dir, "dc_ignored.js"))
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("git_ignored.js\n"), 0644))
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".dcignore"), []byte("dc_ignored.js\n"), 0644))
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".snyk"), []byte("exclude:\n  global:\n    - snyk_excluded.js\n"), 0644))

			ictx := testInvocationContext(t, config, &logger, nil, ui.DefaultUi(), analytics.New())

			files, err := getFilesForPath(ictx, dir)
			require.NoError(t, err)

			var found []string
			for f := range files {
				found = append(found, filepath.Base(f))
			}

			assert.Contains(t, found, "app.js")
			assert.Contains(t, found, ".snyk", ".snyk must stay in the upload set")
			assert.NotContains(t, found, "git_ignored.js")
			if tt.expectFileExcludes {
				assert.NotContains(t, found, "snyk_excluded.js")
				assert.NotContains(t, found, "dc_ignored.js")
			} else {
				assert.Contains(t, found, "snyk_excluded.js")
				assert.Contains(t, found, "dc_ignored.js")
			}
		})
	}
}

func Test_getFilesForPath_excludePaths(t *testing.T) {
	disabled := false
	tests := []struct {
		name     string
		excludes func(dir string) []string
		settings any
		expected []string
	}{
		{
			name:     "no excludes",
			excludes: func(string) []string { return nil },
			expected: []string{"app.js", "node_modules/pkg/index.js", "node_modules_extra/b.js", "vendor/lib.go"},
		},
		{
			name:     "absolute folder",
			excludes: func(dir string) []string { return []string{filepath.Join(dir, "node_modules")} },
			expected: []string{"app.js", "node_modules_extra/b.js", "vendor/lib.go"},
		},
		{
			name:     "relative folders",
			excludes: func(string) []string { return []string{"node_modules", "vendor/"} },
			expected: []string{"app.js", "node_modules_extra/b.js"},
		},
		{
			name:     "single file",
			excludes: func(string) []string { return []string{"app.js"} },
			expected: []string{"node_modules/pkg/index.js", "node_modules_extra/b.js", "vendor/lib.go"},
		},
		{
			name:     "applies when the org disables file excludes",
			excludes: func(string) []string { return []string{"node_modules"} },
			settings: &sast_contract.SastResponse{SastEnabled: true, DotSnykFileExcludesEnabled: &disabled},
			expected: []string{"app.js", "node_modules_extra/b.js", "vendor/lib.go"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := zerolog.Nop()
			dir := t.TempDir()
			for _, f := range []string{"app.js", "node_modules/pkg/index.js", "node_modules_extra/b.js", "vendor/lib.go"} {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0755))
				writeFile(t, filepath.Join(dir, f))
			}

			config := configuration.NewWithOpts()
			config.Set(configuration.MAX_THREADS, 1)
			config.Set(ConfigurationExcludePaths, tt.excludes(dir))
			if tt.settings != nil {
				config.Set(ConfigurationSastSettings, tt.settings)
			}
			ictx := testInvocationContext(t, config, &logger, nil, ui.DefaultUi(), analytics.New())

			files, err := getFilesForPath(ictx, dir)
			require.NoError(t, err)

			var found []string
			for f := range files {
				rel, relErr := filepath.Rel(dir, f)
				require.NoError(t, relErr)
				found = append(found, filepath.ToSlash(rel))
			}
			assert.ElementsMatch(t, tt.expected, found)
		})
	}
}

func Test_getFilesForPath_excludePaths_relativeInputAndBadEntries(t *testing.T) {
	logger := zerolog.Nop()
	dir := t.TempDir()
	for _, f := range []string{"app.js", "node_modules/pkg/index.js"} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0755))
		writeFile(t, filepath.Join(dir, f))
	}
	t.Chdir(dir)

	config := configuration.NewWithOpts()
	config.Set(configuration.MAX_THREADS, 1)
	config.Set(ConfigurationExcludePaths, []string{filepath.Join(dir, "node_modules"), "", ".", dir, "..", filepath.Dir(dir), string(filepath.Separator)})
	ictx := testInvocationContext(t, config, &logger, nil, ui.DefaultUi(), analytics.New())

	files, err := getFilesForPath(ictx, ".")
	require.NoError(t, err)

	var found []string
	for f := range files {
		found = append(found, filepath.ToSlash(f))
	}
	assert.ElementsMatch(t, []string{"app.js"}, found, "an absolute exclude matches a relative input directory, and entries naming the input or a folder above it are ignored")
}
