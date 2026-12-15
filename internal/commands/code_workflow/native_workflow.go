package code_workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	gUuid "github.com/google/uuid"
	"github.com/hashicorp/go-uuid"
	"github.com/rs/zerolog"
	codeclient "github.com/snyk/code-client-go"
	"github.com/snyk/code-client-go/bundle"
	codeclienthttp "github.com/snyk/code-client-go/http"
	"github.com/snyk/code-client-go/observability"
	"github.com/snyk/code-client-go/pkg/code/sast_contract"
	"github.com/snyk/code-client-go/sarif"
	"github.com/snyk/code-client-go/scan"
	"github.com/snyk/error-catalog-golang-public/code"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/instrumentation"
	"github.com/snyk/go-application-framework/pkg/local_workflows/content_type"
	errorutils "github.com/snyk/go-application-framework/pkg/local_workflows/error_utils"
	"github.com/snyk/go-application-framework/pkg/local_workflows/json_schemas"
	"github.com/snyk/go-application-framework/pkg/local_workflows/local_models"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/snyk/go-application-framework/pkg/utils"
	sarif2 "github.com/snyk/go-application-framework/pkg/utils/sarif"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

const (
	ConfigurationTestFLowName    = "internal_code_test_flow_name"
	ConfigurationReportFlag      = "report"
	ConfigurationProjectName     = "project-name"
	ConfigurationProjectTags     = "project-tags"
	ConfigurationTargetName      = "target-name"
	ConfigurationTargetReference = "target-reference"
	ConfigurationProjectId       = "project-id"
	ConfigurationCommitId        = "commit-id"
	ConfigurationSastSettings    = "internal_sast_settings"
	ConfigurationSlceEnabled     = "internal_snyk_scle_enabled"

	ConfigurationUploadToFileUploadApi = "internal_upload_to_fua"
	ConfigurationUseUFM                = "internal_code_use_ufm"
	// ConfigurationExcludePaths lists files or folders, absolute or relative to the input directory,
	// to leave out of the upload. It is set by callers, not read from the repository, so it applies
	// whatever the ignore files and the organization's exclusion setting say. The CLI also reads it
	// from INTERNAL_CODE_EXCLUDE_PATHS. Only the native implementation applies it, and an excluded
	// .snyk file still contributes its exclude rules.
	ConfigurationExcludePaths = "internal_code_exclude_paths"

	MetadataBundleHash = "Snyk-Bundle-Hash"

	AnalyticsFileUploadBackend = "file_upload_backend"

	metadataKeyReportURL  = "report-url"
	metadataKeyProjectID  = "projectid"
	metadataKeySnapshotID = "snapshotid"
)

type reportType string

const (
	localCode  reportType = "local_code"
	remoteCode reportType = "remote_code"
	noReport   reportType = "no_report"
)

type OptionalAnalysisFunctions func(workflow.InvocationContext, string) (*sarif.SarifResponse, string, *scan.ResultMetaData, error)

type ProgressTrackerFactory struct {
	userInterface ui.UserInterface
	logger        *zerolog.Logger
}

func (p ProgressTrackerFactory) GenerateTracker() scan.Tracker {
	return &ProgressTrackerAdapter{
		bar:    p.userInterface.NewProgressBar(),
		logger: p.logger,
	}
}

type ProgressTrackerAdapter struct {
	bar    ui.ProgressBar
	logger *zerolog.Logger
}

func (p ProgressTrackerAdapter) Begin(title, message string) {
	if len(message) > 0 {
		p.bar.SetTitle(title + " - " + message)
	} else {
		p.bar.SetTitle(title)
	}

	err := p.bar.UpdateProgress(ui.InfiniteProgress)
	if err != nil {
		p.logger.Err(err).Msg("Failed to update progress")
	}
}

func (p ProgressTrackerAdapter) End(message string) {
	p.bar.SetTitle(message)
	err := p.bar.Clear()
	if err != nil {
		p.logger.Err(err).Msg("Failed to clear progress")
	}
}

func trackUsage(network networking.NetworkAccess, config configuration.Configuration) {
	apiUrl := config.GetUrl(configuration.API_URL)
	apiUrl.Path = path.Join(apiUrl.Path, "v1/track-sast-usage/cli")
	apiUrl.RawQuery = "org=" + config.GetString(configuration.ORGANIZATION)
	apiUrlString := apiUrl.String()

	resp, err := network.GetHttpClient().Post(apiUrlString, "application/json", nil)
	if err != nil {
		return
	}

	resp.Body.Close()
}

func EntryPointNative(invocationCtx workflow.InvocationContext, opts ...OptionalAnalysisFunctions) ([]workflow.Data, error) {
	// get necessary objects from invocation context
	config := invocationCtx.GetConfiguration()
	logger := invocationCtx.GetEnhancedLogger()
	id := invocationCtx.GetWorkflowIdentifier()

	// track usage based on
	trackUsage(invocationCtx.GetNetworkAccess(), config)

	output := []workflow.Data{}
	path := config.GetString(configuration.INPUT_DIRECTORY)

	analyzeFnc := defaultAnalyzeFunction
	if len(opts) == 1 {
		analyzeFnc = opts[0]
	}

	result, bundleHash, resultMetaData, err := analyzeFnc(invocationCtx, path)
	isNoFilesErr := bundle.IsNoFilesError(err)
	if err != nil && !isNoFilesErr {
		return nil, err
	}

	logger.Debug().Msgf("Result metadata: %+v", resultMetaData)

	resultAvailable := true
	if result == nil {
		resultAvailable = false
		result = &sarif.SarifResponse{}
	}

	useUFM := config.GetBool(ConfigurationUseUFM)
	logger.Debug().Msgf("Use UFM: %v", useUFM)
	severityThreshold := strings.ToLower(config.GetString(configuration.FLAG_SEVERITY_THRESHOLD))

	summary := sarif2.CreateCodeSummary(&result.Sarif, config.GetString(configuration.INPUT_DIRECTORY))
	if useUFM {
		// UFM findings are filtered by severity, so the summary has to match them.
		filterSummaryBySeverity(summary, severityThreshold)
	}
	summaryData, err := createCodeWorkflowData(
		workflow.NewTypeIdentifier(id, "summary"),
		config,
		summary,
		content_type.TEST_SUMMARY,
		path,
		logger)
	if err != nil {
		return nil, err
	}
	if bundleHash == "" || isNoFilesErr {
		summaryData.AddError(code.NewUnsupportedProjectError("Snyk was unable to find supported files.", errorutils.WithWorkingDirectory([]string{path})))
	}
	summaryData.SetMetaData(MetadataBundleHash, bundleHash)
	output = append(output, summaryData)

	if resultAvailable {
		var findingsData workflow.Data
		var findingsErr error
		if useUFM {
			findingsData, findingsErr = buildUFMFindings(id, config, logger, &result.Sarif, summary, resultMetaData, path, severityThreshold)
		} else {
			findingsData, findingsErr = buildLocalFindings(id, config, logger, &result.Sarif, summary, resultMetaData, path)
		}
		if findingsErr != nil {
			return nil, findingsErr
		}
		if findingsData != nil {
			output = append(output, findingsData)
		}
	}

	return output, err
}

// filterSummaryBySeverity drops summary results below the threshold, using the same rules as ufm.WithSeverityThreshold.
func filterSummaryBySeverity(summary *json_schemas.TestSummary, severityThreshold string) {
	if summary == nil || severityThreshold == "" {
		return
	}

	minIndex := slices.Index(json_schemas.DEFAULT_SEVERITIES, severityThreshold)
	if minIndex < 0 {
		return
	}
	allowed := json_schemas.DEFAULT_SEVERITIES[minIndex:]

	summary.Results = slices.DeleteFunc(summary.Results, func(r json_schemas.TestSummaryResult) bool {
		return !slices.Contains(allowed, r.Severity)
	})
}

func buildUFMFindings(id workflow.Identifier, config configuration.Configuration, logger *zerolog.Logger, sarifDoc *sarif.SarifDocument, summary *json_schemas.TestSummary, resultMetaData *scan.ResultMetaData, path string, severityThreshold string) (workflow.Data, error) {
	testResult, err := ufm.TransformToUFMFromSarif(sarifDoc, summary, ufm.WithSeverityThreshold(severityThreshold))
	if err != nil {
		return nil, err
	}

	translateMetadataToTestResult(resultMetaData, testResult, config)

	targetId, targetIdError := instrumentation.GetTargetId(config.GetString(configuration.INPUT_DIRECTORY), instrumentation.AutoDetectedTargetId, instrumentation.WithConfiguredRepository(config))
	if targetIdError != nil {
		logger.Printf("Failed to derive target id, %v", targetIdError)
	}
	testResult.SetMetadata("targetid", targetId)

	findingsData := ufm.CreateWorkflowDataFromTestResults(
		workflow.NewTypeIdentifier(id, "findings"),
		[]testapi.TestResult{testResult},
	)
	if findingsData != nil {
		findingsData.SetContentLocation(path)
	}
	return findingsData, nil
}

func translateMetadataToTestResult(resultMetaData *scan.ResultMetaData, result testapi.TestResult, config configuration.Configuration) {
	if resultMetaData == nil || result == nil {
		return
	}

	if len(resultMetaData.WebUiUrl) > 0 {
		result.SetMetadata(metadataKeyReportURL, fmt.Sprintf("%s%s", config.GetString(configuration.WEB_APP_URL), resultMetaData.WebUiUrl))
	}

	if len(resultMetaData.ProjectId) > 0 {
		result.SetMetadata(metadataKeyProjectID, resultMetaData.ProjectId)
	}

	if len(resultMetaData.SnapshotId) > 0 {
		result.SetMetadata(metadataKeySnapshotID, resultMetaData.SnapshotId)
	}
}

func buildLocalFindings(id workflow.Identifier, config configuration.Configuration, logger *zerolog.Logger, sarifDoc *sarif.SarifDocument, summary *json_schemas.TestSummary, resultMetaData *scan.ResultMetaData, path string) (workflow.Data, error) {
	localFindings, err := local_models.TransformToLocalFindingModelFromSarif(sarifDoc, summary)
	if err != nil {
		return nil, err
	}

	logger.Debug().Msg("Coverage report for file(s):")
	for _, coverage := range localFindings.Summary.Coverage {
		logger.Debug().Msgf("  type: %s, format: %s, files: %d", coverage.Type, coverage.Lang, coverage.Files)
	}

	local_models.TranslateMetadataToLocalFindingModel(resultMetaData, &localFindings, config)

	targetId, targetIdError := instrumentation.GetTargetId(config.GetString(configuration.INPUT_DIRECTORY), instrumentation.AutoDetectedTargetId, instrumentation.WithConfiguredRepository(config))
	if targetIdError != nil {
		logger.Printf("Failed to derive target id, %v", targetIdError)
	}
	localFindings.Links["targetid"] = targetId

	findingsData, err := createCodeWorkflowData(
		workflow.NewTypeIdentifier(id, "findings"),
		config,
		localFindings,
		content_type.LOCAL_FINDING_MODEL,
		path,
		logger)
	if err != nil {
		return nil, err
	}
	findingsData.SetContentLocation(path)
	return findingsData, nil
}

// default function that uses the code-client-go library
func defaultAnalyzeFunction(invocationCtx workflow.InvocationContext, path string) (*sarif.SarifResponse, string, *scan.ResultMetaData, error) {
	ctx := invocationCtx.Context()
	config := invocationCtx.GetConfiguration()
	logger := invocationCtx.GetEnhancedLogger()
	httpClientFunc := invocationCtx.GetNetworkAccess().GetHttpClient
	userInterface := invocationCtx.GetUserInterface()
	analyticsClient := invocationCtx.GetAnalytics()

	var result *sarif.SarifResponse
	var resultMetaData *scan.ResultMetaData
	requestId, err := uuid.GenerateUUID()
	if err != nil {
		return nil, "", nil, err
	}
	// Set traceId as requestId so it can be reused
	ctx = observability.GetContextWithTraceId(ctx, requestId)

	reportMode, err := GetReportMode(config)
	if err != nil {
		return nil, "", nil, err
	}

	// Reporting goes through the test service, which Snyk Code Local Engine does
	// not implement, so --report is not supported for SCLE.
	if reportMode != noReport && config.GetBool(ConfigurationSlceEnabled) {
		return nil, "", nil, errors.New("--report is not supported with Snyk Code Local Engine")
	}

	httpClient := codeclienthttp.NewHTTPClient(
		httpClientFunc,
		codeclienthttp.WithLogger(logger),
	)
	codeScannerConfig := &codeClientConfig{
		localConfiguration: config,
	}
	if config.GetBool(ConfigurationSlceEnabled) && codeScannerConfig.tryGetLocalCodeEngineURL() == "" {
		return nil, "", nil, errors.New("Snyk Code Local Engine is enabled but no local engine URL is configured")
	}

	progressFactory := ProgressTrackerFactory{
		userInterface: userInterface,
		logger:        logger,
	}

	analysisOptions := []codeclient.AnalysisOption{}

	codeScannerOptions := []codeclient.OptionFunc{
		codeclient.WithLogger(logger),
		codeclient.WithTrackerFactory(progressFactory),
		codeclient.WithFlow(config.GetString(ConfigurationTestFLowName)),
		codeclient.WithAnalytics(analyticsClient),
	}

	codeScanner := codeclient.NewCodeScanner(
		codeScannerConfig,
		httpClient,
		codeScannerOptions...,
	)

	logger.Debug().Msgf("Request ID: %s", requestId)
	logger.Debug().Msgf("Report Mode: %s", reportMode)

	// use case: stateful remote code testing
	if reportMode == remoteCode {
		projectId, parseErr := gUuid.Parse(config.GetString(ConfigurationProjectId))
		if parseErr != nil {
			return nil, "", nil, errors.Join(errors.New("\"project-id\" must be a valid UUID"), parseErr)
		}

		option := codeclient.ReportRemoteTest(projectId, config.GetString(ConfigurationCommitId))
		result, resultMetaData, err = codeScanner.AnalyzeRemote(ctx, option)
		// return report mode as bundleHash value to avoid potential bundleHash error checks
		return result, string(reportMode), resultMetaData, err
	}

	// use case: stateful local code testing
	if reportMode == localCode {
		var projectTags *[]string
		projectTags, err = GenerateProjectTags(config)
		if err != nil {
			return nil, "", nil, err
		}

		analysisOptions = append(analysisOptions,
			codeclient.ReportLocalTest(
				config.GetString(ConfigurationProjectName),
				config.GetString(ConfigurationTargetName),
				config.GetString(ConfigurationTargetReference),
			),
			codeclient.WithProjectTags(projectTags),
		)
	}

	target, files, err := determineAnalyzeInput(invocationCtx, path)
	if err != nil {
		return nil, "", nil, err
	}

	logger.Debug().Msgf("Path: %s", path)
	logger.Debug().Msgf("Target: %s", target)

	changedFiles := make(map[string]bool)
	var bundleHash string

	// Snyk Code Local Engine implements the old deeproxy API rather than the new
	// test service, so SCLE scans must use the legacy ("deeproxy") scanner.
	if config.GetBool(ConfigurationSlceEnabled) {
		return analyzeWithLegacyEngine(ctx, codeScanner, requestId, target, files, changedFiles, logger)
	}

	fileUploadBackend := codeclient.BackendFilesBundleStore
	if config.GetBool(ConfigurationUploadToFileUploadApi) {
		analysisOptions = append(analysisOptions, codeclient.WithUploadToFileUploadApi())
		fileUploadBackend = codeclient.BackendFileUploadApi
	}

	analyticsClient.AddExtensionStringValue(AnalyticsFileUploadBackend, fileUploadBackend)
	logger.Debug().Msgf("File upload backend: %s", fileUploadBackend)

	result, bundleHash, resultMetaData, err = codeScanner.UploadAndAnalyzeWithOptions(ctx, requestId, target, files, changedFiles, analysisOptions...)

	return result, bundleHash, resultMetaData, err
}

// analyzeWithLegacyEngine runs the deeproxy-based ("legacy") scanner, which is
// the API surface that Snyk Code Local Engine implements. The legacy scanner
// streams progress over a status channel, so it is drained concurrently to keep
// the analysis goroutine from blocking on send.
//
// Its return signature mirrors the OptionalAnalysisFunctions contract; the
// ResultMetaData is always nil because the legacy/deeproxy API returns no
// test-service metadata (web UI URL, project/snapshot id) — there is none to
// surface for an SCLE scan.
func analyzeWithLegacyEngine(
	ctx context.Context,
	codeScanner codeclient.CodeScanner,
	requestId string,
	target scan.Target,
	files <-chan string,
	changedFiles map[string]bool,
	logger *zerolog.Logger,
) (*sarif.SarifResponse, string, *scan.ResultMetaData, error) {
	statusChannel := make(chan scan.LegacyScanStatus)
	go func() {
		for status := range statusChannel {
			logger.Trace().Msgf("Snyk Code Local Engine analysis status: %s", status.Message)
		}
	}()

	// shardKey is used by deeproxy only for cache sharding and is optional here.
	const shardKey = ""
	result, bundleHash, err := codeScanner.UploadAndAnalyzeLegacy(ctx, requestId, target, shardKey, files, changedFiles, statusChannel)
	return result, bundleHash, nil, err
}

func determineAnalyzeInput(invocationCtx workflow.InvocationContext, path string) (scan.Target, <-chan string, error) {
	config := invocationCtx.GetConfiguration()
	logger := invocationCtx.GetEnhancedLogger()

	var files <-chan string

	pathIsDirectory := false
	if fileinfo, fileInfoErr := os.Stat(path); fileInfoErr == nil && fileinfo.IsDir() {
		pathIsDirectory = true
	}

	if !pathIsDirectory {
		target, err := scan.NewRepositoryTarget(filepath.Dir(path), scan.WithRepositoryUrl(config.GetString(configuration.FLAG_REMOTE_REPO_URL)), scan.WithCommitId(config.GetString(ConfigurationCommitId)))
		if err != nil {
			logger.Warn().Err(err).Msg("could not determine repository URL; consistent-ignores and SCM association may not be applied. Pass --remote-repo-url to set it explicitly")
		}

		files = func() <-chan string {
			var f = make(chan string)
			go func() {
				f <- path
				close(f)
			}()
			return f
		}()
		return target, files, nil
	}

	target, err := scan.NewRepositoryTarget(path, scan.WithRepositoryUrl(config.GetString(configuration.FLAG_REMOTE_REPO_URL)), scan.WithCommitId(config.GetString(ConfigurationCommitId)))
	if err != nil {
		logger.Warn().Err(err).Msg("could not determine repository URL; consistent-ignores and SCM association may not be applied. Pass --remote-repo-url to set it explicitly")
	}

	files, err = getFilesForPath(invocationCtx, path)
	if err != nil {
		return nil, nil, err
	}

	return target, files, nil
}

// Return a channel that notifies each file in the path that doesn't match the filter rules.
// The file filter comes from the invocation context, so it is already wired to the invocation's
// configuration and logger.
func getFilesForPath(invocationCtx workflow.InvocationContext, path string) (<-chan string, error) {
	maxThreads := invocationCtx.GetConfiguration().GetInt(configuration.MAX_THREADS)
	filter := invocationCtx.GetFileFilter(path, utils.WithThreadNumber(maxThreads))
	rules, err := filter.GetRules(getExclusionRuleFiles(invocationCtx.GetConfiguration()))
	if err != nil {
		return nil, err
	}

	results := filter.GetFilteredFiles(filter.GetAllFiles(), rules)
	return withoutExcludedPaths(results, path, invocationCtx.GetConfiguration().GetStringSlice(ConfigurationExcludePaths)), nil
}

// withoutExcludedPaths drops the files at or below any of excludes. It compares absolute paths, not
// globs, so callers pass plain paths that need no escaping. An empty entry, or one naming root itself,
// is ignored rather than dropping every file.
func withoutExcludedPaths(files <-chan string, root string, excludes []string) <-chan string {
	absRoot := absPath(root)
	prefixes := make([]string, 0, len(excludes))
	for _, exclude := range excludes {
		if exclude == "" {
			continue
		}
		if !filepath.IsAbs(exclude) {
			exclude = filepath.Join(absRoot, exclude)
		}
		if exclude = filepath.Clean(exclude); exclude != absRoot {
			prefixes = append(prefixes, exclude)
		}
	}
	if len(prefixes) == 0 {
		return files
	}

	kept := make(chan string)
	go func() {
		defer close(kept)
		for file := range files {
			if !isAtOrBelowAny(absPath(file), prefixes) {
				kept <- file
			}
		}
	}()
	return kept
}

// absPath returns path made absolute, or path cleaned when the working directory is unknown.
func absPath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

func isAtOrBelowAny(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if path == prefix || strings.HasPrefix(path, prefix+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// getExclusionRuleFiles returns the filenames that the file filter parses exclusion rules from.
// Rules from .dcignore and .snyk (exclude.code / exclude.global) are loaded unless the
// organization disables file exclusions. Missing or unexpected SAST settings keep the default,
// which loads both. The .snyk file itself is still uploaded when present, because the analysis
// reads other settings, such as custom rules, from it.
func getExclusionRuleFiles(config configuration.Configuration) []string {
	ruleFiles := []string{".gitignore"}
	settings, ok := config.Get(ConfigurationSastSettings).(*sast_contract.SastResponse)
	if !ok || settings.IsDotSnykFileExcludesEnabled() {
		ruleFiles = append(ruleFiles, ".dcignore", ".snyk")
	}
	return ruleFiles
}

// Create new Workflow data out of the given object and content type
func createCodeWorkflowData(id workflow.Identifier, config configuration.Configuration, obj any, contentType string, path string, logger *zerolog.Logger) (workflow.Data, error) {
	bytes, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}

	data := workflow.NewData(
		id,
		contentType,
		bytes,
		workflow.WithConfiguration(config),
		workflow.WithLogger(logger),
	)

	data.SetContentLocation(path)

	return data, nil
}
