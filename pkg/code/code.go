package code

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/rs/zerolog"
	"github.com/snyk/error-catalog-golang-public/code"
	"github.com/spf13/pflag"

	"github.com/snyk/code-client-go/internal/commands/code_workflow"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/local_workflows/config_utils"
	errorutils "github.com/snyk/go-application-framework/pkg/local_workflows/error_utils"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/code-client-go/pkg/code/sast_contract"
)

const (
	codeWorkflowName = "code.test"
)

const (
	ConfigurationSastEnabled   = "internal_sast_enabled"
	ConfigurationSastSettings  = code_workflow.ConfigurationSastSettings
	ConfigurationSlceEnabled   = code_workflow.ConfigurationSlceEnabled
	ConfigurationExcludePaths  = code_workflow.ConfigurationExcludePaths
	FfNameNativeImplementation = "snykCodeClientNativeImplementation"
)

// ConfigurarionSlceEnabled is kept for backward compatibility.
//
// Deprecated: use ConfigurationSlceEnabled.
const ConfigurarionSlceEnabled = ConfigurationSlceEnabled

func GetCodeFlagSet() *pflag.FlagSet {
	flagSet := pflag.NewFlagSet(codeWorkflowName, pflag.ExitOnError)

	// add flags here
	flagSet.Bool("sarif", false, "Output in sarif format")
	flagSet.Bool("json", false, "Output in json format")
	flagSet.Bool(code_workflow.ConfigurationReportFlag, false, "Share results with the Snyk Web UI")
	flagSet.String(code_workflow.ConfigurationProjectName, "", "The name of the project to test.")
	flagSet.String(code_workflow.ConfigurationProjectTags, "", "Project tags to attach when publishing Code results.")
	flagSet.String(configuration.FLAG_REMOTE_REPO_URL, "", "The URL of the remote repository to test.")
	flagSet.String("severity-threshold", "", "Minimum severity level to report (low|medium|high)")
	flagSet.String("sarif-file-output", "", "Save test output in SARIF format directly to the <OUTPUT_FILE_PATH> file, regardless of whether or not you use the --sarif option.")
	flagSet.String("json-file-output", "", "Save test output in JSON format directly to the <OUTPUT_FILE_PATH> file, regardless of whether or not you use the --json option.")
	flagSet.String("project-id", "", "The unique identifier of the project to test.")
	flagSet.String("commit-id", "", "The unique identifier of the commit to test.")
	flagSet.String(code_workflow.ConfigurationTargetName, "", "The name of the target to test.")
	flagSet.String(code_workflow.ConfigurationTargetReference, "", "The reference that differentiates this project, e.g. a branch name or version.")
	flagSet.String("target-file", "", "The path to the target file to test.")

	return flagSet
}

// WORKFLOWID_CODE defines a new workflow identifier
var WORKFLOWID_CODE = workflow.NewWorkflowIdentifier(codeWorkflowName)

func getSastResponse(res *http.Response) (*sast_contract.SastResponse, error) {
	//goland:noinspection GoUnhandledErrorResult
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, fmt.Errorf("unable to retrieve settings: %w", err)
	}

	var response sast_contract.SastResponse
	if err = json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("unable to retrieve settings (status: %d): %w", res.StatusCode, err)
	}

	return &response, err
}

func getSastSettingsConfig(engine workflow.Engine) configuration.DefaultValueFunction {
	err := engine.GetConfiguration().AddKeyDependency(ConfigurationSastSettings, configuration.ORGANIZATION)
	if err != nil {
		engine.GetLogger().Err(err).Msg("Failed to add dependency for SAST settings.")
	}
	callback := func(c configuration.Configuration, existingValue any) (any, error) {
		if existingValue != nil {
			return existingValue, nil
		}

		localNetworkStack := engine.GetNetworkAccess().Clone()
		localNetworkStack.SetConfiguration(c)
		apiUrl := c.GetString(configuration.API_URL)
		org := c.GetString(configuration.ORGANIZATION)
		endpoint := apiUrl + "/v1/cli-config/settings/sast?org=" + url.QueryEscape(org)
		client := localNetworkStack.GetHttpClient()
		request, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			engine.GetLogger().Err(err).Msg("Failed to create request.")
			return nil, err
		}
		response, err := client.Do(request)
		if err != nil {
			engine.GetLogger().Err(err).Msg("Failed to access settings.")
			return nil, err
		}

		return getSastResponse(response)
	}
	return callback
}

func getSastResponseFromConfig(config configuration.Configuration) (*sast_contract.SastResponse, error) {
	sastResponseGeneric, err := config.GetWithError(ConfigurationSastSettings)
	if err != nil {
		return nil, err
	}
	if sastResponseGeneric == nil {
		return nil, fmt.Errorf("SAST settings are nil")
	}
	sastResponse, ok := sastResponseGeneric.(*sast_contract.SastResponse)
	if !ok {
		return nil, fmt.Errorf("SAST settings are not a SastResponse")
	}
	return sastResponse, nil
}

func getSastEnabled(engine workflow.Engine) configuration.DefaultValueFunction {
	err := engine.GetConfiguration().AddKeyDependency(ConfigurationSastEnabled, ConfigurationSastSettings)
	if err != nil {
		engine.GetLogger().Err(err).Msg("Failed to add dependency for SAST settings.")
	}
	callback := func(config configuration.Configuration, existingValue any) (any, error) {
		if existingValue != nil {
			return existingValue, nil
		}
		sastResponse, err := getSastResponseFromConfig(config)
		if err != nil {
			engine.GetLogger().Err(err).Msg("Failed to access settings.")
			return false, err
		}

		return sastResponse.SastEnabled, nil
	}
	return callback
}

func getSlceEnabled(engine workflow.Engine) configuration.DefaultValueFunction {
	err := engine.GetConfiguration().AddKeyDependency(ConfigurationSlceEnabled, ConfigurationSastSettings)
	if err != nil {
		engine.GetLogger().Err(err).Msg("Failed to add dependency for SAST settings.")
	}
	callback := func(config configuration.Configuration, existingValue any) (any, error) {
		if existingValue != nil {
			return existingValue, nil
		}
		sastResponse, err := getSastResponseFromConfig(config)
		if err != nil {
			engine.GetLogger().Err(err).Msg("Failed to access settings.")
			return false, err
		}

		return sastResponse.LocalCodeEngine.Enabled, nil
	}
	return callback
}

func useNativeImplementation(config configuration.Configuration, logger *zerolog.Logger, sastEnabled bool, scleEnabled bool) bool {
	useConsistentIgnoresFF := config.GetBool(configuration.FF_CODE_CONSISTENT_IGNORES)
	useNativeImplementationFF := config.GetBool(configuration.FF_CODE_NATIVE_IMPLEMENTATION)
	reportEnabled := config.GetBool(code_workflow.ConfigurationReportFlag)

	// SCLE no longer forces the legacy path: code-client-go honors the local
	// engine URL from SAST settings (see codeClientConfig.SnykCodeApi), so the
	// native implementation supports SCLE flows directly.
	nativeImplementationEnabled := useConsistentIgnoresFF || useNativeImplementationFF

	logger.Debug().Msgf("SAST Enabled:       %v", sastEnabled)
	logger.Debug().Msgf("Report enabled:     %v", reportEnabled)
	logger.Debug().Msgf("SLCE enabled:       %v", scleEnabled)
	logger.Debug().Msgf("FF consistent ignores: %v", useConsistentIgnoresFF)
	logger.Debug().Msgf("FF native implementation: %v", useNativeImplementationFF)

	return nativeImplementationEnabled
}

// Init initializes the code workflow before registering it with the engine.
func Init(engine workflow.Engine) error {
	// register workflow with engine
	flags := GetCodeFlagSet()
	_, err := engine.Register(WORKFLOWID_CODE, workflow.ConfigurationOptionsFromFlagset(flags), codeWorkflowEntryPoint)

	if err != nil {
		return err
	}

	engine.GetConfiguration().AddDefaultValue(ConfigurationSastSettings, getSastSettingsConfig(engine))
	engine.GetConfiguration().AddDefaultValue(ConfigurationSastEnabled, getSastEnabled(engine))
	engine.GetConfiguration().AddDefaultValue(ConfigurationSlceEnabled, getSlceEnabled(engine))
	engine.GetConfiguration().AddDefaultValue(code_workflow.ConfigurationTestFLowName, configuration.StandardDefaultValueFunction("cli_test"))
	config_utils.AddFeatureFlagToConfig(engine, configuration.FF_CODE_CONSISTENT_IGNORES, "snykCodeConsistentIgnores")
	config_utils.AddFeatureFlagToConfig(engine, configuration.FF_CODE_NATIVE_IMPLEMENTATION, FfNameNativeImplementation)
	config_utils.AddFeatureFlagsToConfig(engine, map[string]string{
		code_workflow.ConfigurationUploadToFileUploadApi: "code-cli-upload-file-content-to-fua",
	})

	return err
}

// codeWorkflowEntryPoint is the entry point for the code workflow.
// it provides a wrapper for the legacycli workflow
func codeWorkflowEntryPoint(invocationCtx workflow.InvocationContext, _ []workflow.Data) (result []workflow.Data, err error) {
	// get necessary objects from invocation context
	config := invocationCtx.GetConfiguration()
	logger := invocationCtx.GetEnhancedLogger()

	sastEnabled, err := config.GetBoolWithError(ConfigurationSastEnabled)
	if err != nil {
		return result, err
	}

	scleEnabled := config.GetBool(ConfigurationSlceEnabled)
	nativeImplementation := useNativeImplementation(config, logger, sastEnabled, scleEnabled)

	if !sastEnabled {
		return result, code.NewFeatureIsNotEnabledError(fmt.Sprintf("Snyk Code is not supported for your current organization: `%s`.", config.GetString(configuration.ORGANIZATION_SLUG)))
	}

	implementationName := "legacy"
	if nativeImplementation {
		implementationName = "native"
	}

	analyticsClient := invocationCtx.GetAnalytics()
	analyticsClient.AddExtensionStringValue("implementation", implementationName)
	analyticsClient.AddExtensionBoolValue("isSCLE", scleEnabled)
	logger.Debug().Msgf("Implementation: %s", implementationName)

	if nativeImplementation {
		registerLocalEngineAuthURL(config, logger)
		result, err = code_workflow.EntryPointNative(invocationCtx)
	} else {
		result, err = code_workflow.EntryPointLegacy(invocationCtx)
	}

	err = errorutils.DecorateTestError(err, config)

	return result, err
}

// registerLocalEngineAuthURL ensures the Snyk Code Local Engine (SCLE) URL is
// treated as an authenticated Snyk endpoint. The networking stack only attaches
// credentials (including OAuth2 tokens) to the configured API host, its
// "deeproxy" subdomain, or URLs in AUTHENTICATION_ADDITIONAL_URLS. SCLE serves
// the deeproxy API from a customer-hosted URL that matches none of those, so it
// must be registered explicitly or requests would be sent unauthenticated.
func registerLocalEngineAuthURL(config configuration.Configuration, logger *zerolog.Logger) {
	if !config.GetBool(ConfigurationSlceEnabled) {
		return
	}

	sastResponse, err := getSastResponseFromConfig(config)
	if err != nil {
		logger.Debug().Err(err).Msg("Unable to read SAST settings to register the local engine auth URL.")
		return
	}

	localEngineURL := sastResponse.LocalCodeEngine.Url
	if localEngineURL == "" {
		return
	}

	existingAdditionalURLs := config.GetStringSlice(configuration.AUTHENTICATION_ADDITIONAL_URLS)
	if slices.Contains(existingAdditionalURLs, localEngineURL) {
		return
	}

	config.Set(configuration.AUTHENTICATION_ADDITIONAL_URLS, append(existingAdditionalURLs, localEngineURL))
	logger.Debug().Msgf("Registered Snyk Code Local Engine URL for authentication: %s", localEngineURL)
}
