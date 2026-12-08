/*
 * © 2022-2024 Snyk Limited All rights reserved.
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
package supportedfiles

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/puzpuzpuz/xsync"
	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/analytics"

	"github.com/snyk/code-client-go/internal/deepcode"
)

const maxFileSize = 1024 * 1024

const (
	// GAF file-filter durationMs - get_filters_ms = filtering + non-network work
	metricGetFiltersMs    = "get_filters_ms"
	metricGetFiltersCalls = "get_filters_calls"
)

type SupportedFilesFilter struct {
	client               deepcode.DeepcodeClient
	logger               *zerolog.Logger
	analytics            analytics.Analytics
	supportedExtensions  *xsync.MapOf[string, bool]
	supportedConfigFiles *xsync.MapOf[string, bool]
	configFileGlobs      *xsync.MapOf[string, configFileGlob]
	apiMu                sync.Mutex
	apiDurationMs        int64
	apiCallCount         int64
}

func NewSupportedFilesFilter(client deepcode.DeepcodeClient, logger *zerolog.Logger, analyticsClient analytics.Analytics) *SupportedFilesFilter {
	return &SupportedFilesFilter{
		client:               client,
		logger:               logger,
		analytics:            analyticsClient,
		supportedExtensions:  xsync.NewMapOf[bool](),
		supportedConfigFiles: xsync.NewMapOf[bool](),
		configFileGlobs:      xsync.NewMapOf[configFileGlob](),
	}
}

func (s *SupportedFilesFilter) recordFiltersAPICall(elapsed time.Duration) {
	s.apiMu.Lock()
	defer s.apiMu.Unlock()

	s.apiDurationMs += elapsed.Milliseconds()
	s.apiCallCount++

	if s.analytics == nil {
		return
	}
	s.analytics.AddExtensionIntegerValue(metricGetFiltersMs, int(s.apiDurationMs))
	s.analytics.AddExtensionIntegerValue(metricGetFiltersCalls, int(s.apiCallCount))
}

func (s *SupportedFilesFilter) isPathSupported(ctx context.Context, path string) (bool, error) {
	if s.supportedExtensions.Size() == 0 && s.supportedConfigFiles.Size() == 0 && s.configFileGlobs.Size() == 0 {
		start := time.Now()
		filters, err := s.client.GetFilters(ctx)
		s.recordFiltersAPICall(time.Since(start))
		if err != nil {
			s.logger.Error().Err(err).Msg("could not get filters")
			return false, err
		}

		for _, ext := range filters.Extensions {
			s.supportedExtensions.Store(ext, true)
		}
		for _, configFile := range filters.ConfigFiles {
			// .gitignore and .dcignore should not be uploaded
			// (https://github.com/snyk/code-client/blob/d6f6a2ce4c14cb4b05aa03fb9f03533d8cf6ca4a/src/files.ts#L138)
			if configFile == ".gitignore" || configFile == ".dcignore" {
				continue
			}
			s.supportedConfigFiles.Store(configFile, true)
		}
		for _, pattern := range filters.ConfigFileGlobs {
			glob, ok := parseConfigFileGlob(pattern)
			if !ok {
				s.logger.Debug().Str("glob", pattern).Msg("ignoring invalid config file glob")
				continue
			}
			s.configFileGlobs.Store(pattern, glob)
		}
	}

	fileExtension := filepath.Ext(path)
	fileName := filepath.Base(path) // Config files are compared to the file name, not just the extensions
	_, isSupportedExtension := s.supportedExtensions.Load(fileExtension)
	_, isSupportedConfigFile := s.supportedConfigFiles.Load(fileName)

	if isSupportedExtension || isSupportedConfigFile {
		return true, nil
	}

	matchesGlob := false
	s.configFileGlobs.Range(func(_ string, glob configFileGlob) bool {
		matchesGlob = glob.matches(fileName)
		return !matchesGlob
	})
	return matchesGlob, nil
}

// configFileGlob is a filename glob from the configFileGlobs key of /filters.
// The contract (deepcode ADR for CA-3689) allows exactly one "*", a non-empty literal prefix
// before it, and a suffix after it that ends in an extension. The "*" matches any sequence,
// including an empty one. The match is case-sensitive and uses the base name of the file only.
type configFileGlob struct {
	prefix string
	suffix string
}

// parseConfigFileGlob returns false when the pattern does not follow the contract.
func parseConfigFileGlob(pattern string) (configFileGlob, bool) {
	if strings.ContainsAny(pattern, "/?[") || strings.Count(pattern, "*") != 1 {
		return configFileGlob{}, false
	}
	prefix, suffix, _ := strings.Cut(pattern, "*")
	// filepath.Ext returns "" or "." when the suffix does not end in an extension.
	if prefix == "" || len(filepath.Ext(suffix)) < 2 {
		return configFileGlob{}, false
	}
	return configFileGlob{prefix: prefix, suffix: suffix}, true
}

func (g configFileGlob) matches(fileName string) bool {
	return len(fileName) >= len(g.prefix)+len(g.suffix) &&
		strings.HasPrefix(fileName, g.prefix) &&
		strings.HasSuffix(fileName, g.suffix)
}

func (s *SupportedFilesFilter) IsFileSupported(ctx context.Context, path string) (bool, error) {
	supported, err := s.isPathSupported(ctx, path)
	if err != nil {
		return false, err
	}
	if !supported {
		return false, nil
	}

	fileInfo, fileErr := os.Stat(path)
	if fileErr != nil {
		s.logger.Error().Err(fileErr).Str("filePath", path).Msg("Failed to read file info")
		return false, nil
	}

	if fileInfo.Size() == 0 || fileInfo.Size() > maxFileSize {
		return false, nil
	}
	return true, nil
}

// RecordFileFiltering records the file counts before and after filtering in analytics and the log.
func RecordFileFiltering(
	analyticsClient analytics.Analytics,
	logger *zerolog.Logger,
	beforeFiltering int,
	afterFiltering int,
) {
	analyticsClient.AddExtensionIntegerValue("files_to_upload_before_filtering", beforeFiltering)
	analyticsClient.AddExtensionIntegerValue("files_to_upload_after_filtering", afterFiltering)

	logger.Info().
		Int("beforeFiltering", beforeFiltering).
		Int("afterFiltering", afterFiltering).
		Msg("Snyk Code file filtering")
}
