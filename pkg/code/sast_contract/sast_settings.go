package sast_contract

type LocalCodeEngine struct {
	AllowCloudUpload bool   `json:"allowCloudUpload"`
	Url              string `json:"url"`
	Enabled          bool   `json:"enabled"`
}

type SastResponse struct {
	SastEnabled                 bool            `json:"sastEnabled"`
	LocalCodeEngine             LocalCodeEngine `json:"localCodeEngine"`
	Org                         string          `json:"org"`
	SupportedLanguages          []string        `json:"supportedLanguages"`
	ReportFalsePositivesEnabled bool            `json:"reportFalsePositivesEnabled"`
	AutofixEnabled              bool            `json:"autofixEnabled"`
	// DotSnykFileExcludesEnabled controls whether file exclusions from .snyk and .dcignore files apply.
	// It is a pointer so that an absent JSON field and existing struct literals keep the
	// default behavior. Read it with IsDotSnykFileExcludesEnabled.
	DotSnykFileExcludesEnabled *bool `json:"dotSnykFileExcludesEnabled,omitempty"`
}

// IsDotSnykFileExcludesEnabled reports whether .snyk and .dcignore file exclusions apply.
// It defaults to true when the setting is nil or absent for backward compatibility.
func (s *SastResponse) IsDotSnykFileExcludesEnabled() bool {
	if s == nil || s.DotSnykFileExcludesEnabled == nil {
		return true
	}
	return *s.DotSnykFileExcludesEnabled
}
