package sast_contract_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/code-client-go/pkg/code/sast_contract"
)

func boolPtr(b bool) *bool { return &b }

func Test_SastResponse_UnmarshalDotSnykFileExcludesEnabled(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		expected *bool
		enabled  bool
	}{
		{name: "omitted", body: `{"sastEnabled":true}`, expected: nil, enabled: true},
		{name: "null", body: `{"sastEnabled":true,"dotSnykFileExcludesEnabled":null}`, expected: nil, enabled: true},
		{name: "true", body: `{"sastEnabled":true,"dotSnykFileExcludesEnabled":true}`, expected: boolPtr(true), enabled: true},
		{name: "false", body: `{"sastEnabled":true,"dotSnykFileExcludesEnabled":false}`, expected: boolPtr(false), enabled: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var response sast_contract.SastResponse
			require.NoError(t, json.Unmarshal([]byte(tt.body), &response))
			assert.True(t, response.SastEnabled)
			assert.Equal(t, tt.expected, response.DotSnykFileExcludesEnabled)
			assert.Equal(t, tt.enabled, response.IsDotSnykFileExcludesEnabled())
		})
	}
}

func Test_SastResponse_MarshalOmitsUnsetDotSnykFileExcludesEnabled(t *testing.T) {
	bytes, err := json.Marshal(&sast_contract.SastResponse{SastEnabled: true})
	require.NoError(t, err)
	assert.NotContains(t, string(bytes), "dotSnykFileExcludesEnabled")
}

func Test_SastResponse_IsDotSnykFileExcludesEnabled(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var response *sast_contract.SastResponse
		assert.True(t, response.IsDotSnykFileExcludesEnabled())
	})
	t.Run("nil field", func(t *testing.T) {
		assert.True(t, (&sast_contract.SastResponse{SastEnabled: true}).IsDotSnykFileExcludesEnabled())
	})
	t.Run("true", func(t *testing.T) {
		assert.True(t, (&sast_contract.SastResponse{DotSnykFileExcludesEnabled: boolPtr(true)}).IsDotSnykFileExcludesEnabled())
	})
	t.Run("false", func(t *testing.T) {
		assert.False(t, (&sast_contract.SastResponse{DotSnykFileExcludesEnabled: boolPtr(false)}).IsDotSnykFileExcludesEnabled())
	})
}
