package manage_test

import (
	"testing"

	"github.com/go-oauth2/oauth2/v4/manage"
)

func TestUtil(t *testing.T) {
	err := manage.DefaultValidateURI("http://www.example.com", "http://www.example.com/cb?code=xxx")
	if err != nil {
		t.Fatalf("Failed to validate URI: %v", err)
	}
}
