package generates_test

import (
	"context"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/generates"
	"github.com/go-oauth2/oauth2/v4/models"
)

func TestAccess(t *testing.T) {
	data := &oauth2.GenerateBasic{
		Client: &models.Client{
			ID:     "123456",
			Secret: "123456",
		},
		UserID:   "000000",
		CreateAt: time.Now(),
	}
	gen := generates.NewAccessGenerate()
	access, refresh, err := gen.Token(context.Background(), data, true)
	if err != nil {
		t.Fatalf("Failed to generate access token: %v", err)
	}
	if access == "" {
		t.Fatalf("Access token is empty")
	}
	if refresh == "" {
		t.Fatalf("Refresh token is empty")
	}
	t.Log("Access Token:" + access)
	t.Log("Refresh Token:" + refresh)
}
