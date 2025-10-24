package generates_test

import (
	"context"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/generates"
	"github.com/go-oauth2/oauth2/v4/models"
)

func TestAuthorize(t *testing.T) {
	data := &oauth2.GenerateBasic{
		Client: &models.Client{
			ID:     "123456",
			Secret: "123456",
		},
		UserID:   "000000",
		CreateAt: time.Now(),
	}
	gen := generates.NewAuthorizeGenerate()
	code, err := gen.Token(context.Background(), data)
	if err != nil {
		t.Fatalf("Failed to generate authorize code: %v", err)
	}
	if code == "" {
		t.Fatalf("Authorize code is empty")
	}
	t.Log("Authorize Code:" + code)
}
