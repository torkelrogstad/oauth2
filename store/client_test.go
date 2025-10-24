package store_test

import (
	"context"
	"testing"

	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/store"
)

func TestClientStore(t *testing.T) {
	t.Run("Test client store", func(t *testing.T) {
		clientStore := store.NewClientStore()

		err := clientStore.Set("1", &models.Client{ID: "1", Secret: "2"})
		if err != nil {
			t.Fatalf("Failed to set client: %v", err)
		}

		cli, err := clientStore.GetByID(context.Background(), "1")
		if err != nil {
			t.Fatalf("Failed to get client: %v", err)
		}
		if cli.GetID() != "1" {
			t.Fatalf("Expected client ID: %s, got: %s", "1", cli.GetID())
		}
	})
}
