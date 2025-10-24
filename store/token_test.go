package store_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/store"
)

func TestTokenStore(t *testing.T) {
	t.Run("Test memory store", func(t *testing.T) {
		store, err := store.NewMemoryTokenStore()
		if err != nil {
			t.Fatalf("Failed to create memory token store: %v", err)
		}
		testToken(t, store)
	})

	t.Run("Test file store", func(t *testing.T) {
		os.Remove("data.db")

		store, err := store.NewFileTokenStore("data.db")
		if err != nil {
			t.Fatalf("Failed to create file token store: %v", err)
		}
		testToken(t, store)
	})
}

func testToken(t *testing.T, store oauth2.TokenStore) {
	t.Run("Test authorization code store", func(t *testing.T) {
		ctx := context.Background()
		info := &models.Token{
			ClientID:      "1",
			UserID:        "1_1",
			RedirectURI:   "http://localhost/",
			Scope:         "all",
			Code:          "11_11_11",
			CodeCreateAt:  time.Now(),
			CodeExpiresIn: time.Second * 5,
		}
		err := store.Create(ctx, info)
		if err != nil {
			t.Fatalf("Failed to create authorization code: %v", err)
		}

		cinfo, err := store.GetByCode(ctx, info.Code)
		if err != nil {
			t.Fatalf("Failed to get authorization code: %v", err)
		}
		if cinfo.GetUserID() != info.UserID {
			t.Fatalf("Expected user ID: %s, got: %s", info.UserID, cinfo.GetUserID())
		}

		err = store.RemoveByCode(ctx, info.Code)
		if err != nil {
			t.Fatalf("Failed to remove authorization code: %v", err)
		}

		cinfo, err = store.GetByCode(ctx, info.Code)
		if err != nil {
			t.Fatalf("Failed to get authorization code: %v", err)
		}
		if cinfo != nil {
			t.Fatalf("Expected nil, got: %v", cinfo)
		}
	})

	t.Run("Test access token store", func(t *testing.T) {
		ctx := context.Background()
		info := &models.Token{
			ClientID:        "1",
			UserID:          "1_1",
			RedirectURI:     "http://localhost/",
			Scope:           "all",
			Access:          "1_1_1",
			AccessCreateAt:  time.Now(),
			AccessExpiresIn: time.Second * 5,
		}
		err := store.Create(ctx, info)
		if err != nil {
			t.Fatalf("Failed to create access token: %v", err)
		}

		ainfo, err := store.GetByAccess(ctx, info.GetAccess())
		if err != nil {
			t.Fatalf("Failed to get access token: %v", err)
		}
		if ainfo.GetUserID() != info.GetUserID() {
			t.Fatalf("Expected user ID: %s, got: %s", info.GetUserID(), ainfo.GetUserID())
		}

		err = store.RemoveByAccess(ctx, info.GetAccess())
		if err != nil {
			t.Fatalf("Failed to remove access token: %v", err)
		}

		ainfo, err = store.GetByAccess(ctx, info.GetAccess())
		if err != nil {
			t.Fatalf("Failed to get access token: %v", err)
		}
		if ainfo != nil {
			t.Fatalf("Expected nil, got: %v", ainfo)
		}
	})

	t.Run("Test refresh token store", func(t *testing.T) {
		ctx := context.Background()
		info := &models.Token{
			ClientID:         "1",
			UserID:           "1_2",
			RedirectURI:      "http://localhost/",
			Scope:            "all",
			Access:           "1_2_1",
			AccessCreateAt:   time.Now(),
			AccessExpiresIn:  time.Second * 5,
			Refresh:          "1_2_2",
			RefreshCreateAt:  time.Now(),
			RefreshExpiresIn: time.Second * 15,
		}
		err := store.Create(ctx, info)
		if err != nil {
			t.Fatalf("Failed to create refresh token: %v", err)
		}

		rinfo, err := store.GetByRefresh(ctx, info.GetRefresh())
		if err != nil {
			t.Fatalf("Failed to get refresh token: %v", err)
		}
		if rinfo.GetUserID() != info.GetUserID() {
			t.Fatalf("Expected user ID: %s, got: %s", info.GetUserID(), rinfo.GetUserID())
		}

		err = store.RemoveByRefresh(ctx, info.GetRefresh())
		if err != nil {
			t.Fatalf("Failed to remove refresh token: %v", err)
		}

		rinfo, err = store.GetByRefresh(ctx, info.GetRefresh())
		if err != nil {
			t.Fatalf("Failed to get refresh token: %v", err)
		}
		if rinfo != nil {
			t.Fatalf("Expected nil, got: %v", rinfo)
		}
	})

	t.Run("Test TTL", func(t *testing.T) {
		ctx := context.Background()
		info := &models.Token{
			ClientID:         "1",
			UserID:           "1_1",
			RedirectURI:      "http://localhost/",
			Scope:            "all",
			Access:           "1_3_1",
			AccessCreateAt:   time.Now(),
			AccessExpiresIn:  time.Second * 1,
			Refresh:          "1_3_2",
			RefreshCreateAt:  time.Now(),
			RefreshExpiresIn: time.Second * 1,
		}
		err := store.Create(ctx, info)
		if err != nil {
			t.Fatalf("Failed to create token: %v", err)
		}

		time.Sleep(time.Second * 1)
		ainfo, err := store.GetByAccess(ctx, info.Access)
		if err != nil {
			t.Fatalf("Failed to get access token: %v", err)
		}
		if ainfo != nil {
			t.Fatalf("Expected nil, got: %v", ainfo)
		}
		rinfo, err := store.GetByRefresh(ctx, info.Refresh)
		if err != nil {
			t.Fatalf("Failed to get refresh token: %v", err)
		}
		if rinfo != nil {
			t.Fatalf("Expected nil, got: %v", rinfo)
		}
	})
}
