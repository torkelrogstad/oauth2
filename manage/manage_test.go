package manage_test

import (
	"context"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/manage"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/store"
)

func TestManager(t *testing.T) {
	t.Run("Manager test", func(t *testing.T) {
		manager := manage.NewDefaultManager()
		ctx := context.Background()

		manager.MustTokenStorage(store.NewMemoryTokenStore())

		clientStore := store.NewClientStore()
		_ = clientStore.Set("1", &models.Client{
			ID:     "1",
			Secret: "11",
			Domain: "http://localhost",
		})
		manager.MapClientStorage(clientStore)

		tgr := &oauth2.TokenGenerateRequest{
			ClientID:    "1",
			UserID:      "123456",
			RedirectURI: "http://localhost/oauth2",
			Scope:       "all",
		}

		t.Run("GetClient test", func(t *testing.T) {
			cli, err := manager.GetClient(ctx, "1")
			if err != nil {
				t.Fatalf("Failed to get client: %v", err)
			}
			if cli.GetSecret() != "11" {
				t.Fatalf("Expected secret: %s, got: %s", "11", cli.GetSecret())
			}
		})

		t.Run("Token test", func(t *testing.T) {
			testManager(t, tgr, manager)
		})

		t.Run("zero expiration access token test", func(t *testing.T) {
			testZeroAccessExpirationManager(t, tgr, manager)
			testCannotRequestZeroExpirationAccessTokens(t, tgr, manager)
		})

		t.Run("zero expiration refresh token test", func(t *testing.T) {
			testZeroRefreshExpirationManager(t, tgr, manager)
		})
	})
}

func testManager(t *testing.T, tgr *oauth2.TokenGenerateRequest, manager oauth2.Manager) {
	ctx := context.Background()
	cti, err := manager.GenerateAuthToken(ctx, oauth2.Code, tgr)
	if err != nil {
		t.Fatalf("Failed to generate auth token: %v", err)
	}

	code := cti.GetCode()
	if code == "" {
		t.Fatalf("Expected code, got empty")
	}

	atParams := &oauth2.TokenGenerateRequest{
		ClientID:     tgr.ClientID,
		ClientSecret: "11",
		RedirectURI:  tgr.RedirectURI,
		Code:         code,
	}
	ati, err := manager.GenerateAccessToken(ctx, oauth2.AuthorizationCode, atParams)
	if err != nil {
		t.Fatalf("Failed to generate access token: %v", err)
	}

	accessToken, refreshToken := ati.GetAccess(), ati.GetRefresh()
	if accessToken == "" {
		t.Fatalf("Expected access token, got empty")
	}
	if refreshToken == "" {
		t.Fatalf("Expected refresh token, got empty")
	}

	ainfo, err := manager.LoadAccessToken(ctx, accessToken)
	if err != nil {
		t.Fatalf("Failed to load access token: %v", err)
	}
	if ainfo.GetClientID() != atParams.ClientID {
		t.Fatalf("Expected client ID: %s, got: %s", atParams.ClientID, ainfo.GetClientID())
	}

	arinfo, err := manager.LoadRefreshToken(ctx, accessToken)
	if err == nil {
		t.Fatalf("Expected error, got nil")
	}
	if arinfo != nil {
		t.Fatalf("Expected nil, got: %v", arinfo)
	}

	rainfo, err := manager.LoadAccessToken(ctx, refreshToken)
	if err == nil {
		t.Fatalf("Expected error, got nil")
	}
	if rainfo != nil {
		t.Fatalf("Expected nil, got: %v", rainfo)
	}

	rinfo, err := manager.LoadRefreshToken(ctx, refreshToken)
	if err != nil {
		t.Fatalf("Failed to load refresh token: %v", err)
	}
	if rinfo == nil {
		t.Fatalf("Expected token info, got nil")
	}
	if rinfo.GetClientID() != atParams.ClientID {
		t.Fatalf("Expected client ID: %s, got: %s", atParams.ClientID, rinfo.GetClientID())
	}

	refreshParams := &oauth2.TokenGenerateRequest{
		Refresh: refreshToken,
		Scope:   "owner",
	}
	rti, err := manager.RefreshAccessToken(ctx, refreshParams)
	if err != nil {
		t.Fatalf("Failed to refresh access token: %v", err)
	}

	refreshAT := rti.GetAccess()
	if refreshAT == "" {
		t.Fatalf("Expected refresh access token, got empty")
	}

	_, err = manager.LoadAccessToken(ctx, accessToken)
	if err == nil {
		t.Fatalf("Expected error, got nil")
	}

	refreshAInfo, err := manager.LoadAccessToken(ctx, refreshAT)
	if err != nil {
		t.Fatalf("Failed to load access token: %v", err)
	}
	if refreshAInfo == nil {
		t.Fatalf("Expected token info, got nil")
	}
	if refreshAInfo.GetScope() != "owner" {
		t.Fatalf("Expected scope: %s, got: %s", "owner", refreshAInfo.GetScope())
	}

	err = manager.RemoveAccessToken(ctx, refreshAT)
	if err != nil {
		t.Fatalf("Failed to remove access token: %v", err)
	}

	_, err = manager.LoadAccessToken(ctx, refreshAT)
	if err == nil {
		t.Fatalf("Expected error, got nil")
	}

	err = manager.RemoveRefreshToken(ctx, refreshToken)
	if err != nil {
		t.Fatalf("Failed to remove refresh token: %v", err)
	}

	_, err = manager.LoadRefreshToken(ctx, refreshToken)
	if err == nil {
		t.Fatalf("Expected error, got nil")
	}
}

func testZeroAccessExpirationManager(t *testing.T, tgr *oauth2.TokenGenerateRequest, manager oauth2.Manager) {
	ctx := context.Background()
	config := manage.Config{
		AccessTokenExp:    0, // Set explicitly as we're testing 0 (no) expiration
		IsGenerateRefresh: true,
	}
	m, ok := manager.(*manage.Manager)
	if !ok {
		t.Fatalf("Failed to cast manager to *manage.Manager")
	}
	m.SetAuthorizeCodeTokenCfg(&config)

	cti, err := manager.GenerateAuthToken(ctx, oauth2.Code, tgr)
	if err != nil {
		t.Fatalf("Failed to generate auth token: %v", err)
	}

	code := cti.GetCode()
	if code == "" {
		t.Fatalf("Expected code, got empty")
	}

	atParams := &oauth2.TokenGenerateRequest{
		ClientID:     tgr.ClientID,
		ClientSecret: "11",
		RedirectURI:  tgr.RedirectURI,
		Code:         code,
	}
	ati, err := manager.GenerateAccessToken(ctx, oauth2.AuthorizationCode, atParams)
	if err != nil {
		t.Fatalf("Failed to generate access token: %v", err)
	}

	accessToken, refreshToken := ati.GetAccess(), ati.GetRefresh()
	if accessToken == "" {
		t.Fatalf("Expected access token, got empty")
	}
	if refreshToken == "" {
		t.Fatalf("Expected refresh token, got empty")
	}

	tokenInfo, err := manager.LoadAccessToken(ctx, accessToken)
	if err != nil {
		t.Fatalf("Failed to load access token: %v", err)
	}
	if tokenInfo == nil {
		t.Fatalf("Expected token info, got nil")
	}
	if tokenInfo.GetAccess() != accessToken {
		t.Fatalf("Expected access token: %s, got: %s", accessToken, tokenInfo.GetAccess())
	}
	if tokenInfo.GetAccessExpiresIn() != 0 {
		t.Fatalf("Expected access expires in: %d, got: %d", 0, tokenInfo.GetAccessExpiresIn())
	}
}

func testCannotRequestZeroExpirationAccessTokens(t *testing.T, tgr *oauth2.TokenGenerateRequest, manager oauth2.Manager) {
	ctx := context.Background()
	config := manage.Config{
		AccessTokenExp: time.Hour * 5,
	}
	m, ok := manager.(*manage.Manager)
	if !ok {
		t.Fatalf("Failed to cast manager to *manage.Manager")
	}
	m.SetAuthorizeCodeTokenCfg(&config)

	cti, err := manager.GenerateAuthToken(ctx, oauth2.Code, tgr)
	if err != nil {
		t.Fatalf("Failed to generate auth token: %v", err)
	}

	code := cti.GetCode()
	if code == "" {
		t.Fatalf("Expected code, got empty")
	}

	atParams := &oauth2.TokenGenerateRequest{
		ClientID:       tgr.ClientID,
		ClientSecret:   "11",
		RedirectURI:    tgr.RedirectURI,
		AccessTokenExp: 0, // requesting token without expiration
		Code:           code,
	}
	ati, err := manager.GenerateAccessToken(ctx, oauth2.AuthorizationCode, atParams)
	if err != nil {
		t.Fatalf("Failed to generate access token: %v", err)
	}

	accessToken := ati.GetAccess()
	if accessToken == "" {
		t.Fatalf("Expected access token, got empty")
	}
	if ati.GetAccessExpiresIn() != time.Hour*5 {
		t.Fatalf("Expected access expires in: %d, got: %d", time.Hour*5, ati.GetAccessExpiresIn())
	}
}

func testZeroRefreshExpirationManager(t *testing.T, tgr *oauth2.TokenGenerateRequest, manager oauth2.Manager) {
	ctx := context.Background()
	config := manage.Config{
		RefreshTokenExp:   0, // Set explicitly as we're testing 0 (no) expiration
		IsGenerateRefresh: true,
	}
	m, ok := manager.(*manage.Manager)
	if !ok {
		t.Fatalf("Failed to cast manager to *manage.Manager")
	}
	m.SetAuthorizeCodeTokenCfg(&config)

	cti, err := manager.GenerateAuthToken(ctx, oauth2.Code, tgr)
	if err != nil {
		t.Fatalf("Failed to generate auth token: %v", err)
	}

	code := cti.GetCode()
	if code == "" {
		t.Fatalf("Expected code, got empty")
	}

	atParams := &oauth2.TokenGenerateRequest{
		ClientID:       tgr.ClientID,
		ClientSecret:   "11",
		RedirectURI:    tgr.RedirectURI,
		AccessTokenExp: time.Hour,
		Code:           code,
	}
	ati, err := manager.GenerateAccessToken(ctx, oauth2.AuthorizationCode, atParams)
	if err != nil {
		t.Fatalf("Failed to generate access token: %v", err)
	}

	accessToken, refreshToken := ati.GetAccess(), ati.GetRefresh()
	if accessToken == "" {
		t.Fatalf("Expected access token, got empty")
	}
	if refreshToken == "" {
		t.Fatalf("Expected refresh token, got empty")
	}

	tokenInfo, err := manager.LoadRefreshToken(ctx, refreshToken)
	if err != nil {
		t.Fatalf("Failed to load refresh token: %v", err)
	}
	if tokenInfo == nil {
		t.Fatalf("Expected token info, got nil")
	}
	if tokenInfo.GetRefresh() != refreshToken {
		t.Fatalf("Expected refresh token: %s, got: %s", refreshToken, tokenInfo.GetRefresh())
	}
	if tokenInfo.GetRefreshExpiresIn() != 0 {
		t.Fatalf("Expected refresh expires in: %d, got: %d", 0, tokenInfo.GetRefreshExpiresIn())
	}
}
