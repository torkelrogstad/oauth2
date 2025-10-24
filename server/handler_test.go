package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4/errors"
)

func TestRefreshTokenFormResolveHandler(t *testing.T) {
	t.Run("Correct Request", func(t *testing.T) {
		f := url.Values{}
		f.Add("refresh_token", "test_token")

		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		token, err := RefreshTokenFormResolveHandler(r)
		if err != nil {
			t.Fatalf("Failed to resolve refresh token: %v", err)
		}
		if token != "test_token" {
			t.Fatalf("Invalid refresh token: %s", token)
		}
	})

	t.Run("Missing Refresh Token", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		token, err := RefreshTokenFormResolveHandler(r)
		if err != errors.ErrInvalidRequest {
			t.Fatalf("Expected error: %v", errors.ErrInvalidRequest)
		}
		if token != "" {
			t.Fatalf("Expected empty token, got: %s", token)
		}
	})
}

func TestRefreshTokenCookieResolveHandler(t *testing.T) {
	t.Run("Correct Request", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{
			Name:     "refresh_token",
			Value:    "test_token",
			HttpOnly: true,
			Path:     "/",
			Domain:   ".example.com",
			Expires:  time.Now().Add(time.Hour),
		})

		token, err := RefreshTokenCookieResolveHandler(r)
		if err != nil {
			t.Fatalf("Failed to resolve refresh token: %v", err)
		}
		if token != "test_token" {
			t.Fatalf("Invalid refresh token: %s", token)
		}
	})

	t.Run("Missing Refresh Token", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		token, err := RefreshTokenCookieResolveHandler(r)
		if err != errors.ErrInvalidRequest {
			t.Fatalf("Expected error: %v", errors.ErrInvalidRequest)
		}
		if token != "" {
			t.Fatalf("Expected empty token, got: %s", token)
		}
	})
}

func TestAccessTokenDefaultHandler(t *testing.T) {
	t.Run("Request Has Header", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Add("Authorization", "Bearer test_token")

		token, ok := AccessTokenDefaultResolveHandler(r)
		if !ok {
			t.Fatalf("Expected true, got false")
		}
		if token != "test_token" {
			t.Fatalf("Invalid token: %s", token)
		}
	})

	t.Run("Request Has FormValue", func(t *testing.T) {
		f := url.Values{}
		f.Add("access_token", "test_token")
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		token, ok := AccessTokenDefaultResolveHandler(r)
		if !ok {
			t.Fatalf("Expected true, got false")
		}
		if token != "test_token" {
			t.Fatalf("Invalid token: %s", token)
		}
	})

	t.Run("Request Has Nothing", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)

		token, ok := AccessTokenDefaultResolveHandler(r)
		if ok {
			t.Fatalf("Expected true, got false")
		}
		if token != "" {
			t.Fatalf("Expected empty token, got: %s", token)
		}
	})
}

func TestAccessTokenCookieHandler(t *testing.T) {
	t.Run("Request Has Cookie", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{
			Name:     "access_token",
			Value:    "test_token",
			HttpOnly: true,
			Path:     "/",
			Domain:   ".example.com",
			Expires:  time.Now().Add(time.Hour),
		})

		token, ok := AccessTokenCookieResolveHandler(r)
		if !ok {
			t.Fatalf("Expected true, got false")
		}
		if token != "test_token" {
			t.Fatalf("Invalid token: %s", token)
		}
	})

	t.Run("Request Has No Cookie", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)

		token, ok := AccessTokenCookieResolveHandler(r)
		if ok {
			t.Fatalf("Expected true, got false")
		}
		if token != "" {
			t.Fatalf("Expected empty token, got: %s", token)
		}
	})
}
