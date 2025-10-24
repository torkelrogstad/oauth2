package generates_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/generates"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/golang-jwt/jwt/v5"
)

func TestJWTAccess(t *testing.T) {
	data := &oauth2.GenerateBasic{
		Client: &models.Client{
			ID:     "123456",
			Secret: "123456",
		},
		UserID: "000000",
		TokenInfo: &models.Token{
			AccessCreateAt:  time.Now(),
			AccessExpiresIn: time.Second * 120,
		},
	}

	gen := generates.NewJWTAccessGenerate("", []byte("00000000"), jwt.SigningMethodHS512)
	access, refresh, err := gen.Token(context.Background(), data, true)
	if err != nil {
		t.Fatalf("Failed to generate JWT access token: %v", err)
	}
	if access == "" {
		t.Fatalf("Access token is empty")
	}
	if refresh == "" {
		t.Fatalf("Refresh token is empty")
	}

	token, err := jwt.ParseWithClaims(access, &generates.JWTAccessClaims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("parse error")
		}
		return []byte("00000000"), nil
	})
	if err != nil {
		t.Fatalf("Failed to parse JWT access token: %v", err)
	}

	claims, ok := token.Claims.(*generates.JWTAccessClaims)
	if !ok {
		t.Fatalf("Failed to get JWT access token claims")
	}
	if !token.Valid {
		t.Fatalf("Invalid JWT access token")
	}
	aud, err := claims.GetAudience()
	if err != nil {
		t.Fatalf("Failed to get JWT access token audience: %v", err)
	}
	if len(aud) != 1 {
		t.Fatalf("Invalid JWT access token audience")
	}
	if aud[0] != "123456" {
		t.Fatalf("Invalid JWT access token audience")
	}
	if claims.Subject != "000000" {
		t.Fatalf("Invalid JWT access token subject")
	}
}
