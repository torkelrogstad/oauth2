package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/errors"
	"github.com/go-oauth2/oauth2/v4/manage"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/server"
	"github.com/go-oauth2/oauth2/v4/store"
)

var (
	srv          *server.Server
	tsrv         *httptest.Server
	manager      *manage.Manager
	csrv         *httptest.Server
	clientID     = "111111"
	clientSecret = "11111111"

	plainChallenge = "ThisIsAFourtyThreeCharactersLongStringThing"
	s256Challenge  = "s256tests256tests256tests256tests256tests256test"
	// sha2562 := sha256.Sum256([]byte(s256Challenge))
	// fmt.Printf(base64.URLEncoding.EncodeToString(sha2562[:]))
	s256ChallengeHash = "To2Xqv01cm16bC9Sf7KRRS8CO2SFss_HSMQOr3sdCDE="
)

func init() {
	manager = manage.NewDefaultManager()
	manager.MustTokenStorage(store.NewMemoryTokenStore())
}

func clientStore(domain string, public bool) oauth2.ClientStore {
	clientStore := store.NewClientStore()
	var secret string
	if public {
		secret = ""
	} else {
		secret = clientSecret
	}
	clientStore.Set(clientID, &models.Client{
		ID:     clientID,
		Secret: secret,
		Domain: domain,
		Public: public,
	})
	return clientStore
}

func testServer(t *testing.T, w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/authorize":
		err := srv.HandleAuthorizeRequest(w, r)
		if err != nil {
			t.Error(err)
		}
	case "/token":
		err := srv.HandleTokenRequest(w, r)
		if err != nil {
			t.Error(err)
		}
	}
}

// Helper function to make GET requests
func makeGetRequest(t *testing.T, baseURL, path string, params url.Values) *http.Response {
	u := baseURL + path
	if len(params) > 0 {
		u += "?" + params.Encode()
	}
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// Helper function to make POST requests with form data
func makePostRequest(t *testing.T, baseURL, path string, formData url.Values, username, password string) *http.Response {
	req, err := http.NewRequest("POST", baseURL+path, strings.NewReader(formData.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if username != "" {
		req.SetBasicAuth(username, password)
	}

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// Helper function to parse JSON response
func parseJSONResponse(t *testing.T, resp *http.Response) map[string]interface{} {
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("Failed to parse JSON: %v, body: %s", err, string(body))
	}
	return result
}

// Helper function to check status code
func checkStatus(t *testing.T, resp *http.Response, expectedStatus int) {
	if resp.StatusCode != expectedStatus {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("Expected status %d, got %d. Body: %s", expectedStatus, resp.StatusCode, string(body))
	}
}

func TestAuthorizeCode(t *testing.T) {
	tsrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testServer(t, w, r)
	}))
	defer tsrv.Close()

	csrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2":
			r.ParseForm()
			code, state := r.Form.Get("code"), r.Form.Get("state")
			if state != "123" {
				t.Error("unrecognized state:", state)
				return
			}

			formData := url.Values{}
			formData.Set("redirect_uri", csrv.URL+"/oauth2")
			formData.Set("code", code)
			formData.Set("grant_type", "authorization_code")
			formData.Set("client_id", clientID)

			resp := makePostRequest(t, tsrv.URL, "/token", formData, clientID, clientSecret)
			checkStatus(t, resp, http.StatusOK)

			resObj := parseJSONResponse(t, resp)
			t.Logf("%#v\n", resObj)

			accessToken, ok := resObj["access_token"].(string)
			if !ok {
				t.Fatal("access_token not found in response")
			}
			validationAccessToken(t, accessToken)
		}
	}))
	defer csrv.Close()

	manager.MapClientStorage(clientStore(csrv.URL, true))
	srv = server.NewDefaultServer(manager)
	srv.SetUserAuthorizationHandler(func(w http.ResponseWriter, r *http.Request) (userID string, err error) {
		userID = "000000"
		return
	})

	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", clientID)
	params.Set("scope", "all")
	params.Set("state", "123")
	params.Set("redirect_uri", csrv.URL+"/oauth2")

	resp := makeGetRequest(t, tsrv.URL, "/authorize", params)
	defer resp.Body.Close()
	checkStatus(t, resp, http.StatusOK)
}

func TestAuthorizeCodeWithChallengePlain(t *testing.T) {
	tsrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testServer(t, w, r)
	}))
	defer tsrv.Close()

	csrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2":
			r.ParseForm()
			code, state := r.Form.Get("code"), r.Form.Get("state")
			if state != "123" {
				t.Error("unrecognized state:", state)
				return
			}

			formData := url.Values{}
			formData.Set("redirect_uri", csrv.URL+"/oauth2")
			formData.Set("code", code)
			formData.Set("grant_type", "authorization_code")
			formData.Set("client_id", clientID)
			formData.Set("code_verifier", plainChallenge)

			resp := makePostRequest(t, tsrv.URL, "/token", formData, "", "")
			checkStatus(t, resp, http.StatusOK)

			resObj := parseJSONResponse(t, resp)
			t.Logf("%#v\n", resObj)

			accessToken, ok := resObj["access_token"].(string)
			if !ok {
				t.Fatal("access_token not found in response")
			}
			validationAccessToken(t, accessToken)
		}
	}))
	defer csrv.Close()

	manager.MapClientStorage(clientStore(csrv.URL, true))
	srv = server.NewDefaultServer(manager)
	srv.SetUserAuthorizationHandler(func(w http.ResponseWriter, r *http.Request) (userID string, err error) {
		userID = "000000"
		return
	})
	srv.SetClientInfoHandler(server.ClientFormHandler)

	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", clientID)
	params.Set("scope", "all")
	params.Set("state", "123")
	params.Set("redirect_uri", csrv.URL+"/oauth2")
	params.Set("code_challenge", plainChallenge)

	resp := makeGetRequest(t, tsrv.URL, "/authorize", params)
	defer resp.Body.Close()
	checkStatus(t, resp, http.StatusOK)
}

func TestAuthorizeCodeWithChallengeS256(t *testing.T) {
	tsrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testServer(t, w, r)
	}))
	defer tsrv.Close()

	csrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2":
			r.ParseForm()
			code, state := r.Form.Get("code"), r.Form.Get("state")
			if state != "123" {
				t.Error("unrecognized state:", state)
				return
			}

			formData := url.Values{}
			formData.Set("redirect_uri", csrv.URL+"/oauth2")
			formData.Set("code", code)
			formData.Set("grant_type", "authorization_code")
			formData.Set("client_id", clientID)
			formData.Set("code_verifier", s256Challenge)

			resp := makePostRequest(t, tsrv.URL, "/token", formData, "", "")
			checkStatus(t, resp, http.StatusOK)

			resObj := parseJSONResponse(t, resp)
			t.Logf("%#v\n", resObj)

			accessToken, ok := resObj["access_token"].(string)
			if !ok {
				t.Fatal("access_token not found in response")
			}
			validationAccessToken(t, accessToken)
		}
	}))
	defer csrv.Close()

	manager.MapClientStorage(clientStore(csrv.URL, true))
	srv = server.NewDefaultServer(manager)
	srv.SetUserAuthorizationHandler(func(w http.ResponseWriter, r *http.Request) (userID string, err error) {
		userID = "000000"
		return
	})
	srv.SetClientInfoHandler(server.ClientFormHandler)

	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", clientID)
	params.Set("scope", "all")
	params.Set("state", "123")
	params.Set("redirect_uri", csrv.URL+"/oauth2")
	params.Set("code_challenge", s256ChallengeHash)
	params.Set("code_challenge_method", "S256")

	resp := makeGetRequest(t, tsrv.URL, "/authorize", params)
	defer resp.Body.Close()
	checkStatus(t, resp, http.StatusOK)
}

func TestImplicit(t *testing.T) {
	tsrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testServer(t, w, r)
	}))
	defer tsrv.Close()

	csrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer csrv.Close()

	manager.MapClientStorage(clientStore(csrv.URL, false))
	srv = server.NewDefaultServer(manager)
	srv.SetUserAuthorizationHandler(func(w http.ResponseWriter, r *http.Request) (userID string, err error) {
		userID = "000000"
		return
	})

	params := url.Values{}
	params.Set("response_type", "token")
	params.Set("client_id", clientID)
	params.Set("scope", "all")
	params.Set("state", "123")
	params.Set("redirect_uri", csrv.URL+"/oauth2")

	resp := makeGetRequest(t, tsrv.URL, "/authorize", params)
	defer resp.Body.Close()
	checkStatus(t, resp, http.StatusOK)
}

func TestPasswordCredentials(t *testing.T) {
	tsrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testServer(t, w, r)
	}))
	defer tsrv.Close()

	manager.MapClientStorage(clientStore("", false))
	srv = server.NewDefaultServer(manager)
	srv.SetPasswordAuthorizationHandler(func(ctx context.Context, clientID, username, password string) (userID string, err error) {
		if username == "admin" && password == "123456" {
			userID = "000000"
			return
		}
		err = fmt.Errorf("user not found")
		return
	})

	formData := url.Values{}
	formData.Set("grant_type", "password")
	formData.Set("username", "admin")
	formData.Set("password", "123456")
	formData.Set("scope", "all")

	resp := makePostRequest(t, tsrv.URL, "/token", formData, clientID, clientSecret)
	checkStatus(t, resp, http.StatusOK)

	resObj := parseJSONResponse(t, resp)
	t.Logf("%#v\n", resObj)

	accessToken, ok := resObj["access_token"].(string)
	if !ok {
		t.Fatal("access_token not found in response")
	}
	validationAccessToken(t, accessToken)
}

func TestClientCredentials(t *testing.T) {
	tsrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testServer(t, w, r)
	}))
	defer tsrv.Close()

	manager.MapClientStorage(clientStore("", false))

	srv = server.NewDefaultServer(manager)
	srv.SetClientInfoHandler(server.ClientFormHandler)

	srv.SetInternalErrorHandler(func(ctx context.Context, err error) (re *errors.Response) {
		t.Log("OAuth 2.0 Error:", err.Error())
		return
	})

	srv.SetResponseErrorHandler(func(ctx context.Context, re *errors.Response) {
		t.Log("Response Error:", re.Error)
	})

	srv.SetAllowedGrantType(oauth2.ClientCredentials)
	srv.SetAllowGetAccessRequest(false)
	srv.SetExtensionFieldsHandler(func(ti oauth2.TokenInfo) (fieldsValue map[string]interface{}) {
		fieldsValue = map[string]interface{}{
			"extension": "param",
		}
		return
	})
	srv.SetAuthorizeScopeHandler(func(w http.ResponseWriter, r *http.Request) (scope string, err error) {
		return
	})
	srv.SetClientScopeHandler(func(tgr *oauth2.TokenGenerateRequest) (allowed bool, err error) {
		allowed = true
		return
	})

	formData := url.Values{}
	formData.Set("grant_type", "client_credentials")
	formData.Set("scope", "all")
	formData.Set("client_id", clientID)
	formData.Set("client_secret", clientSecret)

	resp := makePostRequest(t, tsrv.URL, "/token", formData, "", "")
	checkStatus(t, resp, http.StatusOK)

	resObj := parseJSONResponse(t, resp)
	t.Logf("%#v\n", resObj)

	accessToken, ok := resObj["access_token"].(string)
	if !ok {
		t.Fatal("access_token not found in response")
	}
	validationAccessToken(t, accessToken)
}

func TestRefreshing(t *testing.T) {
	tsrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testServer(t, w, r)
	}))
	defer tsrv.Close()

	csrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2":
			r.ParseForm()
			code, state := r.Form.Get("code"), r.Form.Get("state")
			if state != "123" {
				t.Error("unrecognized state:", state)
				return
			}

			// First request: exchange code for token
			formData := url.Values{}
			formData.Set("redirect_uri", csrv.URL+"/oauth2")
			formData.Set("code", code)
			formData.Set("grant_type", "authorization_code")
			formData.Set("client_id", clientID)

			resp := makePostRequest(t, tsrv.URL, "/token", formData, clientID, clientSecret)
			checkStatus(t, resp, http.StatusOK)

			jresObj := parseJSONResponse(t, resp)
			t.Logf("%#v\n", jresObj)

			accessToken, ok := jresObj["access_token"].(string)
			if !ok {
				t.Fatal("access_token not found in response")
			}
			validationAccessToken(t, accessToken)

			// Second request: refresh the token
			refreshToken, ok := jresObj["refresh_token"].(string)
			if !ok {
				t.Fatal("refresh_token not found in response")
			}

			refreshFormData := url.Values{}
			refreshFormData.Set("grant_type", "refresh_token")
			refreshFormData.Set("scope", "one")
			refreshFormData.Set("refresh_token", refreshToken)

			refreshResp := makePostRequest(t, tsrv.URL, "/token", refreshFormData, clientID, clientSecret)
			checkStatus(t, refreshResp, http.StatusOK)

			resObj := parseJSONResponse(t, refreshResp)
			t.Logf("%#v\n", resObj)

			newAccessToken, ok := resObj["access_token"].(string)
			if !ok {
				t.Fatal("access_token not found in refresh response")
			}
			validationAccessToken(t, newAccessToken)
		}
	}))
	defer csrv.Close()

	manager.MapClientStorage(clientStore(csrv.URL, true))
	srv = server.NewDefaultServer(manager)
	srv.SetUserAuthorizationHandler(func(w http.ResponseWriter, r *http.Request) (userID string, err error) {
		userID = "000000"
		return
	})

	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", clientID)
	params.Set("scope", "all")
	params.Set("state", "123")
	params.Set("redirect_uri", csrv.URL+"/oauth2")

	resp := makeGetRequest(t, tsrv.URL, "/authorize", params)
	defer resp.Body.Close()
	checkStatus(t, resp, http.StatusOK)
}

// validation access token
func validationAccessToken(t *testing.T, accessToken string) {
	req := httptest.NewRequest("GET", "http://example.com", nil)

	req.Header.Set("Authorization", "Bearer "+accessToken)

	ti, err := srv.ValidationBearerToken(req)
	if err != nil {
		t.Error(err.Error())
		return
	}
	if ti.GetClientID() != clientID {
		t.Error("invalid access token")
	}
}
