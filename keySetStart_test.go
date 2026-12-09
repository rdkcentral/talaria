// SPDX-FileCopyrightText: 2026 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rdkcentral/clortho"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// TestBuildKeyProviderStartsKeySets serves a key set and checks that a token
// signed with one of its keys verifies.  A KeySetProvider that is never
// started never fetches, so without the Start call this times out.
func TestBuildKeyProviderStartsKeySets(t *testing.T) {
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	private, err := jwk.Import[jwk.Key](raw)
	require.NoError(t, err)
	require.NoError(t, private.Set(jwk.KeyIDKey, "k1"))

	public, err := jwk.PublicKeyOf(private)
	require.NoError(t, err)

	set := jwk.NewSet()
	require.NoError(t, set.AddKey(public))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	defer server.Close()

	kp, stop, err := buildKeyProvider(clorthoConfig{
		KeySets: []clortho.KeySetConfig{{Sources: []clortho.RefreshSource{{URI: server.URL}}}},
	})
	require.NoError(t, err)

	tok, err := jwt.NewBuilder().Subject("device").Expiration(time.Now().Add(time.Hour)).Build()
	require.NoError(t, err)

	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, "k1"))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), private, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)

	assert.Eventually(t, func() bool {
		_, err := jwt.Parse(signed, jwt.WithKeyProvider(kp))
		return err == nil
	}, 5*time.Second, 20*time.Millisecond, "the key set was never fetched")

	require.NoError(t, stop(context.Background()))
}

// TestBuildUserPassMapLogsNoCredentials checks that bad basic auth keys are
// reported without their content, and good ones are not logged at all.
func TestBuildUserPassMapLogsNoCredentials(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)

	good := base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t-a"))
	noColon := base64.StdEncoding.EncodeToString([]byte("bobs3cr3t-b"))
	notBase64 := "s3cr3t-c!!"

	userPass := buildUserPassMap(zap.New(core), []string{good, noColon, notBase64})
	assert.Equal(t, map[string]string{"alice": "s3cr3t-a"}, userPass)

	require.Equal(t, 2, logs.Len())
	for _, entry := range logs.All() {
		encoded, err := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()).EncodeEntry(entry.Entry, entry.Context)
		require.NoError(t, err)
		assert.NotContains(t, encoded.String(), "s3cr3t")
		assert.NotContains(t, encoded.String(), good)
		assert.NotContains(t, encoded.String(), noColon)
	}
}
