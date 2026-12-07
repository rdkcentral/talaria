// SPDX-FileCopyrightText: 2017 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/rdkcentral/bascule"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubTokenType struct {
	principal string
	typeName  string
}

func (stt stubTokenType) Principal() string {
	return stt.principal
}

func TestNonEmptyPrincipalValidator(t *testing.T) {
	tests := []struct {
		description string
		token       bascule.Token
		expectedErr bool
	}{
		{
			description: "Success",
			token:       stubTokenType{principal: "principal-1"},
		},
		{
			description: "Empty Principal",
			token:       stubTokenType{principal: ""},
			expectedErr: true,
		},
		{
			description: "Nil Token",
			token:       nil,
			expectedErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			err := nonEmptyPrincipalValidator(tc.token)
			if tc.expectedErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidJWTTokenTypeValidator(t *testing.T) {
	tests := []struct {
		description string
		token       bascule.Token
		expectedErr bool
	}{
		{
			description: "Success",
			token:       stubTokenType{principal: "principal-1"},
		},
		{
			description: "Nil Token",
			token:       nil,
			expectedErr: true,
		},
		{
			description: "Empty Principal",
			token:       stubTokenType{principal: ""},
			expectedErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			err := validJWTTokenTypeValidator(tc.token)
			if tc.expectedErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestBasicAllowedTokenParser(t *testing.T) {
	tests := []struct {
		description       string
		allowed           map[string]string
		user              string
		password          string
		expectedErr       bool
		expectedPrincipal string
	}{
		{
			description:       "Success",
			allowed:           map[string]string{"user1": "pass1"},
			user:              "user1",
			password:          "pass1",
			expectedPrincipal: "user1",
		},
		{
			description: "User Not Allowed",
			allowed:     map[string]string{"user1": "pass1"},
			user:        "user2",
			password:    "pass1",
			expectedErr: true,
		},
		{
			description: "Wrong Password",
			allowed:     map[string]string{"user1": "pass1"},
			user:        "user1",
			password:    "wrong",
			expectedErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			creds := tc.user + ":" + tc.password
			encoded := base64.StdEncoding.EncodeToString([]byte(creds))

			parser := basicAllowedTokenParser{allowed: tc.allowed}
			token, err := parser.Parse(context.Background(), encoded)

			if tc.expectedErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.expectedPrincipal, token.Principal())
			}
		})
	}
}
