// SPDX-FileCopyrightText: 2017 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/subtle"
	"errors"

	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/bascule/basculehttp"
)

func nonEmptyPrincipalValidator(token bascule.Token) error {
	if token == nil || token.Principal() == "" {
		return errors.New("empty token principal")
	}
	return nil
}

func validJWTTokenTypeValidator(token bascule.Token) error {
	// basculejwt tokens satisfy the bascule.Token interface
	// Just check that the token exists and has a principal
	if token == nil || token.Principal() == "" {
		return errors.New("unexpected token type")
	}
	return nil
}

// noSuchUserStandIn is compared against when the user name is not configured.
// It contains a NUL, which no configured password does.
const noSuchUserStandIn = "\x00 no such user"

type basicAllowedTokenParser struct {
	allowed map[string]string
}

func (batp basicAllowedTokenParser) Parse(ctx context.Context, raw string) (bascule.Token, error) {
	token, err := (basculehttp.BasicTokenParser{}).Parse(ctx, raw)
	if err != nil {
		return nil, err
	}

	var basicToken basculehttp.BasicToken
	if !bascule.TokenAs(token, &basicToken) {
		return nil, bascule.ErrInvalidCredentials
	}

	// Compare in constant time, and against a stand-in for an unknown user, so
	// that the time taken reveals neither the password nor which users exist.
	expectedPassword, known := batp.allowed[basicToken.UserName()]
	if !known {
		expectedPassword = noSuchUserStandIn
	}

	if subtle.ConstantTimeCompare([]byte(basicToken.Password()), []byte(expectedPassword)) != 1 || !known {
		return nil, bascule.ErrBadCredentials
	}

	return token, nil
}
