// SPDX-FileCopyrightText: 2017 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/gorilla/mux"
	"github.com/justinas/alice"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rdkcentral/bascule"
	"github.com/rdkcentral/bascule/basculehttp"
	"github.com/rdkcentral/bascule/basculejwt"
	"github.com/rdkcentral/clortho"
	"github.com/rdkcentral/touchstone"
	"github.com/spf13/viper"
	"go.uber.org/multierr"
	"go.uber.org/zap"

	"github.com/rdkcentral/webpa-common/v2/device"
	//nolint:staticcheck
	"github.com/rdkcentral/webpa-common/v2/service"
	"github.com/rdkcentral/webpa-common/v2/service/accessor"
	"github.com/rdkcentral/webpa-common/v2/service/servicehttp"
	"github.com/rdkcentral/webpa-common/v2/xhttp"
	"github.com/rdkcentral/webpa-common/v2/xhttp/xfilter"
	"github.com/rdkcentral/webpa-common/v2/xhttp/xtimeout"
	"github.com/rdkcentral/wrp-go/v3/wrphttp"
)

const (
	baseURI = "/api"

	// TODO: Should this change for talaria 2.0?
	version = "v3"
	v2      = "v2"

	DefaultKeyID = "current"

	DefaultInboundTimeout time.Duration = 120 * time.Second
)

// Paths to configuration values for convenience and protection against typos.
const (
	// JWTValidatorConfigKey is the path to the JWT
	// validator config for device registration endpoints.
	JWTValidatorConfigKey = "jwtValidator"

	// DeviceAccessCheckConfigKey is the path to the validator config for
	// restricting API access to devices based on known device metadata and credentials
	// presented by API consumers.
	DeviceAccessCheckConfigKey = "deviceAccessCheck"

	// ServiceBasicAuthConfigKey is the path to the list of accepted basic auth keys
	// for the API endpoints (note: does not include device registration).
	ServiceBasicAuthConfigKey = "inbound.authKey"

	// InboundTimeoutConfigKey is the path to the request timeout duration for
	// requests inbound to devices connected to talaria.
	InboundTimeoutConfigKey = "inbound.timeout"

	// RehasherServicesConfigKey is the path to the services for whose events talaria's
	// rehasher should listen to.
	RehasherServicesConfigKey = "device.rehasher.services"

	// FailOpenConfigKey is the path to the fail open boolean which will determine
	// which route to take when a device tries to connect to talaria
	FailOpenConfigKey = "failOpen"
)

// NoOpConstructor provides a transparent way for constructors that make up
// our middleware chains to work out of the box even without configuration
// such as authentication layers
var NoOpConstructor = func(h http.Handler) http.Handler { return h }

// clorthoHTTPClientConfig configures the HTTP client used to fetch keys.
type clorthoHTTPClientConfig struct {
	// ClientTimeout bounds a whole exchange with a key server, including
	// reading the body.  Defaults to 30s.
	ClientTimeout time.Duration

	// NetDialerTimeout bounds connection establishment.  Defaults to 5s.
	NetDialerTimeout time.Duration
}

// clorthoConfig wraps clortho provider configurations with an HTTP client.
type clorthoConfig struct {
	// Client configures the HTTP client given to every http or https key source
	Client clorthoHTTPClientConfig

	// PerKeys are per-key providers to build from config
	PerKeys []clortho.PerKeyConfig `json:"perKeys"`

	// KeySets are key set providers to build from config
	KeySets []clortho.KeySetConfig `json:"keySets"`

	// Fixed are fixed key providers to build from config
	Fixed []clortho.FixedKeyConfig `json:"fixed"`
}

// JWTValidator provides a convenient way to define jwt validator through config files
type JWTValidator struct {
	// Clortho configures key providers for JWT verification
	Clortho clorthoConfig `json:"clortho"`

	// Leeway is the clock skew tolerated when checking the JWT's exp, nbf and
	// iat claims.  It must not be negative.
	Leeway time.Duration `json:"leeway"`
}

// newJWTParseOptions builds the options for parsing and verifying a JWT.
func newJWTParseOptions(keyProvider jws.KeyProvider, leeway time.Duration) ([]jwt.ParseOption, error) {
	if leeway < 0 {
		return nil, fmt.Errorf("leeway must not be negative: %s", leeway)
	}

	opts := []jwt.ParseOption{jwt.WithKeyProvider(keyProvider)}
	if leeway > 0 {
		opts = append(opts, jwt.WithAcceptableSkew(leeway))
	}

	return opts, nil
}

const (
	defaultClorthoClientTimeout = 30 * time.Second
	defaultClorthoDialerTimeout = 5 * time.Second
)

// newClorthoHTTPClient builds the HTTP client clortho uses to fetch keys.
func newClorthoHTTPClient(cfg clorthoHTTPClientConfig) *http.Client {
	clientTimeout := cfg.ClientTimeout
	if clientTimeout <= 0 {
		clientTimeout = defaultClorthoClientTimeout
	}

	dialerTimeout := cfg.NetDialerTimeout
	if dialerTimeout <= 0 {
		dialerTimeout = defaultClorthoDialerTimeout
	}

	return &http.Client{
		Timeout: clientTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout: dialerTimeout,
			}).DialContext,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
}

// isHTTPSource reports whether a key source is reached over http or https.
func isHTTPSource(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// stopKeyProviders stops the key set providers buildKeyProvider started.
type stopKeyProviders func(context.Context) error

// buildKeyProvider builds a jws.KeyProvider from the clortho configuration.
// It supports PerKey, KeySet, and Fixed providers.
//
// Every KeySetProvider is started here, since one that isn't started never
// fetches its keys.  The returned function stops them; it is never nil.
func buildKeyProvider(cfg clorthoConfig) (jws.KeyProvider, stopKeyProviders, error) {
	client := newClorthoHTTPClient(cfg.Client)

	var providers []jws.KeyProvider
	var keySets []*clortho.KeySetProvider
	var errs []error

	stop := func(ctx context.Context) error {
		stopErrs := make([]error, 0, len(keySets))
		for _, ksp := range keySets {
			stopErrs = append(stopErrs, ksp.Stop(ctx))
		}
		return multierr.Combine(stopErrs...)
	}

	// Create PerKey providers
	for _, pkcfg := range cfg.PerKeys {
		pkcfg.Client = client
		pkp, err := clortho.NewPerKeyProvider(pkcfg)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to create PerKeyProvider: %w", err))
			continue
		}
		providers = append(providers, pkp)
	}

	// Create KeySet providers
	for _, kscfg := range cfg.KeySets {
		for j, source := range kscfg.Sources {
			if isHTTPSource(source.URI) {
				kscfg.Sources[j].Client = client
			}
		}
		ksp, err := clortho.NewKeySetProvider(kscfg)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to create KeySetProvider: %w", err))
			continue
		}

		if err := ksp.Start(context.Background()); err != nil {
			errs = append(errs, fmt.Errorf("failed to start KeySetProvider: %w", err))
			continue
		}

		keySets = append(keySets, ksp)
		providers = append(providers, ksp)
	}

	// Create Fixed providers
	for _, fcfg := range cfg.Fixed {
		fp, err := clortho.NewFixedKeyProvider(fcfg)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to create FixedKeyProvider: %w", err))
			continue
		}
		providers = append(providers, fp)
	}

	if len(errs) > 0 {
		return nil, noKeyProviders, multierr.Combine(append(errs, stop(context.Background()))...)
	}

	if len(providers) == 0 {
		return nil, noKeyProviders, errors.New("no key providers configured")
	}

	// If we have only one provider, return it directly
	if len(providers) == 1 {
		return providers[0], stop, nil
	}

	return chainKeyProvider(providers), stop, nil
}

// noKeyProviders is the stop function when there is nothing to stop.
func noKeyProviders(context.Context) error { return nil }

// chainKeyProvider consults its providers in order and uses the keys from the
// first one that has them.  It fails only when every provider fails.
type chainKeyProvider []jws.KeyProvider

var _ jws.KeyProvider = chainKeyProvider(nil)

func (c chainKeyProvider) FetchKeys(ctx context.Context, sink jws.KeySink, sig *jws.Signature, msg *jws.Message) error {
	var errs []error
	for _, p := range c {
		err := p.FetchKeys(ctx, sink, sig, msg)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}

	return multierr.Combine(errs...)
}

func authStatusCoder(request *http.Request, err error) int {
	if request != nil {
		if vars := mux.Vars(request); vars != nil && vars["version"] == v2 {
			if errors.Is(err, bascule.ErrInvalidCredentials) {
				return http.StatusBadRequest
			}

			return http.StatusForbidden
		}
	}

	switch {
	case errors.Is(err, bascule.ErrMissingCredentials):
		return http.StatusUnauthorized
	case errors.Is(err, bascule.ErrBadCredentials):
		return http.StatusUnauthorized
	case errors.Is(err, bascule.ErrInvalidCredentials):
		return http.StatusBadRequest
	case errors.Is(err, bascule.ErrUnauthorized):
		return http.StatusForbidden
	default:
		return http.StatusForbidden
	}
}

func getInboundTimeout(v *viper.Viper) time.Duration {
	if t, err := time.ParseDuration(v.GetString(InboundTimeoutConfigKey)); err == nil {
		return t
	}

	return DefaultInboundTimeout
}

// buildUserPassMap decodes base64-encoded strings of the form user:pass and write them to a map from user -> pass
//
// The values are credentials, so a bad one is reported by its position in the
// list and never by its content.
func buildUserPassMap(logger *zap.Logger, encodedBasicAuthKeys []string) (userPass map[string]string) {
	userPass = make(map[string]string)

	for i, encodedKey := range encodedBasicAuthKeys {
		decoded, err := base64.StdEncoding.DecodeString(encodedKey)
		if err != nil {
			logger.Warn("ignoring basic auth key that is not valid base64", zap.Int("index", i))
			continue
		}

		colon := bytes.IndexByte(decoded, ':')
		if colon <= 0 {
			logger.Warn("ignoring basic auth key that is not <user>:<password>", zap.Int("index", i))
			continue
		}

		userPass[string(decoded[:colon])] = string(decoded[colon+1:])
	}
	return
}

// NewPrimaryHandler builds talaria's primary handler.  The returned function
// stops what the handler started, the JWT key refreshers; call it at shutdown.
// It is never nil.
func NewPrimaryHandler(logger *zap.Logger, manager device.Manager, v *viper.Viper, a accessor.Accessor, e service.Environment,
	controlConstructor alice.Constructor, tf *touchstone.Factory, r *mux.Router) (handler http.Handler, stop stopKeyProviders, err error) {
	stop = noKeyProviders
	defer func() {
		if err != nil {
			_ = stop(context.Background())
			stop = noKeyProviders
		}
	}()

	var (
		inboundTimeout = getInboundTimeout(v)
		apiHandler     = r.PathPrefix(fmt.Sprintf("%s/{version:%s|%s}", baseURI, v2, version)).Subrouter()

		jwtAuthEnforcer   = NoOpConstructor
		basicAuthEnforcer = NoOpConstructor
	)

	if v.IsSet(JWTValidatorConfigKey) {
		var jwtVal JWTValidator
		if err := v.UnmarshalKey(JWTValidatorConfigKey, &jwtVal); err != nil {
			return nil, stop, fmt.Errorf("failed to read %s config: %w", JWTValidatorConfigKey, err)
		}

		// Build clortho key provider from configuration
		keyProvider, stopKeys, err := buildKeyProvider(jwtVal.Clortho)
		if err != nil {
			return nil, stop, fmt.Errorf("failed to build key provider: %w", err)
		}
		stop = stopKeys

		parseOpts, err := newJWTParseOptions(keyProvider, jwtVal.Leeway)
		if err != nil {
			return nil, stop, err
		}

		// Create JWT parser using basculejwt with the clortho key provider
		// This uses lestrrat-go/jwx/v4 JWT parsing internally
		jwtParser, err := basculejwt.NewTokenParser(parseOpts...)
		if err != nil {
			return nil, stop, fmt.Errorf("failed to create JWT parser: %w", err)
		}

		authParser, err := basculehttp.NewAuthorizationParser(
			basculehttp.WithScheme(basculehttp.SchemeBearer, jwtParser),
		)
		if err != nil {
			return nil, stop, errors.New("failed to create JWT authorization parser")
		}

		jwtValidators := bascule.Validators[*http.Request]{
			basculehttp.AsValidator(nonEmptyPrincipalValidator),
			basculehttp.AsValidator(validJWTTokenTypeValidator),
		}

		authenticator, err := basculehttp.NewAuthenticator(
			bascule.WithTokenParsers(authParser),
			bascule.WithValidators[*http.Request](jwtValidators...),
		)
		if err != nil {
			return nil, stop, errors.New("failed to create JWT authenticator")
		}

		jwtMiddleware, err := basculehttp.NewMiddleware(
			basculehttp.WithAuthenticator(authenticator),
			basculehttp.WithErrorStatusCoder(authStatusCoder),
		)
		if err != nil {
			return nil, stop, errors.New("failed to create JWT auth middleware")
		}

		jwtAuthEnforcer = jwtMiddleware.Then
	}

	if v.IsSet(ServiceBasicAuthConfigKey) {
		userPassMap := buildUserPassMap(logger, v.GetStringSlice(ServiceBasicAuthConfigKey))

		if len(userPassMap) > 0 {
			authParser, err := basculehttp.NewAuthorizationParser(
				basculehttp.WithScheme(basculehttp.SchemeBasic, basicAllowedTokenParser{allowed: userPassMap}),
			)
			if err != nil {
				return nil, stop, errors.New("failed to create basic authorization parser")
			}

			authenticator, err := basculehttp.NewAuthenticator(
				bascule.WithTokenParsers(authParser),
			)
			if err != nil {
				return nil, stop, errors.New("failed to create basic authenticator")
			}

			basicMiddleware, err := basculehttp.NewMiddleware(
				basculehttp.WithAuthenticator(authenticator),
				basculehttp.WithErrorStatusCoder(authStatusCoder),
			)
			if err != nil {
				return nil, stop, errors.New("failed to create basic auth middleware")
			}

			basicAuthEnforcer = basicMiddleware.Then
		}
	}

	im, err := NewInboundMeasures(tf)
	if err != nil {
		return nil, stop, fmt.Errorf("failed to create inbound measures: %w", err)
	}

	wrpRouterHandler := wrpRouterHandler(logger, manager, getLogger, im)

	if v.IsSet(DeviceAccessCheckConfigKey) {
		config := new(deviceAccessCheckConfig)

		if err := v.UnmarshalKey(DeviceAccessCheckConfigKey, config); err != nil {
			logger.Error("Could not unmarshall wrpCheck config for api access to device.")
			return nil, stop, err
		}

		inboundWRPMessageCounter, err := tf.NewCounterVec(
			prometheus.CounterOpts{
				Name: InboundWRPMessageCounter,
				Help: "Number of inbound WRP Messages successfully decoded and ready to route to device",
			},
			[]string{outcomeLabel, reasonLabel}...,
		)
		if err != nil {
			logger.Error(fmt.Sprintf("Could not create %s metric.", InboundWRPMessageCounter))
			return nil, stop, err
		}

		deviceAccessCheck, err := buildDeviceAccessCheck(config, logger, inboundWRPMessageCounter, manager)
		if err != nil {
			return nil, stop, err
		}

		logger.Info("Enabling Device Access Validator.")
		wrpRouterHandler = withDeviceAccessCheck(logger, wrpRouterHandler, deviceAccessCheck)
	}

	versionCompatibleJWTAuth := alice.New(setLogger(logger), jwtAuthEnforcer)
	versionCompatibleBasicAuth := alice.New(setLogger(logger), basicAuthEnforcer)

	apiHandler.Handle("/device/send",
		alice.New(
			xtimeout.NewConstructor(xtimeout.Options{
				Timeout: inboundTimeout,
			})).
			Extend(versionCompatibleBasicAuth).
			Then(wrphttp.NewHTTPHandler(wrpRouterHandler)),
	).Methods("POST", "PATCH")

	apiHandler.Handle("/devices",
		versionCompatibleBasicAuth.Then(&device.ListHandler{
			Logger:   logger,
			Registry: manager,
		})).Methods("GET")

	var (
		// the basic decorator chain all device connect handlers use
		deviceConnectChain = alice.New(
			setLogger(logger, header(device.DeviceNameHeader, device.DeviceNameHeader)),
			controlConstructor,
			device.UseID.FromHeader,
		)

		connectHandler = &device.ConnectHandler{
			Logger:    logger,
			Connector: manager,
		}
	)

	if a != nil && e != nil {
		// if a service discovery environment was configured, append the hash filter to enforce
		// device hashing
		deviceConnectChain.Append(
			xfilter.NewConstructor(
				xfilter.WithFilters(
					servicehttp.NewHashFilter(a, &xhttp.Error{Code: http.StatusGone}, e.IsRegistered),
				),
			),
		)
	}

	// the secured variant of the device connect handler - compatible with v2 and v3
	// default functionality is to allow for talaria to accept devices with or without authorization
	// failOpen must be set to false in config in order to require authorization from any device trying to connect
	failOpen := true
	if v.IsSet(FailOpenConfigKey) {
		err := v.UnmarshalKey(FailOpenConfigKey, &failOpen)
		if err != nil {
			logger.Error("failOpen parse failure", zap.Error(err))
			return nil, stop, errors.New("failed parsing FailOpen boolean")

		}
	}
	if failOpen {
		r.Handle(
			fmt.Sprintf("%s/{version:%s|%s}/device", baseURI, v2, version),
			deviceConnectChain.
				Extend(versionCompatibleJWTAuth).
				Append(DeviceMetadataMiddleware(getLogger)).
				Then(connectHandler),
		).HeadersRegexp("Authorization", ".*")

		// Openfail handler. Limited for devices to connect, nothing else.
		// Services wanted to interact with either sets of devices (with a themis jwt or without)
		// are ALWAYS required to basic auth.
		r.Handle(
			fmt.Sprintf("%s/{version:%s|%s}/device", baseURI, v2, version),
			deviceConnectChain.
				Append(DeviceMetadataMiddleware(getLogger)).
				Then(connectHandler),
		)
	} else {
		r.Handle(
			fmt.Sprintf("%s/{version:%s|%s}/device", baseURI, v2, version),
			deviceConnectChain.
				Extend(versionCompatibleJWTAuth).
				Append(DeviceMetadataMiddleware(getLogger)).
				Then(connectHandler),
		)
	}

	apiHandler.Handle(
		"/device/{deviceID}/stat",
		alice.New(
			device.UseID.FromPath("deviceID")).
			Extend(versionCompatibleBasicAuth).
			Then(&device.StatHandler{
				Logger:   logger,
				Registry: manager,
				Variable: "deviceID",
			}),
	).Methods("GET")

	return r, stop, nil
}

func buildDeviceAccessCheck(config *deviceAccessCheckConfig, logger *zap.Logger, counter *prometheus.CounterVec, deviceRegistry device.Registry) (deviceAccess, error) {

	if len(config.Checks) < 1 {
		logger.Error("Potential security misconfig. Include checks for deviceAccessCheck or disable it")
		return nil, errors.New("failed enabling DeviceAccessCheck")
	}

	if config.Type != "enforce" && config.Type != "monitor" {
		logger.Error("Unexpected type for deviceAccessCheck. Supported types are 'monitor' and 'enforce'")
		return nil, errors.New("failed verifying DeviceAccessCheck type")
	}

	var parsedChecks []*parsedCheck
	for _, check := range config.Checks {
		parsedCheck, err := parseDeviceAccessCheck(check)
		if err != nil {
			logger.Error("deviceAccesscheck parse failure", zap.Error(err))
			return nil, errors.New("failed parsing DeviceAccessCheck checks")
		}
		parsedChecks = append(parsedChecks, parsedCheck)
	}

	if config.Sep == "" {
		config.Sep = "."
	}

	return &talariaDeviceAccess{
		strict:             config.Type == "enforce",
		wrpMessagesCounter: counter,
		checks:             parsedChecks,
		deviceRegistry:     deviceRegistry,
		logger:             logger,
		sep:                config.Sep,
	}, nil
}
