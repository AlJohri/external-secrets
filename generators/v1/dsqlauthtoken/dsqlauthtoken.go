/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package dsqlauthtoken provides functionality for generating Aurora DSQL IAM authentication tokens.
package dsqlauthtoken

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dsql/auth"
	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	genv1alpha1 "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
	awsauth "github.com/external-secrets/external-secrets/providers/v1/aws/auth"
)

// Aurora DSQL always listens on the standard PostgreSQL port; it is not configurable.
const dsqlPort = 5432

const (
	errNoSpec      = "no config spec provided"
	errParseSpec   = "unable to parse spec: %w"
	errCreateSess  = "unable to create aws session: %w"
	errGenerateTok = "unable to generate dsql auth token: %w"
)

// tokenFunc signs a DSQL auth token. Injected so tests do not need AWS credentials.
type tokenFunc func(ctx context.Context, hostname, region string, creds aws.CredentialsProvider, expiresIn time.Duration) (string, error)

// tokenSelector picks the signer for the requested database role. The admin role
// and every other role are signed with different signing IDs, which is what makes
// them separate IAM actions.
type tokenSelector func(admin bool) tokenFunc

// Generator implements Aurora DSQL IAM authentication token generation.
type Generator struct{}

// Generate creates an Aurora DSQL IAM authentication token.
func (g *Generator) Generate(ctx context.Context, jsonSpec *apiextensions.JSON, kube client.Client, namespace string) (map[string][]byte, genv1alpha1.GeneratorProviderState, error) {
	return g.generate(ctx, jsonSpec, kube, namespace, defaultTokenSelector)
}

// Cleanup performs any necessary cleanup after token generation.
func (g *Generator) Cleanup(_ context.Context, _ *apiextensions.JSON, _ genv1alpha1.GeneratorProviderState, _ client.Client, _ string) error {
	return nil
}

func (g *Generator) generate(
	ctx context.Context,
	jsonSpec *apiextensions.JSON,
	kube client.Client,
	namespace string,
	selectToken tokenSelector,
) (map[string][]byte, genv1alpha1.GeneratorProviderState, error) {
	if jsonSpec == nil {
		return nil, nil, errors.New(errNoSpec)
	}
	res, err := parseSpec(jsonSpec.Raw)
	if err != nil {
		return nil, nil, fmt.Errorf(errParseSpec, err)
	}
	cfg, err := awsauth.NewGeneratorSession(
		ctx,
		esv1.AWSAuth{
			SecretRef: (*esv1.AWSAuthSecretRef)(res.Spec.Auth.SecretRef),
			JWTAuth:   (*esv1.AWSJWTAuth)(res.Spec.Auth.JWTAuth),
		},
		res.Spec.Role,
		res.Spec.Region,
		kube,
		namespace,
		awsauth.DefaultSTSProvider,
		awsauth.DefaultJWTProvider)
	if err != nil {
		return nil, nil, fmt.Errorf(errCreateSess, err)
	}

	expiresIn := time.Duration(res.Spec.ExpiresIn) * time.Second
	token, err := selectToken(res.Spec.Admin)(ctx, res.Spec.Hostname, res.Spec.Region, cfg.Credentials, expiresIn)
	if err != nil {
		return nil, nil, fmt.Errorf(errGenerateTok, err)
	}

	// expires_at is the requested lifetime, which is an upper bound: the token is
	// a presigned request and dies with the credentials that signed it if those
	// expire sooner.
	return map[string][]byte{
		"password":   []byte(token),
		"hostname":   []byte(res.Spec.Hostname),
		"port":       []byte(strconv.Itoa(dsqlPort)),
		"endpoint":   []byte(fmt.Sprintf("%s:%d", res.Spec.Hostname, dsqlPort)),
		"expires_at": []byte(time.Now().UTC().Add(expiresIn).Format(time.RFC3339)),
	}, nil, nil
}

func defaultTokenSelector(admin bool) tokenFunc {
	if admin {
		return generateAdminToken
	}
	return generateToken
}

func generateToken(ctx context.Context, hostname, region string, creds aws.CredentialsProvider, expiresIn time.Duration) (string, error) {
	return auth.GenerateDbConnectAuthToken(ctx, hostname, region, creds, func(o *auth.TokenOptions) {
		o.ExpiresIn = expiresIn
	})
}

func generateAdminToken(ctx context.Context, hostname, region string, creds aws.CredentialsProvider, expiresIn time.Duration) (string, error) {
	return auth.GenerateDBConnectAdminAuthToken(ctx, hostname, region, creds, func(o *auth.TokenOptions) {
		o.ExpiresIn = expiresIn
	})
}

func parseSpec(data []byte) (*genv1alpha1.DSQLAuthToken, error) {
	var spec genv1alpha1.DSQLAuthToken
	err := yaml.Unmarshal(data, &spec)
	return &spec, err
}

// NewGenerator creates a new Generator instance.
func NewGenerator() genv1alpha1.Generator {
	return &Generator{}
}

// Kind returns the generator kind.
func Kind() string {
	return string(genv1alpha1.GeneratorKindDSQLAuthToken)
}
