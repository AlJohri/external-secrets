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

package dsqlauthtoken

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
)

const validSpec = `apiVersion: generators.external-secrets.io/v1alpha1
kind: DSQLAuthToken
spec:
  region: us-east-1
  hostname: abc123.dsql.us-east-1.on.aws
  expiresIn: 3600`

// recordingSelector captures which signer was chosen and what it was called with.
type recordingSelector struct {
	adminRequested bool
	hostname       string
	region         string
	expiresIn      time.Duration
	token          string
	err            error
}

func (r *recordingSelector) selector(admin bool) tokenFunc {
	r.adminRequested = admin
	return func(_ context.Context, hostname, region string, _ aws.CredentialsProvider, expiresIn time.Duration) (string, error) {
		r.hostname = hostname
		r.region = region
		r.expiresIn = expiresIn
		return r.token, r.err
	}
}

func TestGenerateRejectsNilSpec(t *testing.T) {
	g := &Generator{}
	out, state, err := g.Generate(context.Background(), nil, nil, "default")

	require.Error(t, err)
	assert.Contains(t, err.Error(), errNoSpec)
	assert.Nil(t, out)
	assert.Nil(t, state)
}

func TestGenerateRejectsMalformedSpec(t *testing.T) {
	g := &Generator{}
	rec := &recordingSelector{token: "unused"}

	out, _, err := g.generate(
		context.Background(),
		&apiextensions.JSON{Raw: []byte("this is not yaml: [")},
		nil,
		"default",
		rec.selector,
	)

	require.Error(t, err)
	assert.Nil(t, out)
}

func TestGeneratePassesSpecThroughToSigner(t *testing.T) {
	g := &Generator{}
	rec := &recordingSelector{token: "signed-token"}

	out, state, err := g.generate(
		context.Background(),
		&apiextensions.JSON{Raw: []byte(validSpec)},
		nil,
		"default",
		rec.selector,
	)

	require.NoError(t, err)
	assert.Nil(t, state, "generator is stateless, so it must not return provider state")

	assert.Equal(t, "abc123.dsql.us-east-1.on.aws", rec.hostname)
	assert.Equal(t, "us-east-1", rec.region)
	assert.Equal(t, time.Hour, rec.expiresIn)

	assert.Equal(t, []byte("signed-token"), out["password"])
	assert.Equal(t, []byte("abc123.dsql.us-east-1.on.aws"), out["hostname"])
	assert.Equal(t, []byte("5432"), out["port"])
	assert.Equal(t, []byte("abc123.dsql.us-east-1.on.aws:5432"), out["endpoint"])
}

// admin selects a different signing ID upstream, which is what makes it a
// separate IAM action, so the flag must reach the selector.
func TestGenerateSelectsAdminSigner(t *testing.T) {
	for _, tc := range []struct {
		name      string
		spec      string
		wantAdmin bool
	}{
		{name: "admin omitted", spec: validSpec, wantAdmin: false},
		{name: "admin true", spec: validSpec + "\n  admin: true", wantAdmin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &Generator{}
			rec := &recordingSelector{token: "signed-token"}

			_, _, err := g.generate(
				context.Background(),
				&apiextensions.JSON{Raw: []byte(tc.spec)},
				nil,
				"default",
				rec.selector,
			)

			require.NoError(t, err)
			assert.Equal(t, tc.wantAdmin, rec.adminRequested)
		})
	}
}

func TestGenerateExpiresAtReflectsRequestedLifetime(t *testing.T) {
	g := &Generator{}
	rec := &recordingSelector{token: "signed-token"}

	before := time.Now().UTC()
	out, _, err := g.generate(
		context.Background(),
		&apiextensions.JSON{Raw: []byte(validSpec)},
		nil,
		"default",
		rec.selector,
	)
	require.NoError(t, err)

	expiresAt, err := time.Parse(time.RFC3339, string(out["expires_at"]))
	require.NoError(t, err)
	assert.WithinDuration(t, before.Add(time.Hour), expiresAt, 5*time.Second)
}

func TestGenerateSurfacesSignerError(t *testing.T) {
	g := &Generator{}
	rec := &recordingSelector{err: errors.New("boom")}

	out, _, err := g.generate(
		context.Background(),
		&apiextensions.JSON{Raw: []byte(validSpec)},
		nil,
		"default",
		rec.selector,
	)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "boom")
	assert.Nil(t, out)
}

func TestCleanupIsNoop(t *testing.T) {
	g := &Generator{}
	assert.NoError(t, g.Cleanup(context.Background(), nil, nil, nil, "default"))
}
