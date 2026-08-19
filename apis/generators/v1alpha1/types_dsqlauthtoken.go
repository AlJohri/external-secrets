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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DSQLAuthTokenSpec controls the behavior of the dsqlauthtoken generator.
type DSQLAuthTokenSpec struct {
	// Region specifies the region of the Aurora DSQL cluster.
	Region string `json:"region"`

	// Hostname is the cluster endpoint, e.g. `abc123.dsql.us-east-1.on.aws`.
	// +kubebuilder:validation:MinLength=1
	Hostname string `json:"hostname"`

	// Auth defines how to authenticate with AWS
	// +optional
	Auth AWSAuth `json:"auth,omitempty"`

	// You can assume a role before making calls to the
	// desired AWS service.
	// +optional
	Role string `json:"role,omitempty"`

	// Admin requests a token for the built-in `admin` database role, which
	// requires the dsql:DbConnectAdmin action. Any other database role uses
	// dsql:DbConnect.
	// +optional
	Admin bool `json:"admin,omitempty"`

	// ExpiresIn is how long the generated token stays valid, in seconds.
	// Aurora DSQL rejects a token whose lifetime reaches one week.
	//
	// The token is a presigned request, so it also stops working once the
	// credentials that signed it expire, whichever comes first. Under IRSA or
	// EKS Pod Identity that credential is usually the binding limit, so keep
	// the ExternalSecret refreshInterval below the credential lifetime rather
	// than below this value.
	// +kubebuilder:default=900
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=604799
	// +optional
	ExpiresIn int64 `json:"expiresIn,omitempty"`
}

// DSQLAuthToken Generates an Aurora DSQL IAM authentication token.
// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:metadata:labels="external-secrets.io/component=controller"
// +kubebuilder:resource:scope=Namespaced,categories={external-secrets, external-secrets-generators}
type DSQLAuthToken struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec DSQLAuthTokenSpec `json:"spec,omitempty"`
}

// +kubebuilder:object:root=true

// DSQLAuthTokenList contains a list of DSQLAuthToken resources.
type DSQLAuthTokenList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []DSQLAuthToken `json:"items"`
}
