// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"). You may
// not use this file except in compliance with the License. A copy of the
// License is located at
//
//     http://aws.amazon.com/apache2.0/
//
// or in the "license" file accompanying this file. This file is distributed
// on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
// express or implied. See the License for the specific language governing
// permissions and limitations under the License.

package certificate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	svcapitypes "github.com/aws-controllers-k8s/acm-controller/apis/v1alpha1"
	ackv1alpha1 "github.com/aws-controllers-k8s/runtime/apis/core/v1alpha1"
	ackcompare "github.com/aws-controllers-k8s/runtime/pkg/compare"
	ackrequeue "github.com/aws-controllers-k8s/runtime/pkg/requeue"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

type fakeReconciler struct {
	secretValues map[string]string
}

func (f *fakeReconciler) Reconcile(
	context.Context,
	reconcile.Request,
) (reconcile.Result, error) {
	return reconcile.Result{}, nil
}

func (f *fakeReconciler) SecretValueFromReference(
	_ context.Context,
	ref *ackv1alpha1.SecretKeyReference,
) (string, error) {
	if f.secretValues == nil {
		return "", errors.New("secret not found")
	}
	value, ok := f.secretValues[ref.Key]
	if !ok {
		return "", errors.New("secret not found")
	}
	return value, nil
}

func (f *fakeReconciler) WriteToSecret(
	context.Context,
	string,
	string,
	string,
	string,
) error {
	return nil
}

func testCertificatePEM(t *testing.T, serial int64) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "services.k8s.aws"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestImportSecretRefsFromSpec(t *testing.T) {
	ref := &ackv1alpha1.TLSSecretReference{}
	ref.Name = "tls-secret"

	refs, err := importSecretRefsFromSpec(
		svcapitypes.CertificateSpec{ImportFrom: ref},
	)
	if err != nil {
		t.Fatal(err)
	}
	if refs.Certificate.Key != ackv1alpha1.TLSSecretCertificateKey {
		t.Fatalf("certificate key = %q", refs.Certificate.Key)
	}
	if refs.PrivateKey.Key != ackv1alpha1.TLSSecretPrivateKeyKey {
		t.Fatalf("private key = %q", refs.PrivateKey.Key)
	}
	if refs.Certificate.Name != "tls-secret" ||
		refs.PrivateKey.Name != "tls-secret" {
		t.Fatal("secret name was not preserved")
	}
}

func TestClearImportFromObservedSpecFields(t *testing.T) {
	domainName := "example.com"
	keyAlgorithm := "RSA_2048"
	subjectAlternativeName := "www.example.com"
	certificate := &ackv1alpha1.SecretKeyReference{Key: "certificate"}
	spec := svcapitypes.CertificateSpec{
		Certificate:             certificate,
		DomainName:              &domainName,
		DomainValidationOptions: []*svcapitypes.DomainValidationOption{{}},
		KeyAlgorithm:            &keyAlgorithm,
		Options:                 &svcapitypes.CertificateOptions{},
		SubjectAlternativeNames: []*string{&subjectAlternativeName},
	}

	clearImportFromObservedSpecFields(&spec)

	if spec.DomainName != nil ||
		spec.DomainValidationOptions != nil ||
		spec.KeyAlgorithm != nil ||
		spec.Options != nil ||
		spec.SubjectAlternativeNames != nil {
		t.Fatal("observed request fields were not cleared")
	}
	if spec.Certificate != certificate {
		t.Fatal("opaque import fields must not be cleared")
	}
}

func TestSplitCertificateAndChain(t *testing.T) {
	leaf := testCertificatePEM(t, 1)
	intermediate := testCertificatePEM(t, 2)

	certificate, chain, err := splitCertificateAndChain(
		append(append([]byte{}, leaf...), intermediate...),
	)
	if err != nil {
		t.Fatal(err)
	}
	if string(certificate) != string(leaf) {
		t.Fatal("leaf certificate was not preserved")
	}
	if string(chain) != string(intermediate) {
		t.Fatal("certificate chain was not preserved")
	}
}

func TestSecretValueFromReferenceRequeuesAfterDelay(t *testing.T) {
	rm := &resourceManager{rr: &fakeReconciler{secretValues: map[string]string{}}}
	_, err := rm.secretValueFromReference(context.Background(), &ackv1alpha1.SecretKeyReference{
		Key: ackv1alpha1.TLSSecretCertificateKey,
	})
	var requeueErr *ackrequeue.RequeueNeededAfter
	if !errors.As(err, &requeueErr) {
		t.Fatalf("error = %T, want RequeueNeededAfter", err)
	}
	if requeueErr.Duration() < 30*time.Second {
		t.Fatalf("requeue duration = %v, want at least 30s", requeueErr.Duration())
	}
}

func TestCompareImportFromSecretSerial(t *testing.T) {
	importFrom := &ackv1alpha1.TLSSecretReference{}
	importFrom.Name = "tls-secret"
	certificateType := string(svcapitypes.CertificateType_IMPORTED)
	fingerprints := func(secretFP, acmFP string) map[string]string {
		return map[string]string{
			svcapitypes.ImportFromObservedSecretFingerprintAnnotation: secretFP,
			svcapitypes.ImportFromObservedACMFingerprintAnnotation:     acmFP,
		}
	}
	cases := []struct {
		name        string
		importFrom  bool
		annotations map[string]string
		wantDelta   bool
	}{
		{"no importFrom", false, fingerprints("a", "b"), false},
		{"missing fingerprints", true, nil, false},
		{"in sync", true, fingerprints("same", "same"), false},
		{"out of sync", true, fingerprints("secret", "acm"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ko := &svcapitypes.Certificate{
				Spec: svcapitypes.CertificateSpec{},
				Status: svcapitypes.CertificateStatus{
					Type: &certificateType,
				},
			}
			if tc.importFrom {
				ko.Spec.ImportFrom = importFrom
			}
			ko.SetAnnotations(tc.annotations)
			b := &resource{ko: ko}
			a := &resource{ko: ko.DeepCopy()}
			delta := ackcompare.NewDelta()
			compareImportFromSecretSerial(delta, a, b)
			if got := delta.DifferentAt("Spec.Status.Serial"); got != tc.wantDelta {
				t.Fatalf("DifferentAt(Spec.Status.Serial) = %v, want %v", got, tc.wantDelta)
			}
		})
	}
}

func strPtr(s string) *string { return &s }

func newCertificate(
	exportTo bool,
	status *string,
	serial *string,
	annotations map[string]string,
) *resource {
	ko := &svcapitypes.Certificate{}
	if exportTo {
		ko.Spec.ExportTo = &ackv1alpha1.SecretKeyReference{Key: "tls.crt"}
	}
	ko.Status.Status = status
	ko.Status.Serial = serial
	ko.SetAnnotations(annotations)
	return &resource{ko: ko}
}

func TestCompareExportedSerial(t *testing.T) {
	issued := strPtr("ISSUED")
	exportedSerial := func(s string) map[string]string {
		return map[string]string{svcapitypes.ExportedSerialAnnotation: s}
	}
	cases := []struct {
		name        string
		exportTo    bool
		status      *string
		serial      *string
		annotations map[string]string
		wantDelta   bool
	}{
		{"no exportTo", false, issued, strPtr("01"), nil, false},
		{"not yet issued", true, strPtr("PENDING_VALIDATION"), nil, nil, false},
		{"issued without serial", true, issued, nil, nil, false},
		{"first issuance", true, issued, strPtr("01"), nil, true},
		{"already exported", true, issued, strPtr("01"), exportedSerial("01"), false},
		{"renewed", true, issued, strPtr("02"), exportedSerial("01"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The runtime hands the delta a desired copy carrying the
			// observed status, so a and b share status and annotations.
			b := newCertificate(tc.exportTo, tc.status, tc.serial, tc.annotations)
			a := &resource{ko: b.ko.DeepCopy()}
			delta := ackcompare.NewDelta()
			compareExportedSerial(delta, a, b)
			if got := delta.DifferentAt("Spec.Status.Serial"); got != tc.wantDelta {
				t.Fatalf("DifferentAt(Spec.Status.Serial) = %v, want %v", got, tc.wantDelta)
			}
		})
	}
}

func TestSetExportedSerial(t *testing.T) {
	ko := &svcapitypes.Certificate{}
	ko.SetAnnotations(map[string]string{"keep": "me"})
	setExportedSerial(ko, "02")
	got := ko.GetAnnotations()
	if got[svcapitypes.ExportedSerialAnnotation] != "02" || got["keep"] != "me" {
		t.Fatalf("unexpected annotations: %v", got)
	}

	ko = &svcapitypes.Certificate{}
	setExportedSerial(ko, "01")
	if ko.GetAnnotations()[svcapitypes.ExportedSerialAnnotation] != "01" {
		t.Fatalf("unexpected annotations: %v", ko.GetAnnotations())
	}
}
