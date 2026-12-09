{{ $CRD := .CRD }}
{{ $SDKAPI := .SDKAPI }}

{{/* Maintain operations here */}}
{{ range $operationName := Each "ImportCertificate" }}

{{- $operation := (index $SDKAPI.API.Operations $operationName)}}

{{- $inputRef := $operation.InputRef }}
{{- $inputShapeName := $inputRef.ShapeName }}

{{- $outputRef := $operation.OutputRef }}
{{- $outputShapeName := $outputRef.ShapeName }}


{{/* Some operations have custom structure */}}
{{- if (eq $operationName "ImportCertificate") }}

// new{{ $inputShapeName }} returns a {{ $inputShapeName }} object 
// with each field set by the corresponding configuration's fields.
func (rm *resourceManager) new{{ $inputShapeName }}(
    ctx context.Context,
    r *resource,
) (*svcsdk.{{ $inputShapeName }}, error) {
    input := &importCertificateInput{ImportCertificateInput: &svcsdk.ImportCertificateInput{}}
{{ GoCodeSetSDKForStruct $CRD "" "input" $inputRef "" "r.ko.Spec" 1 }}
    refs, err := importSecretRefsFromSpec(r.ko.Spec)
    if err != nil {
        return nil, err
    }
    if refs.PrivateKey != nil {
        tmpSecret, err := rm.secretValueFromReference(ctx, refs.PrivateKey)
        if err != nil {
            return nil, err
        }
        if tmpSecret != "" {
            input.ImportCertificateInput.PrivateKey = []byte(tmpSecret)
        }
    }
    if refs.Certificate != nil {
        tmpSecret, err := rm.secretValueFromReference(ctx, refs.Certificate)
        if err != nil {
            return nil, err
        }
        if tmpSecret != "" {
            if refs.CertificateChain == nil {
                cert, chain, err := splitCertificateAndChain([]byte(tmpSecret))
                if err != nil {
                    return nil, ackerr.NewTerminalError(err)
                }
                input.ImportCertificateInput.Certificate = cert
                if len(chain) > 0 {
                    input.ImportCertificateInput.CertificateChain = chain
                }
            } else {
                input.ImportCertificateInput.Certificate = []byte(tmpSecret)
            }
        }
    }
    if refs.CertificateChain != nil {
        tmpSecret, err := rm.secretValueFromReference(ctx, refs.CertificateChain)
        if err != nil {
            return nil, err
        }
        if tmpSecret != "" {
            input.ImportCertificateInput.CertificateChain = []byte(tmpSecret)
        }
    }
    setImportCertificateARN(input.ImportCertificateInput, r)
    finalizeImportCertificateInput(input.ImportCertificateInput)
    return input.ImportCertificateInput, nil
}
{{ end }}

// setResourceFrom{{ $outputShapeName }} sets a resource {{ $outputShapeName }} type
// given the SDK type.
func (rm *resourceManager) setResourceFrom{{ $outputShapeName }}(
    r *resource,
    resp *svcsdk.{{ $outputShapeName }},
) {
{{ GoCodeSetCreateOutput $CRD "resp" "r.ko" 1 }}
}

{{- end }}