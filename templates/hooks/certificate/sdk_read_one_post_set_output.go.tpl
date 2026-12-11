	if ko.Spec.ImportFrom != nil {
		clearImportFromObservedSpecFields(&ko.Spec)
		if err := rm.recordImportFromCertificateFingerprints(ctx, ko); err != nil {
			return nil, err
		}
	}