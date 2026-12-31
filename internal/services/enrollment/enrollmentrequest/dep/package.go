package dep

import (
	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	enrollerv1 "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/enrollment/enrollmentrequest"
	"github.com/otpki/otpki/internal/services/enrollment/enrollmentrequest/local"
	importerPkg "github.com/otpki/otpki/pkg/importer"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalStore),
)

var Importers = do.Package(
	do.Lazy(newExporter),
	do.Lazy(newImporter),
)

func newLocalStore(i do.Injector) (enrollmentrequest.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	return local.NewStore(db), nil
}

func newExporter(i do.Injector) (importerPkg.ExporterFunc, error) {
	return importerPkg.Exporter(
		do.MustInvoke[enrollmentrequest.Store](i).ExportEnrollmentRequests,
		func(ed *importerv1.ExportData, data []*enrollerv1.EnrollmentRequestRecord) {
			ed.EnrollmentRequests = data
		},
		func(ep *importerv1.ExportPagination) *queryv1.PaginationRequest { return ep.EnrollmentRequests },
	), nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	return importerPkg.Importer(importerPkg.Spec[*enrollerv1.EnrollmentRequestRecord]{
		Table: "enrollment_requests",
		Key: []importerPkg.KeyColumn[*enrollerv1.EnrollmentRequestRecord]{
			{Column: "id", Accessor: func(value *enrollerv1.EnrollmentRequestRecord) string { return value.GetIdUUID().String() }},
		},
		Import: do.MustInvoke[enrollmentrequest.Store](i).ImportEnrollmentRequests,
		Data:   func(ed *importerv1.ExportData) []*enrollerv1.EnrollmentRequestRecord { return ed.EnrollmentRequests },
	}), nil
}
