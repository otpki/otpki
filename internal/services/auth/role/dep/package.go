package dep

import (
	"context"

	"buf.build/go/protovalidate"
	"github.com/otpki/otpki-pkg/log"
	authv1 "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	importerv1 "github.com/otpki/otpki/gen/otpki/common/core/importer/v1"
	rolePBConnect "github.com/otpki/otpki/gen/otpki/public/auth/role/v1/rolev1connect"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/auth/permissioncatalog"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/internal/services/auth/role/api"
	"github.com/otpki/otpki/internal/services/auth/role/local"
	"github.com/otpki/otpki/pkg/api/interceptors"
	reg "github.com/otpki/otpki/pkg/api/serviceregistry"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/dependency"
	importerPkg "github.com/otpki/otpki/pkg/importer"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	"github.com/samber/do/v2"
)

var Local = do.Package(
	do.Lazy(newLocalStore),
)

var API = do.Package(
	do.Lazy(newAPIService),
	do.Lazy(newServiceConfig),
)

var Importers = do.Package(
	do.Lazy(newExporter),
	do.Lazy(newImporter),
)

func newExporter(i do.Injector) (importerPkg.ExporterFunc, error) {
	store := do.MustInvoke[role.Store](i)
	return func(ctx context.Context, emit func(*importerv1.ExportData) error, ep *importerv1.ExportPagination, all bool) error {
		if err := importerPkg.QueryPagesForExport(ctx, ep.GetRoles(), all, store.ExportRoles,
			func(roles []*authv1.Role) error {
				return emit(&importerv1.ExportData{Roles: roles})
			}); err != nil {
			return err
		}
		return importerPkg.QueryPagesForExport(ctx, ep.GetPermissions(), all, store.ExportPermissions,
			func(permissions []*authv1.Permission) error {
				return emit(&importerv1.ExportData{Permissions: permissions})
			})
	}, nil
}

func newImporter(i do.Injector) (importerPkg.Func, error) {
	roleImp := importerPkg.Importer(importerPkg.Spec[*authv1.Role]{
		Table: "roles",
		Key: []importerPkg.KeyColumn[*authv1.Role]{{
			Column: "id", Accessor: func(r *authv1.Role) string { return r.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[role.Store](i).ImportRoles,
		Data:   func(ed *importerv1.ExportData) []*authv1.Role { return ed.Roles },
	})
	permImp := importerPkg.Importer(importerPkg.Spec[*authv1.Permission]{
		Table: "permissions",
		Key: []importerPkg.KeyColumn[*authv1.Permission]{{
			Column: "id", Accessor: func(p *authv1.Permission) string { return p.GetIdUUID().String() },
		}},
		Import: do.MustInvoke[role.Store](i).ImportPermissions,
		Data:   func(ed *importerv1.ExportData) []*authv1.Permission { return ed.Permissions },
	})
	return func(ctx context.Context, ed *importerv1.ExportData, ic *importerPkg.ImportContext) (*importerv1.ModelImportResult, error) {
		roleRes, err := roleImp(ctx, ed, ic)
		if err != nil {
			return nil, err
		}
		permRes, err := permImp(ctx, ed, ic)
		if err != nil {
			return nil, err
		}
		return mergeImportResults(roleRes, permRes), nil
	}, nil
}

func mergeImportResults(a, b *importerv1.ModelImportResult) *importerv1.ModelImportResult {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	a.Inserted += b.Inserted
	a.Skipped += b.Skipped
	a.Replaced += b.Replaced
	a.Deleted += b.Deleted
	a.Messages = append(a.Messages, b.Messages...)
	return a
}

func newLocalStore(i do.Injector) (role.Store, error) {
	db := do.MustInvoke[database.Querier](i)
	conf := do.MustInvoke[config.Config](i)

	permissions, err := permissioncatalog.New(do.MustInvoke[*compiletime.Registry](i))
	if err != nil {
		return nil, err
	}

	store := role.Store(local.NewStore(db, permissions))
	return role.WrapStore(store, conf), nil
}

func newAPIService(i do.Injector) (rolePBConnect.RoleServiceHandler, error) {
	store := do.MustInvoke[role.Store](i)
	if dependency.IsLocalAndAuthWrapped[role.Store, local.Store](store) {
		return api.NewServiceHandler(store), nil
	}
	return api.NewServiceHandlerLimited(store), nil
}

func newServiceConfig(i do.Injector) (*reg.ServiceConfig, error) {
	logger := do.MustInvoke[log.Logger](i)
	validator := do.MustInvoke[protovalidate.Validator](i)
	authComponents := do.MustInvoke[*authsdk.Components](i)
	apiServer := do.MustInvoke[rolePBConnect.RoleServiceHandler](i)

	return reg.NewService(rolePBConnect.RoleServiceName, rolePBConnect.RegisterRoleServiceHandler, apiServer,
		interceptors.TraceInterceptor(),
		interceptors.ErrorInterceptor(),
		interceptors.ValidateInterceptor(validator, nil),
		interceptors.ReadOnlyFieldInterceptor(),
		interceptors.ConnectInterceptor(authComponents, logger, "AUTH"),
	), nil
}
