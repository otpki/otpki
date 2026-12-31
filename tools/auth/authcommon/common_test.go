package authcommon

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/packages"
)

func TestResolveEnumExpressionSupportsPluginConstants(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	typesPackage := types.NewPackage("example.com/plugin", "plugin")
	typesPackage.Scope().Insert(types.NewConst(
		token.NoPos,
		typesPackage,
		"ResourceProtocolConfig",
		types.Typ[types.Int32],
		constant.MakeInt64(20_001),
	))
	pkg := &packages.Package{Fset: fset, Types: typesPackage}

	value, core, err := resolveEnumExpression(pkg, token.NoPos, "ResourceProtocolConfig", "RESOURCE_")
	if err != nil {
		t.Fatal(err)
	}
	if core || value != 20_001 {
		t.Fatalf("unexpected resolution: value=%d core=%v", value, core)
	}
}

func TestResolveEnumExpressionPreservesCoreShorthand(t *testing.T) {
	t.Parallel()

	value, core, err := resolveEnumExpression(nil, token.NoPos, "RESOURCE_KEY", "RESOURCE_")
	if err != nil {
		t.Fatal(err)
	}
	if !core || value != 0 {
		t.Fatalf("unexpected resolution: value=%d core=%v", value, core)
	}
}

func TestResolveAuthRulesUsesCommentFileScope(t *testing.T) {
	t.Parallel()

	const source = `package plugin

type Resource int32
const ResourcePluginConfig Resource = 20001

type Store interface {
	// @auth:resource=ResourcePluginConfig,action=30001
	Get()
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "plugin.go", source, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	typesPackage, err := new(types.Config).Check(
		"example.com/plugin",
		fset,
		[]*ast.File{file},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	pkg := &packages.Package{
		Fset:    fset,
		Types:   typesPackage,
		PkgPath: typesPackage.Path(),
	}
	interfaces := FindInterfaces([]*ast.File{file})
	if err := ResolveAuthRules(pkg, interfaces); err != nil {
		t.Fatal(err)
	}
	rule := interfaces[0].Methods[0].AuthRules[0]
	if got := rule.ResourceGoExpression(); got != "auth.Resource(20001)" {
		t.Fatalf("unexpected resource expression %q", got)
	}
	if got := rule.ActionGoExpression(); got != "auth.Action(30001)" {
		t.Fatalf("unexpected action expression %q", got)
	}
}
