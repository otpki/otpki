package pluginregistry

import "path/filepath"

const (
	MarkerName          = ".otpki-plugin"
	GeneratedMarkerName = ".otpki-plugin-generated"
)

type Marker struct {
	Version  int             `yaml:"version"`
	Name     string          `yaml:"name"`
	Go       *GoConfig       `yaml:"go"`
	Frontend *FrontendConfig `yaml:"frontend"`
	Proto    *ProtoConfig    `yaml:"proto"`
}

type GoConfig struct {
	Import   string `yaml:"import"`
	Function string `yaml:"function"`
}

type FrontendConfig struct {
	Entry    string `yaml:"entry"`
	Function string `yaml:"function"`
	Routes   string `yaml:"routes"`
	Lib      string `yaml:"lib"`
}

type ProtoConfig struct {
	Directory string `yaml:"directory"`
	Template  string `yaml:"template"`
}

type Plugin struct {
	Root       string
	MarkerPath string
	Relative   string
	Marker     Marker
}

func (p Plugin) GoDirectory() string {
	if p.Marker.Go == nil {
		return ""
	}
	return joinPluginPath(p.Root, p.Marker.Go.Import)
}

func (p Plugin) FrontendEntryPath() string {
	if p.Marker.Frontend == nil || p.Marker.Frontend.Entry == "" {
		return ""
	}
	return joinPluginPath(p.Root, p.Marker.Frontend.Entry)
}

func (p Plugin) FrontendRoutesDirectory() string {
	if p.Marker.Frontend == nil || p.Marker.Frontend.Routes == "" {
		return ""
	}
	return joinPluginPath(p.Root, p.Marker.Frontend.Routes)
}

func (p Plugin) FrontendLibDirectory() string {
	if p.Marker.Frontend == nil || p.Marker.Frontend.Lib == "" {
		return ""
	}
	return joinPluginPath(p.Root, p.Marker.Frontend.Lib)
}

func (p Plugin) ProtoDirectory() string {
	if p.Marker.Proto == nil {
		return ""
	}
	return joinPluginPath(p.Root, p.Marker.Proto.Directory)
}

func joinPluginPath(root, relative string) string {
	return filepath.Clean(filepath.Join(root, filepath.FromSlash(relative)))
}
