// Package webui embeds the compiled static frontend bundle directly into the
// atreyu-core binary via go:embed so deployment requires zero external web servers.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var rawDist embed.FS

// DistFS returns a rooted filesystem pointing to the compiled SPA assets.
func DistFS() (fs.FS, error) {
	return fs.Sub(rawDist, "dist")
}
