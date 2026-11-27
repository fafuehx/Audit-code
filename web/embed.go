package web

import "embed"

// DistFS embeds the compiled frontend assets from web/dist.
// A placeholder index.html is kept in web/dist so `go build` and `go test`
// always succeed even before building the frontend bundle.
//
//go:embed all:dist
var DistFS embed.FS
