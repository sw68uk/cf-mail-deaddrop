package web

import "embed"

//go:embed index.html app.js style.css decrypt
var StaticFS embed.FS
