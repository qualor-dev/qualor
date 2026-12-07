package api

import "net/http"

// Routes returns the handler of the service.
func Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/items", listItems)
	mux.HandleFunc("/version", showVersion)
	return mux
}

func listItems(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("[]"))
}

// Version is set at build time.
var Version = "dev"

func showVersion(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(Version))
}
