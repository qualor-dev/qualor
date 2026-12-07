package api

import "net/http"

// Routes returns the handler of the service.
func Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/items", listItems)
	return mux
}

func listItems(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("[]"))
}
