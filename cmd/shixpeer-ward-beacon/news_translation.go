package main

import (
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"os"
	"shixpeer.com/ward/internal/newstranslation"
	"time"
)

func serveNewsTranslation(args []string) error {
	fs := flag.NewFlagSet("translate-serve", flag.ContinueOnError)
	config := fs.String("config", "", "operator news translation JSON")
	listen := fs.String("listen", "127.0.0.1:8080", "private translation listener")
	if e := fs.Parse(args); e != nil {
		return e
	}
	raw, e := os.ReadFile(*config)
	if e != nil {
		return e
	}
	if len(raw) > 16384 {
		return errors.New("translation configuration exceeds limit")
	}
	var c newstranslation.Config
	if e = json.Unmarshal(raw, &c); e != nil {
		return e
	}
	handler, e := newstranslation.New(c)
	if e != nil {
		return e
	}
	server := http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	return server.ListenAndServe()
}
