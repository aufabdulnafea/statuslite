package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	cfgPath := flag.String("config", "config.yaml", "path to config file")
	hashPw := flag.Bool("hash-password", false, "read a password from stdin, print its bcrypt hash and exit")
	health := flag.String("healthcheck", "", "GET this URL and exit 0 on HTTP 200 (container healthcheck)")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Println("upbeat", version)
		return
	case *hashPw:
		sc := bufio.NewScanner(os.Stdin)
		if !sc.Scan() || len(sc.Bytes()) < 8 {
			log.Fatal("give a password of at least 8 characters on stdin")
		}
		h, err := bcrypt.GenerateFromPassword(sc.Bytes(), 12)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(h))
		return
	case *health != "":
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Get(*health)
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	m := newMonitor(cfg)
	if err := m.load(cfg.DataFile); err != nil {
		log.Fatalf("load data: %v", err)
	}
	if m.users == nil {
		log.Print("no users yet: open the site and register; the first account becomes admin")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go m.run(ctx)
	go every(ctx, time.Minute, func() {
		if err := m.save(); err != nil {
			log.Printf("save data: %v", err)
		}
	})

	srv := &http.Server{Addr: cfg.Listen, Handler: newServer(cfg, m),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Printf("upbeat %s listening on %s", version, cfg.Listen)
	select {
	case err := <-errc:
		log.Fatal(err)
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
	if err := m.save(); err != nil {
		log.Printf("save data: %v", err)
	}
	log.Print("stopped")
}
