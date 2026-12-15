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
	"path/filepath"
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
	probeURL := flag.String("probe", "", "run as a remote probe for the Upbeat server at this URL (token in UPBEAT_PROBE_TOKEN)")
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *probeURL != "" {
		tok := os.Getenv("UPBEAT_PROBE_TOKEN")
		if tok == "" {
			log.Fatal("set UPBEAT_PROBE_TOKEN to a probe token made under Manage → API & backup")
		}
		log.Printf("upbeat %s probing for %s", version, *probeURL)
		if err := runProbe(ctx, *probeURL, tok); ctx.Err() == nil { // it only returns on a fatal error or shutdown
			log.Fatal(err)
		}
		return
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if cfg.DockerSocket != "" {
		dockerSocket = cfg.DockerSocket
	}
	m := newMonitor(cfg)
	if err := m.load(cfg.DataFile); err != nil {
		log.Fatalf("load data: %v", err)
	}
	if cfg.DataFile != "" {
		path := cmp(cfg.HistoryFile, filepath.Join(filepath.Dir(cfg.DataFile), "history.db"))
		if m.hist, err = openHistory(path, time.Duration(cmpInt(cfg.HistoryDays, 14))*24*time.Hour); err != nil {
			log.Fatalf("history: %v", err)
		}
	}
	if cfg.Manage {
		if err := m.applyConfig(cfg); err != nil {
			log.Fatalf("config: %v", err)
		}
		log.Print("monitors, dashboards and alert channels are managed by ", *cfgPath)
	}
	if m.users == nil {
		log.Print("no users yet: open the site and register; the first account becomes admin")
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() { // SIGHUP reloads a managed configuration
		for range hup {
			c, err := loadConfig(*cfgPath)
			if err == nil && c.Manage {
				err = m.applyConfig(c)
			}
			if err != nil {
				log.Printf("reload %s: %v (kept the running configuration)", *cfgPath, err)
			} else if c.Manage {
				log.Printf("reloaded %s", *cfgPath)
			}
		}
	}()
	go m.run(ctx)
	go every(ctx, time.Minute, func() {
		if !m.dirty.Load() {
			return // nothing new: spare the disk
		}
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
	m.hist.close()
	log.Print("stopped")
}
