package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"certificate-platform/internal/platform/demo"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := demo.LoadConfig()

	system, err := demo.NewSystem(cfg)
	if err != nil {
		log.Fatalf("bootstrap system: %v", err)
	}
	defer func() {
		if err := system.Close(); err != nil {
			log.Printf("database close error: %v", err)
		}
	}()

	enrollmentServer := &http.Server{
		Addr:              cfg.EnrollmentAddr,
		Handler:           system.EnrollmentHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	protectedServer := &http.Server{
		Addr:              cfg.ProtectedAddr,
		Handler:           system.ProtectedHandler(),
		TLSConfig:         system.ProtectedTLSConfig(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	adminServer := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           system.AdminHandler(),
		TLSConfig:         system.AdminTLSConfig(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 3)

	go func() {
		log.Printf("enrollment API listening on http://localhost%s", enrollmentServer.Addr)
		errCh <- enrollmentServer.ListenAndServe()
	}()

	go func() {
		log.Printf("protected site listening on https://localhost%s", protectedServer.Addr)
		log.Printf("root CA written to %s", system.RootCertPath())
		errCh <- protectedServer.ListenAndServeTLS("", "")
	}()

	go func() {
		log.Printf("admin backoffice listening on https://localhost%s", adminServer.Addr)
		log.Printf("admin root CA written to %s", system.AdminRootCertPath())
		errCh <- adminServer.ListenAndServeTLS("", "")
	}()

	select {
	case <-ctx.Done():
		log.Println("shutdown signal received")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := enrollmentServer.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("enrollment shutdown error: %v", err)
	}
	if err := protectedServer.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("protected shutdown error: %v", err)
	}
	if err := adminServer.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("admin shutdown error: %v", err)
	}
}
