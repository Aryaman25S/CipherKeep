package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/api"
	"github.com/aryaman/cipherkeep/server/internal/audit"
	"github.com/aryaman/cipherkeep/server/internal/auth"
	"github.com/aryaman/cipherkeep/server/internal/blob"
	"github.com/aryaman/cipherkeep/server/internal/config"
	"github.com/aryaman/cipherkeep/server/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("config", "err", err)
		os.Exit(1)
	}

	authS, err := auth.NewServer(auth.ServerConfig{
		KeyPath:        cfg.AuthKeyPath,
		KeyMaterialHex: cfg.AuthKeyHex,
		Generate:       cfg.Env != "prod",
	})
	if err != nil {
		logger.Error("auth bootstrap", "err", err)
		os.Exit(1)
	}
	logger.Info("auth ready")

	blobs, err := blob.NewFilesystem(cfg.BlobPath)
	if err != nil {
		logger.Error("blob bootstrap", "err", err)
		os.Exit(1)
	}
	logger.Info("blob store ready", "path", cfg.BlobPath)

	auditSigner, err := audit.NewSigner(audit.SignerConfig{
		KeyPath:        cfg.AuditKeyPath,
		KeyMaterialHex: cfg.AuditKeyHex,
		Generate:       cfg.Env != "prod",
	})
	if err != nil {
		logger.Error("audit signer bootstrap", "err", err)
		os.Exit(1)
	}
	auditLog := audit.NewLog(auditSigner)
	logger.Info("audit log ready", "audit_pubkey_hex", api.HexBytes(auditLog.PublicKey()))

	users := store.NewMemory()
	handlers := api.NewHandlers(cfg, authS, users, users, blobs, auditLog)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           api.NewRouter(handlers, users),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("server listening", "addr", cfg.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("listen", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("shutdown", "err", err)
		os.Exit(1)
	}
}
