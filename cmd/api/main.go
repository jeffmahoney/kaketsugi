// kkt-api is the Kaketsugi API server. It provides the backend for the kkt
// CLI and web dashboard, with Authentik OIDC authentication and two-tier
// authorization (standard + elevated).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SUSE/kaketsugi/internal/auth"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Load auth configuration.
	authCfg := auth.Config{
		IssuerURL:        envOrDefault("KKT_OIDC_ISSUER", "https://auth.suse.internal/application/o/kaketsugi/"),
		StandardClientID: envOrDefault("KKT_OIDC_CLIENT_ID", "kaketsugi"),
		ElevatedClientID: envOrDefault("KKT_OIDC_ELEVATED_CLIENT_ID", "kaketsugi-elevated"),
		Scopes:           []string{"openid", "profile", "email", "groups"},
		ElevatedACR:      envOrDefault("KKT_OIDC_ELEVATED_ACR", "urn:authentik:acr:fido2"),
		ElevatedTTL:      45 * time.Minute,
	}

	authMiddleware, err := auth.NewMiddleware(ctx, authCfg)
	if err != nil {
		logger.Error("failed to initialize auth middleware", "error", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()

	// Health check (unauthenticated).
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.HandleFunc("GET /readyz", handleReadyz)

	// Authenticated routes.
	authed := authMiddleware.RequireAuth

	// Read-only routes (standard tier).
	mux.Handle("GET /api/v1/cves", authed(http.HandlerFunc(handleListCVEs)))
	mux.Handle("GET /api/v1/cves/{cveID}", authed(http.HandlerFunc(handleGetCVE)))
	mux.Handle("GET /api/v1/cves/{cveID}/audit", authed(http.HandlerFunc(handleGetAuditLog)))
	mux.Handle("GET /api/v1/cves/{cveID}/workspaces", authed(http.HandlerFunc(handleGetWorkspaces)))
	mux.Handle("GET /api/v1/interventions", authed(http.HandlerFunc(handleListInterventions)))

	// Write routes (elevated tier + role check).
	elevated := func(role string, h http.HandlerFunc) http.Handler {
		return authed(authMiddleware.RequireElevated(authMiddleware.RequireRole(role, http.HandlerFunc(h))))
	}

	mux.Handle("POST /api/v1/cves/{cveID}/submit", elevated(auth.RoleDeveloper, handleSubmit))
	mux.Handle("POST /api/v1/workitems/{workItemID}/approve", elevated(auth.RoleDeveloper, handleApprove))
	mux.Handle("POST /api/v1/workitems/{workItemID}/reject", elevated(auth.RoleDeveloper, handleReject))
	mux.Handle("POST /api/v1/cves/{cveID}/cancel", elevated(auth.RoleAdmin, handleCancel))
	mux.Handle("POST /api/v1/cves/{cveID}/reprioritize", elevated(auth.RoleAdmin, handleReprioritize))

	addr := envOrDefault("KKT_API_ADDR", ":8080")
	srv := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		logger.Info("shutting down API server")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("shutdown error", "error", err)
		}
	}()

	logger.Info("kkt API server starting", "addr", addr)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		logger.Error("server error", "error", err)
		os.Exit(1)
	}
}

// --- Handlers ---

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeString(w, http.StatusOK, "ok")
}

func handleReadyz(w http.ResponseWriter, _ *http.Request) {
	// TODO: check NATS and Temporal connectivity.
	writeString(w, http.StatusOK, "ok")
}

func handleListCVEs(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	slog.Info("list CVEs", "user", user.Username,
		"priority", r.URL.Query().Get("priority"),
		"product", r.URL.Query().Get("product"))

	// TODO: query Temporal for active CVE workflows using search attributes.
	writeJSON(w, http.StatusOK, []map[string]string{})
}

func handleGetCVE(w http.ResponseWriter, r *http.Request) {
	cveID := r.PathValue("cveID")
	user := auth.UserFromContext(r.Context())
	slog.Info("get CVE status", "cve_id", cveID, "user", user.Username)

	// TODO: query Temporal for the CVE root workflow and all child workflows.
	writeJSON(w, http.StatusOK, map[string]string{
		"cve_id": cveID,
		"status": "not_found",
	})
}

func handleGetAuditLog(w http.ResponseWriter, r *http.Request) {
	cveID := r.PathValue("cveID")
	_ = r.URL.Query().Get("work_item_id")

	slog.Info("get audit log", "cve_id", cveID)

	// TODO: query NATS KKT_AUDIT stream for entries matching the trace_id.
	writeJSON(w, http.StatusOK, []map[string]string{})
}

func handleGetWorkspaces(w http.ResponseWriter, r *http.Request) {
	cveID := r.PathValue("cveID")
	_ = r.URL.Query().Get("product")

	slog.Info("get workspaces", "cve_id", cveID)

	// TODO: query workspace storage for intervention workspaces.
	writeJSON(w, http.StatusOK, []map[string]string{})
}

func handleListInterventions(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	slog.Info("list interventions", "user", user.Username)

	// TODO: query Temporal for workflows in awaiting_human_intervention state.
	writeJSON(w, http.StatusOK, []map[string]string{})
}

func handleSubmit(w http.ResponseWriter, r *http.Request) {
	cveID := r.PathValue("cveID")
	user := auth.UserFromContext(r.Context())
	slog.Info("submit", "cve_id", cveID, "user", user.Username)

	// TODO: validate submission, signal Temporal child workflow.
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status": "accepted",
		"cve_id": cveID,
	})
}

func handleApprove(w http.ResponseWriter, r *http.Request) {
	workItemID := r.PathValue("workItemID")
	user := auth.UserFromContext(r.Context())
	slog.Info("approve", "work_item_id", workItemID, "user", user.Username)

	// TODO: signal Temporal child workflow with HumanReviewCompletedSignal.
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":       "accepted",
		"work_item_id": workItemID,
	})
}

func handleReject(w http.ResponseWriter, r *http.Request) {
	workItemID := r.PathValue("workItemID")
	user := auth.UserFromContext(r.Context())
	slog.Info("reject", "work_item_id", workItemID, "user", user.Username)

	// TODO: signal Temporal child workflow with HumanReviewCompletedSignal (rejected).
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":       "accepted",
		"work_item_id": workItemID,
	})
}

func handleCancel(w http.ResponseWriter, r *http.Request) {
	cveID := r.PathValue("cveID")
	user := auth.UserFromContext(r.Context())
	slog.Info("cancel", "cve_id", cveID, "user", user.Username)

	// TODO: signal Temporal root workflow with CVEStateChangedSignal (cancelled).
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status": "accepted",
		"cve_id": cveID,
	})
}

func handleReprioritize(w http.ResponseWriter, r *http.Request) {
	cveID := r.PathValue("cveID")
	user := auth.UserFromContext(r.Context())

	var req struct {
		Priority string `json:"priority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	slog.Info("reprioritize", "cve_id", cveID, "priority", req.Priority, "user", user.Username)

	// TODO: signal Temporal root workflow with reprioritization.
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":   "accepted",
		"cve_id":   cveID,
		"priority": req.Priority,
	})
}

// --- Helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("failed to write JSON response", "error", err)
	}
}

func writeString(w http.ResponseWriter, status int, s string) {
	w.WriteHeader(status)
	if _, err := fmt.Fprint(w, s); err != nil {
		slog.Error("failed to write response", "error", err)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
