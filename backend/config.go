package main

import (
	"log"
	"os"
	"strconv"
)

type Config struct {
	Addr          string
	RPID          string
	RPOrigin      string
	RPDisplayName string
	AdminToken    string
	DBPath        string
	SessionTTL    int
	AccessTTL     int
	RefreshTTL    int
	CORSOrigin    string
}

func loadConfig() Config {
	cfg := Config{
		Addr:          getEnv("ADDR", ":8080"),
		RPID:          getEnv("RP_ID", "localhost"),
		RPOrigin:      getEnv("RP_ORIGIN", "http://localhost:5173"),
		RPDisplayName: getEnv("RP_DISPLAY_NAME", "Tablet Kiosk"),
		AdminToken:    getEnv("ADMIN_TOKEN", "dev-admin-token"),
		DBPath:        getEnv("DB_PATH", "./data.db"),
		SessionTTL:    getEnvInt("SESSION_TTL_SECONDS", 28800),
		AccessTTL:     getEnvInt("ACCESS_TTL_SECONDS", 300),
		RefreshTTL:    getEnvInt("REFRESH_TTL_SECONDS", 2592000),
		CORSOrigin:    getEnv("CORS_ORIGIN", "http://localhost:5173"),
	}
	return cfg
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		log.Printf("invalid int env %s=%q, using default %d", key, raw, fallback)
		return fallback
	}
	return v
}
