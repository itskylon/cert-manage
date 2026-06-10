package demo

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	mysqldriver "github.com/go-sql-driver/mysql"
)

type Config struct {
	MySQLDSN           string
	RuntimeDir         string
	EnrollmentAddr     string
	ProtectedAddr      string
	AdminAddr          string
	AdminSessionSecret string
	BootstrapAdmin     BootstrapAdminConfig
}

type BootstrapAdminConfig struct {
	Username    string
	Password    string
	DisplayName string
	Email       string
	Locale      string
}

func LoadConfig() Config {
	_ = loadDotEnv(".env")

	runtimeDir := os.Getenv("CERT_PLATFORM_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = "work/runtime"
	}

	enrollmentAddr := os.Getenv("CERT_PLATFORM_ENROLLMENT_ADDR")
	if enrollmentAddr == "" {
		enrollmentAddr = ":8080"
	}

	protectedAddr := os.Getenv("CERT_PLATFORM_PROTECTED_ADDR")
	if protectedAddr == "" {
		protectedAddr = ":8443"
	}

	adminAddr := os.Getenv("CERT_PLATFORM_ADMIN_ADDR")
	if adminAddr == "" {
		adminAddr = ":9443"
	}

	adminSessionSecret := os.Getenv("CERT_PLATFORM_ADMIN_SESSION_SECRET")
	if adminSessionSecret == "" {
		adminSessionSecret = strings.ReplaceAll(kernelSessionSecret(), "-", "")
	}

	dsn := os.Getenv("CERT_PLATFORM_MYSQL_DSN")
	if dsn == "" {
		cfg := mysqldriver.NewConfig()
		cfg.User = "cert_user"
		cfg.Passwd = "cert_password"
		cfg.Net = "tcp"
		cfg.Addr = "127.0.0.1:3306"
		cfg.DBName = "certificate_platform"
		cfg.ParseTime = true
		cfg.Params = map[string]string{
			"charset":   "utf8mb4",
			"collation": "utf8mb4_general_ci",
		}
		dsn = cfg.FormatDSN()
	}

	return Config{
		MySQLDSN:           dsn,
		RuntimeDir:         runtimeDir,
		EnrollmentAddr:     enrollmentAddr,
		ProtectedAddr:      protectedAddr,
		AdminAddr:          adminAddr,
		AdminSessionSecret: adminSessionSecret,
		BootstrapAdmin: BootstrapAdminConfig{
			Username:    os.Getenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_USERNAME"),
			Password:    os.Getenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_PASSWORD"),
			DisplayName: os.Getenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_DISPLAY_NAME"),
			Email:       os.Getenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_EMAIL"),
			Locale:      os.Getenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_LOCALE"),
		},
	}
}

func kernelSessionSecret() string {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "cert-platform-admin-session-secret"
	}
	return hex.EncodeToString(buf[:])
}

func loadDotEnv(path string) error {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"'`)
		if key == "" {
			continue
		}

		if _, exists := os.LookupEnv(key); exists {
			continue
		}

		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}

	return scanner.Err()
}
