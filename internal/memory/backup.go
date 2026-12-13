package memory

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// GitBackupConfig controls optional git snapshot commits/pushes for the Markdown export directory.
type GitBackupConfig struct {
	Enabled     bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Remote      string `yaml:"remote,omitempty" json:"remote,omitempty"`
	Branch      string `yaml:"branch,omitempty" json:"branch,omitempty"`
	AutoPush    bool   `yaml:"auto_push,omitempty" json:"auto_push,omitempty"`
	AuthorName  string `yaml:"author_name,omitempty" json:"author_name,omitempty"`
	AuthorEmail string `yaml:"author_email,omitempty" json:"author_email,omitempty"`
}

// BackupSQLite creates an online consistent SQLite snapshot using VACUUM INTO
// named memory-YYYYMMDD-HHMMSS.db (disambiguated if invoked multiple times in the
// same second) and prunes older snapshots beyond keep (when keep > 0).
func (s *Store) BackupSQLite(ctx context.Context, backupDir string, keep int) (string, error) {
	dir := strings.TrimSpace(backupDir)
	if dir == "" {
		return "", fmt.Errorf("%w: backup directory is required", ErrInvalid)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create backup dir: %w", err)
	}

	now := s.now().UTC()
	baseName := fmt.Sprintf("memory-%s.db", now.Format("20060102-150405"))
	finalPath := filepath.Join(dir, baseName)
	if _, err := os.Stat(finalPath); err == nil {
		for seq := 1; seq <= 999; seq++ {
			cand := filepath.Join(dir, fmt.Sprintf("memory-%s-%02d.db", now.Format("20060102-150405"), seq))
			if _, err := os.Stat(cand); os.IsNotExist(err) {
				finalPath = cand
				break
			}
		}
	}

	// VACUUM INTO requires the destination file NOT to exist beforehand.
	tmpName := fmt.Sprintf(".memory-backup-%d.tmp", now.UnixNano())
	tmpPath := filepath.Join(dir, tmpName)
	_ = os.Remove(tmpPath)
	defer func() { _ = os.Remove(tmpPath) }()

	escaped := strings.ReplaceAll(tmpPath, "'", "''")
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		return "", fmt.Errorf("vacuum into %s: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return "", fmt.Errorf("chmod backup: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return "", fmt.Errorf("rename backup: %w", err)
	}

	if keep > 0 {
		if err := pruneBackups(dir, keep); err != nil {
			return finalPath, err
		}
	}
	return finalPath, nil
}

func pruneBackups(dir string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read backup dir: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "memory-") && strings.HasSuffix(name, ".db") {
			names = append(names, name)
		}
	}
	if len(names) <= keep {
		return nil
	}
	// Lexicographical descending order matches newest-first YYYYMMDD-HHMMSS timestamps.
	sort.Slice(names, func(i, j int) bool {
		return names[i] > names[j]
	})
	for _, old := range names[keep:] {
		_ = os.Remove(filepath.Join(dir, old))
	}
	return nil
}

// SyncGitBackup optionally maintains a git history of exportDir (staging, committing
// only when changes exist, and optionally pushing to cfg.Remote). Safe no-op when disabled.
func SyncGitBackup(ctx context.Context, exportDir string, cfg GitBackupConfig) error {
	if !cfg.Enabled {
		return nil
	}
	dir := strings.TrimSpace(exportDir)
	if dir == "" {
		return fmt.Errorf("%w: export directory is required for git backup", ErrInvalid)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create export dir: %w", err)
	}

	branch := strings.TrimSpace(cfg.Branch)
	if branch == "" {
		branch = "main"
	}
	authorName := strings.TrimSpace(cfg.AuthorName)
	if authorName == "" {
		authorName = "agy-orch"
	}
	authorEmail := strings.TrimSpace(cfg.AuthorEmail)
	if authorEmail == "" {
		authorEmail = "agy-orch@localhost"
	}
	remote := strings.TrimSpace(cfg.Remote)

	gitDir := filepath.Join(dir, ".git")
	if _, err := os.Stat(gitDir); os.IsNotExist(err) {
		if _, err := runGit(ctx, dir, "init", "-b", branch); err != nil {
			// Fallback for older git versions without init -b.
			if _, err2 := runGit(ctx, dir, "init"); err2 != nil {
				return fmt.Errorf("git init: %w", err2)
			}
			if _, err2 := runGit(ctx, dir, "checkout", "-B", branch); err2 != nil {
				return fmt.Errorf("git checkout -B %s: %w", branch, err2)
			}
		}
		if _, err := runGit(ctx, dir, "config", "user.name", authorName); err != nil {
			return fmt.Errorf("git config user.name: %w", err)
		}
		if _, err := runGit(ctx, dir, "config", "user.email", authorEmail); err != nil {
			return fmt.Errorf("git config user.email: %w", err)
		}
	}

	if remote != "" {
		if cur, err := runGit(ctx, dir, "remote", "get-url", "origin"); err != nil {
			if _, err := runGit(ctx, dir, "remote", "add", "origin", remote); err != nil {
				return fmt.Errorf("git remote add origin: %w", err)
			}
		} else if strings.TrimSpace(cur) != remote {
			if _, err := runGit(ctx, dir, "remote", "set-url", "origin", remote); err != nil {
				return fmt.Errorf("git remote set-url origin: %w", err)
			}
		}
	}

	if _, err := runGit(ctx, dir, "add", "-A"); err != nil {
		return fmt.Errorf("git add: %w", err)
	}
	statusOut, err := runGit(ctx, dir, "status", "--porcelain")
	if err != nil {
		return fmt.Errorf("git status: %w", err)
	}
	if strings.TrimSpace(statusOut) != "" {
		if _, err := runGit(ctx, dir, "-c", "commit.gpgsign=false", "commit", "--no-gpg-sign", "-m", "chore(memory): sync exported snapshot"); err != nil {
			return fmt.Errorf("git commit: %w", err)
		}
	}

	if cfg.AutoPush && remote != "" {
		// Only push if HEAD exists (at least one commit).
		if _, err := runGit(ctx, dir, "rev-parse", "--verify", "HEAD"); err == nil {
			if _, err := runGit(ctx, dir, "push", "-u", "origin", branch); err != nil {
				return fmt.Errorf("git push: %w", err)
			}
		}
	}
	return nil
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return stdout.String(), fmt.Errorf("git %s: %v (%s)", strings.Join(args, " "), err, errMsg)
		}
		return stdout.String(), fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.String(), nil
}
